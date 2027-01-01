package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/star5o/peergate/internal/relay"
	"github.com/star5o/peergate/internal/store"
	"github.com/star5o/peergate/pkg/cidr"
	"github.com/star5o/peergate/pkg/protocol"
)

// Version mirrors protocol.Version for backward compatibility with callers.
var Version = protocol.Version

type nodeConn struct {
	nodeID    string
	networkID string
	conn      *websocket.Conn
	sendCh    chan []byte
	pushMu    sync.Mutex // serializes compileNodeBundle + config_push enqueue per node
	mu        sync.Mutex
	closed    bool
}

func (nc *nodeConn) sendJSON(v any) bool {
	b, err := json.Marshal(v)
	if err != nil {
		return false
	}
	nc.mu.Lock()
	defer nc.mu.Unlock()
	if nc.closed {
		return false
	}
	select {
	case nc.sendCh <- b:
		return true
	default:
		return false
	}
}

func (nc *nodeConn) close() {
	nc.mu.Lock()
	if !nc.closed {
		nc.closed = true
		close(nc.sendCh)
		_ = nc.conn.Close()
	}
	nc.mu.Unlock()
}

// Server is the PeerGate Control Plane + built-in Fallback WSS Relay + Web Console.
type Server struct {
	store         *store.Store
	relayHub      *relay.Hub
	publicBaseURL string
	uiFS          fs.FS
	limiter       *loginRateLimiter
	oidcStates    *oidcStateStore

	mu                 sync.RWMutex
	conns              map[string]*nodeConn    // nodeID -> live control WS
	relayClientObs     map[string]relayRuntime // relayID -> observed by connected clients
	relayProbeObs      map[string]relayRuntime // relayID -> directly probed /health
	relayProbeInFlight map[string]bool         // relayID -> background /health probe running
	nodeTopoObs        map[string]nodeTopoObs  // nodeID -> live relay RTTs & jump-relay stats
	peerDataPlaneObs   map[string]time.Time    // nodeID -> last time any online peer saw it alive on data plane
	broadcastTimers    map[string]*time.Timer  // networkID -> coalesced BroadcastNetwork timer
	broadcastRunning   map[string]bool         // networkID -> serialized BroadcastNetwork in flight
	broadcastDirty     map[string]bool         // networkID -> follow-up BroadcastNetwork needed
	upgrader           websocket.Upgrader
}

// New creates a new PeerGate control plane server.
func New(st *store.Store, publicBaseURL string, uiFS fs.FS) *Server {
	st.ResetAllNodesOffline()
	s := &Server{
		store:         st,
		relayHub:      relay.NewHub(st.RelaySecret()),
		publicBaseURL: strings.TrimRight(strings.TrimSpace(publicBaseURL), "/"),
		uiFS:          uiFS,
		limiter:       newLoginRateLimiter(5, 10*time.Minute, 10*time.Minute),
		oidcStates:    newOIDCStateStore(),
		conns:         make(map[string]*nodeConn),
		upgrader: websocket.Upgrader{
			ReadBufferSize:  65536,
			WriteBufferSize: 65536,
			CheckOrigin:     func(r *http.Request) bool { return true },
		},
	}
	return s
}

// RelayHub exposes the built-in HK WSS relay hub for metrics and tests.
func (s *Server) RelayHub() *relay.Hub {
	return s.relayHub
}

// StartBackground starts periodic cleanup (expired nodes, stale flow pruning, ticket refresh)
// and non-blocking external relay health probes.
func (s *Server) StartBackground(ctx context.Context) {
	// Warm external relay health cache immediately and refresh asynchronously every 20s.
	s.probeAllExternalRelays()
	probeTicker := time.NewTicker(20 * time.Second)
	go func() {
		defer probeTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-probeTicker.C:
				s.probeAllExternalRelays()
			}
		}
	}()

	ticker := time.NewTicker(1 * time.Minute)
	ticketTicker := time.NewTicker(6 * time.Hour)
	go func() {
		defer ticker.Stop()
		defer ticketTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				days := 30
				if v, err := s.store.GetSetting("audit_retention_days"); err == nil {
					if d, err := strconv.Atoi(v); err == nil && d > 0 {
						days = d
					}
				}
				s.store.PruneOldFlows(days)
				s.enforceExpirations()
				s.pruneStaleObservations()
				s.relayHub.PruneStalePeers(5 * time.Minute)
			case <-ticketTicker.C:
				// Proactively rotate 24h relay tickets for all online nodes before expiry.
				s.BroadcastNetwork("")
			}
		}
	}()
}

func (s *Server) enforceExpirations() {
	nodes, err := s.store.ListNodes("")
	if err != nil {
		return
	}
	now := time.Now().Unix()
	for _, n := range nodes {
		if n.Online && (n.Disabled || (n.ExpiresAt > 0 && now > n.ExpiresAt)) {
			s.KickNode(n.ID, "node disabled or expired")
		}
	}
}

// Handler builds the HTTP router for API, WebSockets, and embedded SPA UI.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Public & Node endpoints
	mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	mux.HandleFunc("GET /api/v1/updates/latest", s.handlePublicUpdateLatest)
	mux.HandleFunc("GET /api/v1/auth/providers", s.handleAuthProviders)
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /api/v1/auth/me", s.handleAuthMe)
	mux.HandleFunc("GET /api/v1/auth/oidc/start", s.handleOIDCStart)
	mux.HandleFunc("GET /api/v1/auth/oidc/callback", s.handleOIDCCallback)
	mux.HandleFunc("POST /api/v1/auth/change-password", s.requireAuth(s.handleChangePassword))
	mux.HandleFunc("POST /api/v1/join", s.handleJoin)
	mux.HandleFunc("GET /api/v1/node/config", s.handleNodeConfig)
	mux.HandleFunc("GET /ws/node", s.handleNodeWS)
	mux.HandleFunc("GET /ws/relay", s.relayHub.ServeWS)

	// Member Self-Service Portal endpoints (any authenticated non-disabled user)
	mux.HandleFunc("GET /api/v1/me/portal", s.requireAuth(s.handleMemberPortal))
	mux.HandleFunc("POST /api/v1/me/invites", s.requireAuth(s.handleMemberCreateInvite))
	mux.HandleFunc("PUT /api/v1/me/nodes/{id}", s.requireAuth(s.handleMemberUpdateNode))
	mux.HandleFunc("DELETE /api/v1/me/nodes/{id}", s.requireAuth(s.handleMemberDeleteNode))

	// Admin endpoints (owner | admin)
	mux.HandleFunc("GET /api/v1/overview", s.requireAdmin(s.handleOverview))
	mux.HandleFunc("GET /api/v1/console/snapshot", s.requireAdmin(s.handleConsoleSnapshot))
	mux.HandleFunc("GET /api/v1/cidr/presets", s.requireAdmin(s.handleCIDRPresets))
	mux.HandleFunc("POST /api/v1/cidr/validate", s.requireAdmin(s.handleCIDRValidate))

	mux.HandleFunc("GET /api/v1/networks", s.requireAdmin(s.handleListNetworks))
	mux.HandleFunc("POST /api/v1/networks", s.requireAdmin(s.handleCreateNetwork))
	mux.HandleFunc("PUT /api/v1/networks/{id}", s.requireAdmin(s.handleUpdateNetwork))
	mux.HandleFunc("DELETE /api/v1/networks/{id}", s.requireAdmin(s.handleDeleteNetwork))

	mux.HandleFunc("GET /api/v1/users", s.requireAdmin(s.handleListUsers))
	mux.HandleFunc("POST /api/v1/users", s.requireAdmin(s.handleCreateUser))
	mux.HandleFunc("PUT /api/v1/users/{id}", s.requireAdmin(s.handleUpdateUser))
	mux.HandleFunc("PUT /api/v1/users/{id}/password", s.requireAdmin(s.handleAdminSetUserPassword))
	mux.HandleFunc("DELETE /api/v1/users/{id}", s.requireAdmin(s.handleDeleteUser))

	mux.HandleFunc("GET /api/v1/groups", s.requireAdmin(s.handleListGroups))
	mux.HandleFunc("POST /api/v1/groups", s.requireAdmin(s.handleCreateGroup))
	mux.HandleFunc("PUT /api/v1/groups/{id}", s.requireAdmin(s.handleUpdateGroup))
	mux.HandleFunc("GET /api/v1/groups/{id}/effective-access", s.requireAdmin(s.handleGroupEffectiveAccess))
	mux.HandleFunc("DELETE /api/v1/groups/{id}", s.requireAdmin(s.handleDeleteGroup))

	mux.HandleFunc("GET /api/v1/nodes", s.requireAdmin(s.handleListNodes))
	mux.HandleFunc("POST /api/v1/nodes", s.requireAdmin(s.handleCreateNode))
	mux.HandleFunc("PUT /api/v1/nodes/{id}", s.requireAdmin(s.handleUpdateNode))
	mux.HandleFunc("GET /api/v1/nodes/{id}/effective-access", s.requireAdmin(s.handleNodeEffectiveAccess))
	mux.HandleFunc("PUT /api/v1/nodes/{id}/access", s.requireAdmin(s.handleSetNodeAccess))
	mux.HandleFunc("POST /api/v1/nodes/{id}/approve", s.requireAdmin(s.handleApproveNode))
	mux.HandleFunc("PUT /api/v1/nodes/{id}/routes", s.requireAdmin(s.handleApproveNodeRoutes))
	mux.HandleFunc("PUT /api/v1/nodes/{id}/jump-relay", s.requireAdmin(s.handleSetNodeJumpRelay))
	mux.HandleFunc("DELETE /api/v1/nodes/{id}", s.requireAdmin(s.handleDeleteNode))
	mux.HandleFunc("POST /api/v1/nodes/{id}/kick", s.requireAdmin(s.handleKickNode))

	mux.HandleFunc("GET /api/v1/topology", s.requireAdmin(s.handleTopology))
	mux.HandleFunc("GET /api/v1/route-policies", s.requireAdmin(s.handleListRoutePolicies))
	mux.HandleFunc("POST /api/v1/route-policies", s.requireAdmin(s.handleUpsertRoutePolicy))
	mux.HandleFunc("DELETE /api/v1/route-policies/{id}", s.requireAdmin(s.handleDeleteRoutePolicy))

	mux.HandleFunc("GET /api/v1/invites", s.requireAdmin(s.handleListInvites))
	mux.HandleFunc("POST /api/v1/invites", s.requireAdmin(s.handleCreateInvite))
	mux.HandleFunc("DELETE /api/v1/invites/{id}", s.requireAdmin(s.handleDeleteInvite))

	mux.HandleFunc("GET /api/v1/relays", s.requireAdmin(s.handleListRelays))
	mux.HandleFunc("POST /api/v1/relays", s.requireAdmin(s.handleUpsertRelay))
	mux.HandleFunc("PUT /api/v1/relays/{id}", s.requireAdmin(s.handleUpsertRelay))
	mux.HandleFunc("DELETE /api/v1/relays/{id}", s.requireAdmin(s.handleDeleteRelay))

	mux.HandleFunc("GET /api/v1/acl", s.requireAdmin(s.handleListACL))
	mux.HandleFunc("POST /api/v1/acl", s.requireAdmin(s.handleCreateACL))
	mux.HandleFunc("PUT /api/v1/acl/{id}", s.requireAdmin(s.handleUpdateACL))
	mux.HandleFunc("DELETE /api/v1/acl/{id}", s.requireAdmin(s.handleDeleteACL))
	mux.HandleFunc("POST /api/v1/acl/tighten-admin-default", s.requireAdmin(s.handleTightenAdminDefault))
	mux.HandleFunc("POST /api/v1/share-access", s.requireAdmin(s.handleShareAccess))

	mux.HandleFunc("GET /api/v1/flows", s.requireAdmin(s.handleListFlows))
	mux.HandleFunc("GET /api/v1/audit", s.requireAdmin(s.handleListAudit))
	mux.HandleFunc("GET /api/v1/settings", s.requireAdmin(s.handleGetSettings))
	mux.HandleFunc("PUT /api/v1/settings", s.requireAdmin(s.handleUpdateSettings))
	mux.HandleFunc("GET /api/v1/update", s.requireAdmin(s.handleCheckUpdate))

	// SPA static UI fallback
	mux.HandleFunc("/", s.handleSPA)

	return withCORS(mux)
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Auth tokens (HMAC-SHA256 stateless user session tokens supporting Owner / Admin / Member)

func (s *Server) signSessionToken(userID, role string) string {
	secret, _ := s.store.GetSetting("jwt_secret")
	exp := time.Now().Add(7 * 24 * time.Hour).Unix()
	payload := "v2|" + userID + "|" + role + "|" + strconv.FormatInt(exp, 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + sig
}

func (s *Server) verifySessionToken(tok string) (userID string, ok bool) {
	parts := strings.SplitN(strings.TrimSpace(tok), ".", 2)
	if len(parts) != 2 {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", false
	}
	secret, _ := s.store.GetSetting("jwt_secret")
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(raw)
	expected := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(parts[1])) {
		return "", false
	}
	fields := strings.Split(string(raw), "|")
	if len(fields) == 4 && fields[0] == "v2" {
		exp, err := strconv.ParseInt(fields[3], 10, 64)
		if err != nil || time.Now().Unix() > exp {
			return "", false
		}
		return fields[1], true
	}
	// Legacy v1 token compatibility ("admin|<exp>")
	if len(fields) == 2 && fields[0] == "admin" {
		exp, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || time.Now().Unix() > exp {
			return "", false
		}
		return "usr-admin", true
	}
	return "", false
}

func (s *Server) currentUser(r *http.Request) *store.User {
	var tok string
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		tok = strings.TrimPrefix(auth, "Bearer ")
	} else if c, err := r.Cookie("pg_session"); err == nil {
		tok = c.Value
	}
	if tok == "" {
		return nil
	}
	uid, ok := s.verifySessionToken(tok)
	if !ok {
		return nil
	}
	u, err := s.store.GetUser(uid)
	if err != nil || u.Disabled {
		return nil
	}
	return u
}

func (s *Server) requireAuth(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.currentUser(r) == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		fn(w, r)
	}
}

func (s *Server) requireAdmin(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := s.currentUser(r)
		if u == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if !store.IsAdminRole(u.Role) {
			writeError(w, http.StatusForbidden, "forbidden: admin or owner role required")
			return
		}
		fn(w, r)
	}
}

// Live push & kick

func (s *Server) compileNodeBundle(nodeID string) (*protocol.NodeConfigBundle, error) {
	bundle, err := s.store.CompileNodeBundle(nodeID)
	if err != nil {
		return nil, err
	}
	s.injectPeerReachableRelays(bundle)
	return bundle, nil
}

func (s *Server) pushBundleToNode(nc *nodeConn) {
	nc.pushMu.Lock()
	defer nc.pushMu.Unlock()

	nc.mu.Lock()
	closed := nc.closed
	nc.mu.Unlock()
	if closed {
		return
	}

	bundle, err := s.compileNodeBundle(nc.nodeID)
	if err != nil {
		// Only kick on permanent rejection (deleted/disabled/expired), never on transient DB errors.
		if errors.Is(err, store.ErrNodeRejected) || errors.Is(err, sql.ErrNoRows) {
			s.KickNode(nc.nodeID, err.Error())
		} else {
			log.Printf("compileNodeBundle transient error for %s: %v", nc.nodeID, err)
		}
		return
	}
	if !nc.sendJSON(protocol.WSMessage{Type: "config_push", Payload: bundle}) {
		// Queue is wedged/full: close connection so the node reconnects and fetches a fresh bundle.
		nc.close()
	}
}

func (s *Server) BroadcastNetwork(networkID string) {
	// Fan out global broadcast ("") to each distinct active network so global and single-network
	// broadcasts share the exact same per-network serialization lock.
	if networkID == "" {
		s.mu.RLock()
		netSet := make(map[string]struct{})
		for _, nc := range s.conns {
			if nc.networkID != "" {
				netSet[nc.networkID] = struct{}{}
			}
		}
		s.mu.RUnlock()
		for nid := range netSet {
			s.BroadcastNetwork(nid)
		}
		return
	}

	// Serialize broadcasts per network so concurrent mutations/heartbeats can never deliver
	// an older compiled bundle after a newer one.
	s.mu.Lock()
	if s.broadcastRunning == nil {
		s.broadcastRunning = make(map[string]bool)
		s.broadcastDirty = make(map[string]bool)
	}
	if s.broadcastRunning[networkID] {
		s.broadcastDirty[networkID] = true
		s.mu.Unlock()
		return
	}
	s.broadcastRunning[networkID] = true
	s.mu.Unlock()

	finished := false
	defer func() {
		if !finished {
			s.mu.Lock()
			delete(s.broadcastRunning, networkID)
			s.mu.Unlock()
		}
	}()

	for {
		s.mu.RLock()
		targets := make([]*nodeConn, 0, len(s.conns))
		for _, nc := range s.conns {
			if nc.networkID == networkID {
				targets = append(targets, nc)
			}
		}
		s.mu.RUnlock()

		for _, nc := range targets {
			s.pushBundleToNode(nc)
		}

		// Atomically inspect dirty and clear broadcastRunning under the same lock so no
		// concurrent caller can set dirty=true without an active runner to drain it.
		s.mu.Lock()
		dirty := s.broadcastDirty[networkID]
		delete(s.broadcastDirty, networkID)
		if !dirty {
			delete(s.broadcastRunning, networkID)
			finished = true
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
	}
}

// scheduleBroadcastNetwork coalesces rapid connect/disconnect/telemetry storms into a single
// config_push per network after a short debounce window.
func (s *Server) scheduleBroadcastNetwork(networkID string) {
	s.mu.Lock()
	if s.broadcastTimers == nil {
		s.broadcastTimers = make(map[string]*time.Timer)
	}
	if _, exists := s.broadcastTimers[networkID]; exists {
		s.mu.Unlock()
		return
	}
	s.broadcastTimers[networkID] = time.AfterFunc(200*time.Millisecond, func() {
		s.mu.Lock()
		delete(s.broadcastTimers, networkID)
		s.mu.Unlock()
		s.BroadcastNetwork(networkID)
	})
	s.mu.Unlock()
}

func (s *Server) KickNode(nodeID, reason string) {
	s.mu.Lock()
	nc, ok := s.conns[nodeID]
	if ok {
		delete(s.conns, nodeID)
	}
	s.mu.Unlock()
	if ok {
		nc.sendJSON(protocol.WSMessage{Type: "kick", Payload: map[string]string{"reason": reason}})
		time.AfterFunc(100*time.Millisecond, nc.close)
	}
	_ = s.store.SetNodeOnline(nodeID, false)
}

// CloseAll closes all active node control WebSocket connections (used on graceful server shutdown).
func (s *Server) CloseAll() {
	s.mu.Lock()
	for k, t := range s.broadcastTimers {
		t.Stop()
		delete(s.broadcastTimers, k)
	}
	conns := make([]*nodeConn, 0, len(s.conns))
	for id, nc := range s.conns {
		conns = append(conns, nc)
		delete(s.conns, id)
	}
	s.mu.Unlock()
	for _, nc := range conns {
		nc.close()
	}
	if s.relayHub != nil {
		s.relayHub.Close()
	}
}

// Handlers

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "ok",
		"version":     Version,
		"public_url":  s.publicBaseURL,
		"relay_stats": s.relayHub.Stats(),
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	uname := strings.TrimSpace(req.Username)
	if uname == "" {
		uname = "admin"
	}
	ipKey := "ip:" + clientIP(r)
	userKey := "user:" + strings.ToLower(uname)
	if ok, retry := s.limiter.Check(ipKey, userKey); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		s.audit(r, nil, "auth.login_rate_limited", "user", uname, "retry_after="+strconv.Itoa(retry)+"s")
		writeError(w, http.StatusTooManyRequests, "登录尝试过于频繁，请 "+strconv.Itoa(retry)+" 秒后重试")
		return
	}

	u, err := s.store.AuthenticateUser(uname, req.Password)
	if err != nil {
		s.limiter.RecordFailure(ipKey, userKey)
		s.audit(r, nil, "auth.login_failed", "user", uname, err.Error())
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	s.limiter.Reset(ipKey, userKey)
	tok := s.signSessionToken(u.ID, u.Role)
	http.SetCookie(w, &http.Cookie{
		Name:     "pg_session",
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   7 * 24 * 3600,
	})
	s.audit(r, u, "auth.login", "user", u.ID, "password login")
	writeJSON(w, http.StatusOK, map[string]any{
		"token":         tok,
		"authenticated": true,
		"user":          u,
		"is_admin":      store.IsAdminRole(u.Role),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if u := s.currentUser(r); u != nil {
		s.audit(r, u, "auth.logout", "user", u.ID, "")
	}
	http.SetCookie(w, &http.Cookie{
		Name:   "pg_session",
		Value:  "",
		Path:   "/",
		MaxAge: -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	oidc := s.store.GetOIDCConfig(false)
	resp := map[string]any{
		"authenticated":     u != nil,
		"is_admin":          u != nil && store.IsAdminRole(u.Role),
		"is_owner":          u != nil && store.IsOwnerRole(u.Role),
		"user":              u,
		"version":           Version,
		"public_url":        s.publicBaseURL,
		"host_domain":       s.store.HostDomain(),
		"oidc_enabled":      oidc.Enabled && oidc.ClientID != "" && oidc.HasClientSecret,
		"oidc_provider":     oidc.Provider,
		"oidc_display_name": oidc.DisplayName,
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleJoin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code        string `json:"code"`
		Name        string `json:"name"`
		PubKey      string `json:"pub_key"`
		OS          string `json:"os"`
		Arch        string `json:"arch"`
		Version     string `json:"version"`
		PreferredIP string `json:"preferred_ip"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	node, token, err := s.store.JoinWithInvite(req.Code, req.Name, req.PubKey, req.OS, req.Arch, req.Version, req.PreferredIP)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	bundle, err := s.compileNodeBundle(node.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	go s.BroadcastNetwork(node.NetworkID)
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":      node.ID,
		"node_name":    node.Name,
		"node_token":   token,
		"overlay_ip":   node.OverlayIP,
		"network_id":   node.NetworkID,
		"network_cidr": bundle.NetworkCIDR,
		"config":       bundle,
	})
}

func (s *Server) handleNodeConfig(w http.ResponseWriter, r *http.Request) {
	tok := extractBearer(r)
	if tok == "" {
		writeError(w, http.StatusUnauthorized, "missing node token")
		return
	}
	node, err := s.store.GetNodeByToken(tok)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid node token")
		return
	}
	bundle, err := s.compileNodeBundle(node.ID)
	if err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, bundle)
}

func (s *Server) handleNodeWS(w http.ResponseWriter, r *http.Request) {
	tok := extractBearer(r)
	if tok == "" {
		tok = r.URL.Query().Get("token")
	}
	node, err := s.store.GetNodeByToken(tok)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid node token")
		return
	}
	if _, err := s.compileNodeBundle(node.ID); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}

	ws, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	nc := &nodeConn{
		nodeID:    node.ID,
		networkID: node.NetworkID,
		conn:      ws,
		sendCh:    make(chan []byte, 64),
	}

	s.mu.Lock()
	old := s.conns[node.ID]
	s.conns[node.ID] = nc
	s.mu.Unlock()
	if old != nil {
		old.close()
	}

	_ = s.store.SetNodeOnline(node.ID, true)
	s.pushBundleToNode(nc)
	s.scheduleBroadcastNetwork(node.NetworkID)

	// Writer goroutine. Closing nc on any write error unblocks the reader loop promptly.
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer nc.close()
		pingTicker := time.NewTicker(25 * time.Second)
		defer pingTicker.Stop()
		for {
			select {
			case msg, ok := <-nc.sendCh:
				if !ok {
					return
				}
				_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if err := ws.WriteMessage(websocket.TextMessage, msg); err != nil {
					return
				}
			case <-pingTicker.C:
				_ = ws.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if err := ws.WriteMessage(websocket.PingMessage, nil); err != nil {
					return
				}
			}
		}
	}()

	ws.SetPongHandler(func(string) error {
		_ = ws.SetReadDeadline(time.Now().Add(70 * time.Second))
		return nil
	})
	_ = ws.SetReadDeadline(time.Now().Add(70 * time.Second))

	for {
		_, data, err := ws.ReadMessage()
		if err != nil {
			break
		}
		_ = ws.SetReadDeadline(time.Now().Add(70 * time.Second))
		var env struct {
			Type    string          `json:"type"`
			Payload json.RawMessage `json:"payload"`
		}
		if json.Unmarshal(data, &env) != nil {
			continue
		}
		switch env.Type {
		case "heartbeat":
			var hb protocol.NodeHeartbeat
			if json.Unmarshal(env.Payload, &hb) == nil {
				s.recordClientRelayTelemetry(hb)
				relaysChanged := s.recordNodeTopology(node.ID, hb)
				changed, err := s.store.UpdateNodeHeartbeat(node.ID, hb)
				if err == nil && (changed || relaysChanged) {
					s.scheduleBroadcastNetwork(node.NetworkID)
				}
			}
		case "flow_report":
			var events []protocol.FlowEvent
			if json.Unmarshal(env.Payload, &events) == nil && len(events) > 0 {
				if err := s.store.UpsertFlowEvents(node.NetworkID, events); err != nil {
					log.Printf("flow upsert error: %v", err)
				}
			}
		case "ping":
			nc.sendJSON(protocol.WSMessage{Type: "pong", Payload: time.Now().Unix()})
		case "refresh_config":
			s.pushBundleToNode(nc)
		}
	}

	nc.close()
	<-done

	s.mu.Lock()
	if cur := s.conns[node.ID]; cur == nc {
		delete(s.conns, node.ID)
		delete(s.nodeTopoObs, node.ID)
		_ = s.store.SetNodeOnline(node.ID, false)
	}
	s.mu.Unlock()
	s.scheduleBroadcastNetwork(node.NetworkID)
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	netID := r.URL.Query().Get("network_id")
	networks, _ := s.store.ListNetworks()
	if netID == "" && len(networks) > 0 {
		netID = networks[0].ID
	}
	nodes, _ := s.store.ListNodes(netID)
	s.enrichNodesOnline(nodes)
	rules, _ := s.store.ListACLRules(netID)
	relays, _ := s.store.ListRelays()
	writeJSON(w, http.StatusOK, s.buildOverviewData(netID, networks, nodes, rules, relays))
}

func (s *Server) buildOverviewData(netID string, networks []store.Network, nodes []store.Node, rules []store.ACLRule, relays []protocol.RelayInfo) map[string]any {
	activeTrue := true
	activeFlows, _ := s.store.ListFlowEvents(store.FlowFilter{NetworkID: netID, Active: &activeTrue, Limit: 100})
	blockedFlows, _ := s.store.ListFlowEvents(store.FlowFilter{NetworkID: netID, Action: "blocked", Limit: 100})

	onlineNodes := 0
	pendingNodes := 0
	var totalTx, totalRx uint64
	pathDist := map[string]int{}
	for _, n := range nodes {
		if !n.Approved {
			pendingNodes++
		}
		if n.Online {
			onlineNodes++
			p := n.PrimaryPath
			if p == "" {
				p = "idle"
			}
			pathDist[p]++
		}
		totalTx += n.TxBytes
		totalRx += n.RxBytes
	}

	return map[string]any{
		"version":                 Version,
		"public_url":              s.publicBaseURL,
		"host_domain":             s.store.HostDomain(),
		"require_device_approval": s.store.RequireDeviceApproval(),
		"network_id":              netID,
		"networks":                networks,
		"total_nodes":             len(nodes),
		"online_nodes":            onlineNodes,
		"pending_nodes":           pendingNodes,
		"acl_rules_count":         len(rules),
		"relays_count":            len(relays),
		"active_flows":            len(activeFlows),
		"blocked_flows":           len(blockedFlows),
		"total_tx_bytes":          totalTx,
		"total_rx_bytes":          totalRx,
		"path_dist":               pathDist,
		"hk_relay_stats":          s.relayHub.Stats(),
		"config_version":          s.store.ConfigVersion(),
	}
}

// handleConsoleSnapshot returns aggregated admin console data in a single round-trip,
// replacing 10+ concurrent polling requests over high-latency links.
func (s *Server) handleConsoleSnapshot(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	netID := q.Get("network_id")
	networks, _ := s.store.ListNetworks()
	if netID == "" && len(networks) > 0 {
		netID = networks[0].ID
	}
	nodes, _ := s.store.ListNodes(netID)
	s.enrichNodesOnline(nodes)
	rules, _ := s.store.ListACLRules(netID)
	standaloneRelays, _ := s.store.ListRelays()
	enrichedRelays, _ := s.allRelaysEnriched(r, netID)
	users, _ := s.store.ListUsers()
	groups, _ := s.store.ListGroups()
	invites, _ := s.store.ListInvites(netID)

	resp := map[string]any{
		"overview":     s.buildOverviewData(netID, networks, nodes, rules, standaloneRelays),
		"nodes":        nodes,
		"rules":        rules,
		"users":        users,
		"groups":       groups,
		"invites":      invites,
		"relays":       enrichedRelays,
		"relay_secret": s.store.RelaySecret(),
	}

	if q.Get("include_topology") == "1" {
		if topo, err := s.buildTopologyData(netID, nodes, enrichedRelays); err == nil {
			resp["topology"] = topo
		}
	}
	if q.Get("include_audit") == "1" {
		logs, _ := s.store.ListAuditLogs(strings.TrimSpace(q.Get("audit_q")), 150)
		resp["audit_logs"] = logs
	}
	if q.Get("include_static") == "1" {
		retDays, _ := s.store.GetSetting("audit_retention_days")
		resp["cidr_presets"] = cidr.Presets()
		resp["settings"] = map[string]any{
			"public_url":              s.publicBaseURL,
			"relay_secret":            s.store.RelaySecret(),
			"audit_retention_days":    retDays,
			"host_domain":             s.store.HostDomain(),
			"require_device_approval": s.store.RequireDeviceApproval(),
			"oidc":                    s.store.GetOIDCConfig(false),
			"version":                 Version,
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCIDRPresets(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"presets": cidr.Presets()})
}

func (s *Server) handleCIDRValidate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CIDR string `json:"cidr"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	info, err := cidr.Validate(req.CIDR)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"valid": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": true, "info": info})
}

func (s *Server) handleListNetworks(w http.ResponseWriter, r *http.Request) {
	nets, err := s.store.ListNetworks()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"networks": nets})
}

func (s *Server) handleCreateNetwork(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name          string `json:"name"`
		CIDR          string `json:"cidr"`
		DefaultAction string `json:"default_action"`
		Description   string `json:"description"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	n, err := s.store.CreateNetwork(req.Name, req.CIDR, req.DefaultAction, req.Description)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, s.currentUser(r), "network.create", "network", n.ID, n.Name+" ("+n.CIDR+")")
	writeJSON(w, http.StatusCreated, n)
}

func (s *Server) handleUpdateNetwork(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Name          string `json:"name"`
		CIDR          string `json:"cidr"`
		DefaultAction string `json:"default_action"`
		Description   string `json:"description"`
		RemapNodes    bool   `json:"remap_nodes"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	n, err := s.store.UpdateNetwork(id, req.Name, req.CIDR, req.DefaultAction, req.Description, req.RemapNodes)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, s.currentUser(r), "network.update", "network", id, n.Name+" ("+n.CIDR+")")
	go s.BroadcastNetwork(id)
	writeJSON(w, http.StatusOK, n)
}

func (s *Server) handleDeleteNetwork(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteNetwork(id); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, s.currentUser(r), "network.delete", "network", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	var req struct {
		Username    string   `json:"username"`
		DisplayName string   `json:"display_name"`
		Email       string   `json:"email"`
		Password    string   `json:"password"`
		Role        string   `json:"role"`
		Note        string   `json:"note"`
		GroupIDs    []string `json:"group_ids"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if store.IsAdminRole(req.Role) && !store.IsOwnerRole(actor.Role) {
		writeError(w, http.StatusForbidden, "仅 Owner 可创建管理员或 Owner 账号")
		return
	}
	u, err := s.store.CreateUserWithAuth(req.Username, req.DisplayName, req.Email, req.Role, req.Note, req.Password, req.GroupIDs)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, actor, "user.create", "user", u.ID, u.Username+" role="+u.Role)
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	id := r.PathValue("id")
	target, err := s.store.GetUser(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	var req struct {
		DisplayName string   `json:"display_name"`
		Role        string   `json:"role"`
		Note        string   `json:"note"`
		Disabled    bool     `json:"disabled"`
		GroupIDs    []string `json:"group_ids"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if (store.IsAdminRole(target.Role) || store.IsAdminRole(req.Role)) && !store.IsOwnerRole(actor.Role) {
		writeError(w, http.StatusForbidden, "仅 Owner 可修改管理员角色或权限")
		return
	}
	if id == "usr-admin" && (!store.IsOwnerRole(req.Role) || req.Disabled) {
		writeError(w, http.StatusBadRequest, "不能降级或禁用默认 Owner 账号")
		return
	}
	if err := s.store.UpdateUser(id, req.DisplayName, store.NormalizeUserRole(req.Role), req.Note, req.Disabled, req.GroupIDs); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, actor, "user.update", "user", id, target.Username+" role="+req.Role)
	go s.BroadcastNetwork("")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	id := r.PathValue("id")
	target, _ := s.store.GetUser(id)
	if target != nil && store.IsAdminRole(target.Role) && !store.IsOwnerRole(actor.Role) {
		writeError(w, http.StatusForbidden, "仅 Owner 可删除管理员账号")
		return
	}
	if err := s.store.DeleteUser(id); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, actor, "user.delete", "user", id, "")
	go s.BroadcastNetwork("")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := s.store.ListGroups()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": groups})
}

func (s *Server) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name          string   `json:"name"`
		Description   string   `json:"description"`
		AllowedRelays []string `json:"allowed_relays"`
		DisableDirect bool     `json:"disable_direct"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	g, err := s.store.CreateGroupWithPolicy(req.Name, req.Description, req.AllowedRelays, req.DisableDirect)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, g)
}

func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteGroup(r.PathValue("id")); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	go s.BroadcastNetwork("")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.store.ListNodes(r.URL.Query().Get("network_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.enrichNodesOnline(nodes)
	writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})
}

func (s *Server) handleCreateNode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NetworkID   string `json:"network_id"`
		UserID      string `json:"user_id"`
		Name        string `json:"name"`
		Role        string `json:"role"`
		PubKey      string `json:"pub_key"`
		PreferredIP string `json:"preferred_ip"`
		OS          string `json:"os"`
		ExpiresAt   int64  `json:"expires_at"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.NetworkID == "" {
		req.NetworkID = "net-default"
	}
	if req.UserID == "" {
		req.UserID = "usr-admin"
	}
	node, token, err := s.store.CreateNode(req.NetworkID, req.UserID, req.Name, req.Role, req.PubKey, req.PreferredIP, req.OS, "", "", req.ExpiresAt)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	go s.BroadcastNetwork(node.NetworkID)
	writeJSON(w, http.StatusCreated, map[string]any{"node": node, "node_token": token})
}

func (s *Server) handleUpdateNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Name      string `json:"name"`
		Role      string `json:"role"`
		OverlayIP string `json:"overlay_ip"`
		Disabled  bool   `json:"disabled"`
		ExpiresAt int64  `json:"expires_at"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	node, err := s.store.UpdateNode(id, req.Name, req.Role, req.OverlayIP, req.Disabled, req.ExpiresAt)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, s.currentUser(r), "node.update", "node", id, node.Name)
	if node.Disabled {
		s.KickNode(node.ID, "disabled by admin")
	}
	go s.BroadcastNetwork(node.NetworkID)
	writeJSON(w, http.StatusOK, node)
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	node, _ := s.store.GetNode(id)
	s.KickNode(id, "deleted by admin")
	if err := s.store.DeleteNode(id); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, s.currentUser(r), "node.delete", "node", id, "")
	if node != nil {
		go s.BroadcastNetwork(node.NetworkID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleKickNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.KickNode(id, "kicked by admin")
	s.audit(r, s.currentUser(r), "node.kick", "node", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListInvites(w http.ResponseWriter, r *http.Request) {
	invs, err := s.store.ListInvites(r.URL.Query().Get("network_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"invites": invs})
}

func (s *Server) handleCreateInvite(w http.ResponseWriter, r *http.Request) {
	var req store.Invite
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	inv, err := s.store.CreateInvite(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, inv)
}

func (s *Server) handleDeleteInvite(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteInvite(r.PathValue("id")); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListRelays(w http.ResponseWriter, r *http.Request) {
	enriched, err := s.allRelaysEnriched(r, r.URL.Query().Get("network_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"relays":         enriched,
		"relay_secret":   s.store.RelaySecret(),
		"hk_relay_stats": s.relayHub.Stats(),
	})
}

func (s *Server) handleUpsertRelay(w http.ResponseWriter, r *http.Request) {
	var req protocol.RelayInfo
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if id := r.PathValue("id"); id != "" {
		req.ID = id
	}
	res, err := s.store.UpsertRelay(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	go s.BroadcastNetwork("")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDeleteRelay(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteRelay(r.PathValue("id")); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	go s.BroadcastNetwork("")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListACL(w http.ResponseWriter, r *http.Request) {
	rules, err := s.store.ListACLRules(r.URL.Query().Get("network_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) handleCreateACL(w http.ResponseWriter, r *http.Request) {
	var req store.ACLRule
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rule, err := s.store.CreateACLRule(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, s.currentUser(r), "acl.create", "acl", rule.ID, rule.Name)
	go s.BroadcastNetwork(rule.NetworkID)
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) handleUpdateACL(w http.ResponseWriter, r *http.Request) {
	var req store.ACLRule
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.ID = r.PathValue("id")
	rule, err := s.store.UpdateACLRule(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, s.currentUser(r), "acl.update", "acl", rule.ID, rule.Name)
	go s.BroadcastNetwork(rule.NetworkID)
	writeJSON(w, http.StatusOK, rule)
}

func (s *Server) handleDeleteACL(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteACLRule(id); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, s.currentUser(r), "acl.delete", "acl", id, "")
	go s.BroadcastNetwork("")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListFlows(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.FlowFilter{
		NetworkID: q.Get("network_id"),
		Action:    q.Get("action"),
		Query:     q.Get("q"),
	}
	if a := q.Get("active"); a == "true" || a == "1" {
		v := true
		f.Active = &v
	} else if a == "false" || a == "0" {
		v := false
		f.Active = &v
	}
	if lim, err := strconv.Atoi(q.Get("limit")); err == nil && lim > 0 {
		f.Limit = lim
	}
	flows, err := s.store.ListFlowEvents(f)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if flows == nil {
		flows = []protocol.FlowEvent{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"flows": flows})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	retDays, _ := s.store.GetSetting("audit_retention_days")
	writeJSON(w, http.StatusOK, map[string]any{
		"public_url":              s.publicBaseURL,
		"relay_secret":            s.store.RelaySecret(),
		"audit_retention_days":    retDays,
		"host_domain":             s.store.HostDomain(),
		"require_device_approval": s.store.RequireDeviceApproval(),
		"oidc":                    s.store.GetOIDCConfig(false),
		"version":                 Version,
	})
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	var req struct {
		NewPassword           string            `json:"new_password"`
		AuditRetentionDays    int               `json:"audit_retention_days"`
		HostDomain            *string           `json:"host_domain"`
		RequireDeviceApproval *bool             `json:"require_device_approval"`
		OIDC                  *store.OIDCConfig `json:"oidc"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.NewPassword != "" {
		if err := s.store.SetUserPassword(actor.ID, req.NewPassword); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.audit(r, actor, "settings.password", "user", actor.ID, "password changed")
	}
	if req.AuditRetentionDays > 0 {
		_ = s.store.SetSetting("audit_retention_days", strconv.Itoa(req.AuditRetentionDays))
	}
	if req.HostDomain != nil {
		dom := strings.TrimSpace(*req.HostDomain)
		if dom == "" {
			dom = "pg"
		}
		_ = s.store.SetSetting("host_domain", dom)
		s.store.BumpConfigVersion()
		go s.BroadcastNetwork("")
	}
	if req.RequireDeviceApproval != nil {
		val := "false"
		if *req.RequireDeviceApproval {
			val = "true"
		}
		_ = s.store.SetSetting("require_device_approval", val)
	}
	if req.OIDC != nil {
		if !store.IsOwnerRole(actor.Role) {
			writeError(w, http.StatusForbidden, "仅 Owner 可修改 OIDC / GitHub 登录配置")
			return
		}
		if err := s.store.SaveOIDCConfig(*req.OIDC); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.audit(r, actor, "settings.oidc", "settings", "oidc", "provider="+req.OIDC.Provider)
	}
	s.audit(r, actor, "settings.update", "settings", "global", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if s.uiFS == nil {
		http.NotFound(w, r)
		return
	}
	clean := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if clean == "" {
		clean = "index.html"
	}
	f, err := s.uiFS.Open(clean)
	if err != nil {
		clean = "index.html"
		f, err = s.uiFS.Open(clean)
		if err != nil {
			http.NotFound(w, r)
			return
		}
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || stat.IsDir() {
		f.Close()
		f, err = s.uiFS.Open("index.html")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		clean = "index.html"
	}
	switch {
	case strings.HasSuffix(clean, ".html"):
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	case strings.HasSuffix(clean, ".js"):
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	case strings.HasSuffix(clean, ".css"):
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case strings.HasSuffix(clean, ".svg"):
		w.Header().Set("Content-Type", "image/svg+xml")
	case strings.HasSuffix(clean, ".png"):
		w.Header().Set("Content-Type", "image/png")
	case strings.HasSuffix(clean, ".json"):
		w.Header().Set("Content-Type", "application/json")
	}
	_, _ = io.Copy(w, f)
}

func extractBearer(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	}
	return ""
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 2<<20))
	if err := dec.Decode(dst); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
