package localapi

import (
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/star5o/peergate/pkg/engine"
	"github.com/star5o/peergate/pkg/updater"
	"github.com/star5o/peergate/web/desktop"
)

// Server exposes PeerGate's local control REST API and Magpie-style Desktop UI on loopback.
type Server struct {
	eng       *engine.Engine
	uiFS      fs.FS
	onRestart func()
}

// New creates a new local API server bound to eng.
func New(eng *engine.Engine) *Server {
	return &Server{
		eng:  eng,
		uiFS: desktop.AssetsFS(),
	}
}

// SetRestartFunc registers a callback invoked by POST /api/restart to gracefully exit the
// daemon process so the OS service manager (launchd / systemd / Windows SCM) respawns it
// into an updated binary without requiring a second privilege prompt.
func (s *Server) SetRestartFunc(fn func()) {
	s.onRestart = fn
}

// AssetsHandler returns an HTTP handler serving the embedded Magpie-style Desktop UI.
func AssetsHandler() http.Handler {
	s := &Server{uiFS: desktop.AssetsFS()}
	return http.HandlerFunc(s.handleAssets)
}

// Handler returns the HTTP router for both CLI control and Magpie Desktop UI.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("POST /api/up", s.handleUp)
	mux.HandleFunc("POST /api/down", s.handleDown)
	mux.HandleFunc("POST /api/join", s.handleJoin)
	mux.HandleFunc("POST /api/mode", s.handleMode)
	mux.HandleFunc("POST /api/probe", s.handleProbe)
	mux.HandleFunc("POST /api/routes", s.handleRoutes)
	mux.HandleFunc("POST /api/hosts", s.handleHosts)
	mux.HandleFunc("POST /api/jump-relay", s.handleJumpRelay)
	mux.HandleFunc("POST /api/upstream-proxy", s.handleUpstreamProxy)
	mux.HandleFunc("POST /api/restart", s.handleRestart)
	mux.HandleFunc("GET /api/update", s.handleUpdateCheck)
	mux.HandleFunc("GET /api/flows", s.handleFlows)
	mux.HandleFunc("/", s.handleAssets)
	return mux
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.eng.Status())
}

func (s *Server) handleUp(w http.ResponseWriter, r *http.Request) {
	if err := s.eng.Start(context.Background()); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, s.eng.Status())
}

func (s *Server) handleDown(w http.ResponseWriter, r *http.Request) {
	s.eng.Stop()
	writeJSON(w, http.StatusOK, s.eng.Status())
}

func (s *Server) handleJoin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ServerURL   string `json:"server_url"`
		Code        string `json:"code"`
		Name        string `json:"name"`
		PreferredIP string `json:"preferred_ip"`
		AutoStart   bool   `json:"auto_start"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.eng.Stop()
	bundle, err := s.eng.Join(r.Context(), req.ServerURL, req.Code, req.Name, req.PreferredIP)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.AutoStart {
		if err := s.eng.Start(context.Background()); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"joined":      true,
				"start_error": err.Error(),
				"config":      bundle,
				"status":      s.eng.Status(),
			})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"joined": true,
		"config": bundle,
		"status": s.eng.Status(),
	})
}

func (s *Server) handleMode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode    string  `json:"mode"`
		RelayID *string `json:"relay_id,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.RelayID != nil {
		if err := s.eng.SetPreferredRelay(*req.RelayID); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	if req.Mode != "" {
		if err := s.eng.SetMode(req.Mode); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	writeJSON(w, http.StatusOK, s.eng.Status())
}

func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request) {
	s.eng.TriggerProbe()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleRoutes(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Routes []string `json:"routes"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.eng.SetAdvertisedRoutes(req.Routes); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, s.eng.Status())
}

func (s *Server) handleHosts(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.eng.SetManageHosts(req.Enabled); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, s.eng.Status())
}

func (s *Server) handleJumpRelay(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.eng.SetJumpRelayWanted(req.Enabled); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, s.eng.Status())
}

func (s *Server) handleUpstreamProxy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Proxy     string `json:"proxy"`
		File      string `json:"file"`
		Reconnect bool   `json:"reconnect"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.eng.SetUpstreamProxy(req.Proxy, req.File, req.Reconnect); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, s.eng.Status())
}

func (s *Server) handleFlows(w http.ResponseWriter, r *http.Request) {
	snap := s.eng.Status()
	writeJSON(w, http.StatusOK, map[string]any{"flows": snap.ActiveFlows})
}

func (s *Server) handleRestart(w http.ResponseWriter, r *http.Request) {
	if s.onRestart == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "restart not supported in embedded mode"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"restarting": true, "version": engine.Version})
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}
	fn := s.onRestart
	go func() {
		time.Sleep(120 * time.Millisecond)
		fn()
	}()
}

func (s *Server) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	component := strings.TrimSpace(r.URL.Query().Get("component"))
	if component == "" {
		component = "cli"
	}
	force := r.URL.Query().Get("force") == "1" || r.URL.Query().Get("force") == "true"
	serverURL := ""
	if s.eng != nil {
		serverURL = s.eng.Status().ServerURL
	}
	info, err := updater.CheckWithServer(r.Context(), serverURL, engine.Version, component, force)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleAssets(w http.ResponseWriter, r *http.Request) {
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
	switch {
	case strings.HasSuffix(clean, ".html"):
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	case strings.HasSuffix(clean, ".css"):
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case strings.HasSuffix(clean, ".js"):
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	case strings.HasSuffix(clean, ".svg"):
		w.Header().Set("Content-Type", "image/svg+xml")
	}
	_, _ = io.Copy(w, f)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
