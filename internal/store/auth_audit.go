package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/star5o/peergate/pkg/cidr"
	"github.com/star5o/peergate/pkg/hosts"
	"github.com/star5o/peergate/pkg/protocol"
	"golang.org/x/crypto/bcrypt"
)

// OIDCConfig stores optional OAuth2 / OIDC (including GitHub) login settings.
type OIDCConfig struct {
	Enabled          bool   `json:"enabled"`
	Provider         string `json:"provider"` // github | oidc
	DisplayName      string `json:"display_name"`
	IssuerURL        string `json:"issuer_url"`
	ClientID         string `json:"client_id"`
	ClientSecret     string `json:"client_secret,omitempty"`
	HasClientSecret  bool   `json:"has_client_secret"`
	AllowedDomains   string `json:"allowed_domains"` // comma-separated email domains (optional)
	AutoCreateMember bool   `json:"auto_create_member"`
	DefaultGroupID   string `json:"default_group_id"`
}

// Role helpers: owner > admin > member (visitor treated as member-tier in web portal).

func NormalizeUserRole(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "owner":
		return "owner"
	case "admin":
		return "admin"
	case "member":
		return "member"
	case "visitor":
		return "visitor"
	default:
		return "member"
	}
}

func IsOwnerRole(role string) bool {
	return strings.EqualFold(strings.TrimSpace(role), "owner")
}

func IsAdminRole(role string) bool {
	r := strings.ToLower(strings.TrimSpace(role))
	return r == "owner" || r == "admin"
}

func (s *Store) HostDomain() string {
	if v, err := s.GetSetting("host_domain"); err == nil {
		if d := hosts.SanitizeLabel(v); d != "" {
			return d
		}
	}
	return hosts.DefaultDomain
}

func (s *Store) RequireDeviceApproval() bool {
	v, _ := s.GetSetting("require_device_approval")
	return strings.EqualFold(strings.TrimSpace(v), "true") || v == "1"
}

func (s *Store) GetUser(id string) (*User, error) {
	users, err := s.ListUsers()
	if err != nil {
		return nil, err
	}
	for i := range users {
		if users[i].ID == id {
			return &users[i], nil
		}
	}
	return nil, sql.ErrNoRows
}

func (s *Store) GetUserByUsername(username string) (*User, error) {
	username = strings.TrimSpace(username)
	users, err := s.ListUsers()
	if err != nil {
		return nil, err
	}
	for i := range users {
		if strings.EqualFold(users[i].Username, username) {
			return &users[i], nil
		}
	}
	return nil, sql.ErrNoRows
}

func (s *Store) SetUserPassword(userID, plain string) error {
	if len(plain) < 6 {
		return errors.New("password must be at least 6 characters")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(plain), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(`UPDATE users SET password_hash=? WHERE id=?`, string(hash), userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	if userID == "usr-admin" {
		_ = s.SetSetting("admin_password_hash", string(hash))
	}
	return nil
}

// AuthenticateUser verifies username+password against any enabled user account.
// If username is empty, defaults to "admin" for backward compatibility.
func (s *Store) AuthenticateUser(username, plain string) (*User, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		username = "admin"
	}
	var id, pwHash string
	var dis int
	err := s.db.QueryRow(`SELECT id, password_hash, disabled FROM users WHERE LOWER(username)=LOWER(?)`, username).
		Scan(&id, &pwHash, &dis)
	if err != nil {
		return nil, errors.New("用户名或密码错误")
	}
	if dis != 0 {
		return nil, errors.New("账号已被禁用")
	}
	if pwHash == "" || bcrypt.CompareHashAndPassword([]byte(pwHash), []byte(plain)) != nil {
		return nil, errors.New("用户名或密码错误")
	}
	_, _ = s.db.Exec(`UPDATE users SET last_login_at=? WHERE id=?`, time.Now().Unix(), id)
	return s.GetUser(id)
}

// UpsertOIDCUser finds an existing user by (oidc_provider, oidc_sub) or email/username,
// or creates a new member account if autoCreate is enabled.
func (s *Store) UpsertOIDCUser(provider, sub, username, displayName, email string, autoCreate bool, defaultGroupID string) (*User, error) {
	provider = strings.TrimSpace(strings.ToLower(provider))
	sub = strings.TrimSpace(sub)
	email = strings.TrimSpace(strings.ToLower(email))
	if provider == "" || sub == "" {
		return nil, errors.New("missing OIDC subject")
	}
	var id string
	var dis int
	err := s.db.QueryRow(`SELECT id, disabled FROM users WHERE oidc_provider=? AND oidc_sub=?`, provider, sub).Scan(&id, &dis)
	if err == nil {
		if dis != 0 {
			return nil, errors.New("账号已被禁用")
		}
		_, _ = s.db.Exec(`UPDATE users SET last_login_at=?, email=CASE WHEN ?!='' THEN ? ELSE email END WHERE id=?`,
			time.Now().Unix(), email, email, id)
		return s.GetUser(id)
	}

	// Match existing user by email if bound before.
	if email != "" {
		if err := s.db.QueryRow(`SELECT id, disabled FROM users WHERE LOWER(email)=? AND oidc_sub=''`, email).Scan(&id, &dis); err == nil {
			if dis != 0 {
				return nil, errors.New("账号已被禁用")
			}
			_, _ = s.db.Exec(`UPDATE users SET oidc_provider=?, oidc_sub=?, last_login_at=? WHERE id=?`,
				provider, sub, time.Now().Unix(), id)
			return s.GetUser(id)
		}
	}

	if !autoCreate {
		return nil, errors.New("该 OIDC/GitHub 账号尚未绑定本地用户，且未开启自动注册")
	}

	uname := sanitizeUsername(username)
	if uname == "" {
		uname = "oidc-" + shortID()[:5]
	}
	var cnt int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM users WHERE LOWER(username)=LOWER(?)`, uname).Scan(&cnt)
	if cnt > 0 {
		uname = uname + "-" + shortID()[:4]
	}
	if displayName == "" {
		displayName = uname
	}
	id = "usr-" + shortID()
	now := time.Now().Unix()
	_, err = s.db.Exec(`INSERT INTO users(id, username, display_name, email, role, note, oidc_provider, oidc_sub, disabled, last_login_at, created_at)
		VALUES(?,?,?,?,?,?,?, ?,0,?,?)`,
		id, uname, displayName, email, "member", "通过 "+provider+" 登录自动创建", provider, sub, now, now)
	if err != nil {
		return nil, err
	}
	if defaultGroupID != "" {
		_, _ = s.db.Exec(`INSERT OR IGNORE INTO user_groups(user_id, group_id) VALUES(?,?)`, id, defaultGroupID)
	} else {
		_, _ = s.db.Exec(`INSERT OR IGNORE INTO user_groups(user_id, group_id) VALUES(?,?)`, id, "grp-visitors")
	}
	s.BumpConfigVersion()
	return s.GetUser(id)
}

// Device Approval & Subnet Route Approval

func (s *Store) SetNodeApproved(id string, approved bool) (*Node, error) {
	v := 0
	if approved {
		v = 1
	}
	res, err := s.db.Exec(`UPDATE nodes SET approved=? WHERE id=?`, v, id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, sql.ErrNoRows
	}
	s.BumpConfigVersion()
	return s.GetNode(id)
}

func (s *Store) ApproveNodeRoutes(id string, routes []string) (*Node, error) {
	clean, err := cidr.ValidateSubnetRoutes(routes)
	if err != nil {
		return nil, err
	}
	if clean == nil {
		clean = []string{}
	}
	raw, _ := json.Marshal(clean)
	res, err := s.db.Exec(`UPDATE nodes SET approved_routes_json=? WHERE id=?`, string(raw), id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, sql.ErrNoRows
	}
	s.BumpConfigVersion()
	return s.GetNode(id)
}

func nodeOwnsSubnet(approvedRoutes []string, ruleCIDR string) bool {
	rp, err := netip.ParsePrefix(strings.TrimSpace(ruleCIDR))
	if err != nil || !rp.Addr().Is4() {
		return false
	}
	rp = rp.Masked()
	for _, r := range approvedRoutes {
		ap, err := netip.ParsePrefix(strings.TrimSpace(r))
		if err != nil || !ap.Addr().Is4() {
			continue
		}
		ap = ap.Masked()
		if ap.Overlaps(rp) {
			return true
		}
	}
	return false
}

func allowedSubnetsForPeer(src, peer Node, rules []ACLRule, defaultAction string, userGroupIDs map[string][]string) ([]string, string) {
	if len(peer.ApprovedRoutes) == 0 {
		return nil, ""
	}
	var allowed []string
	var portParts []string
	nodeAccess := allowedSummary(src, peer, rules, defaultAction, userGroupIDs)
	for _, route := range peer.ApprovedRoutes {
		rp, err := netip.ParsePrefix(route)
		if err != nil {
			continue
		}
		rp = rp.Masked()
		// Evaluate explicit CIDR rules targeting this subnet first.
		cidrAllowed := false
		cidrDenied := false
		var rPorts []string
		for _, r := range rules {
			if !matchSelector(r.SrcType, r.SrcID, src, userGroupIDs) {
				continue
			}
			if r.DstType == "cidr" {
				dp, err := netip.ParsePrefix(strings.TrimSpace(r.DstID))
				if err != nil || !dp.Masked().Overlaps(rp) {
					continue
				}
				if r.Action == "deny" && (r.Ports == "*" || r.Ports == "") && (r.Protocols == "all" || r.Protocols == "*") {
					if !cidrAllowed {
						cidrDenied = true
					}
					break
				}
				if r.Action == "allow" {
					cidrAllowed = true
					if r.Ports == "" || r.Ports == "*" {
						rPorts = []string{"*"}
					} else {
						rPorts = append(rPorts, r.Ports)
					}
				}
			}
		}
		if cidrDenied {
			continue
		}
		if cidrAllowed {
			allowed = append(allowed, route)
			portParts = append(portParts, rPorts...)
		} else if nodeAccess != "" {
			// If source is already allowed to reach the router node (e.g. admins -> all), inherit its approved routes.
			allowed = append(allowed, route)
			portParts = append(portParts, nodeAccess)
		}
	}
	return allowed, strings.Join(portParts, ",")
}

// Member Self-Service Portal Queries

func (s *Store) ListNodesForUser(userID, networkID string) ([]Node, error) {
	all, err := s.ListNodes(networkID)
	if err != nil {
		return nil, err
	}
	out := make([]Node, 0)
	for _, n := range all {
		if n.UserID == userID {
			out = append(out, n)
		}
	}
	return out, nil
}

func (s *Store) ListInvitesForUser(userID string) ([]Invite, error) {
	all, err := s.ListInvites("")
	if err != nil {
		return nil, err
	}
	out := make([]Invite, 0)
	for _, inv := range all {
		if inv.UserID == userID {
			out = append(out, inv)
		}
	}
	return out, nil
}

func (s *Store) ListFlowsForUser(userID string, f FlowFilter) ([]protocol.FlowEvent, error) {
	myNodes, err := s.ListNodesForUser(userID, f.NetworkID)
	if err != nil {
		return nil, err
	}
	owned := make(map[string]struct{}, len(myNodes))
	for _, n := range myNodes {
		owned[n.ID] = struct{}{}
	}
	if len(owned) == 0 {
		return []protocol.FlowEvent{}, nil
	}
	all, err := s.ListFlowEvents(f)
	if err != nil {
		return nil, err
	}
	out := make([]protocol.FlowEvent, 0)
	for _, ev := range all {
		if _, ok := owned[ev.SrcNodeID]; ok {
			out = append(out, ev)
			continue
		}
		if _, ok := owned[ev.DstNodeID]; ok {
			out = append(out, ev)
		}
	}
	return out, nil
}

// ListPermittedPeersForUser returns every active target peer a member is allowed to access based on their user/groups ACL.
func (s *Store) ListPermittedPeersForUser(userID, networkID string) ([]protocol.PeerInfo, error) {
	if networkID == "" {
		networkID = "net-default"
	}
	u, err := s.GetUser(userID)
	if err != nil {
		return nil, err
	}
	netObj, err := s.GetNetwork(networkID)
	if err != nil {
		return nil, err
	}
	allNodes, err := s.ListNodes(networkID)
	if err != nil {
		return nil, err
	}
	rules, err := s.ListACLRules(networkID)
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	activeRules := make([]ACLRule, 0, len(rules))
	for _, r := range rules {
		if r.Enabled && (r.ExpiresAt == 0 || now <= r.ExpiresAt) {
			activeRules = append(activeRules, r)
		}
	}
	userGroupIDs := s.loadUserGroupIDs()
	// Synthetic representative node for this user to compute ACL visibility even before they enroll their first device.
	probeSrc := Node{ID: "probe-" + u.ID, UserID: u.ID, Role: u.Role, NetworkID: networkID}
	myNodes, _ := s.ListNodesForUser(userID, networkID)
	hostDomain := s.HostDomain()

	seen := map[string]struct{}{}
	out := make([]protocol.PeerInfo, 0)
	for _, peer := range allNodes {
		if peer.Disabled || !peer.Approved || (peer.ExpiresAt > 0 && now > peer.ExpiresAt) || peer.UserID == userID {
			continue
		}
		ports := allowedSummary(probeSrc, peer, activeRules, netObj.DefaultAction, userGroupIDs)
		subnets, subPorts := allowedSubnetsForPeer(probeSrc, peer, activeRules, netObj.DefaultAction, userGroupIDs)
		// Also check node-specific ACL rules if user already owns nodes.
		for _, mn := range myNodes {
			if !mn.Approved || mn.Disabled {
				continue
			}
			if p2 := allowedSummary(mn, peer, activeRules, netObj.DefaultAction, userGroupIDs); p2 != "" && ports == "" {
				ports = p2
			}
			if s2, sp2 := allowedSubnetsForPeer(mn, peer, activeRules, netObj.DefaultAction, userGroupIDs); len(s2) > len(subnets) {
				subnets = s2
				if subPorts == "" {
					subPorts = sp2
				}
			}
		}
		if ports == "" && len(subnets) == 0 {
			continue
		}
		if ports == "" {
			ports = subPorts
		}
		if _, dup := seen[peer.ID]; dup {
			continue
		}
		seen[peer.ID] = struct{}{}
		out = append(out, protocol.PeerInfo{
			NodeID:         peer.ID,
			Name:           peer.Name,
			Hostname:       hosts.Hostname(peer.Name, hostDomain),
			UserID:         peer.UserID,
			Username:       peer.Username,
			Groups:         peer.GroupNames,
			OverlayIP:      peer.OverlayIP,
			ApprovedRoutes: subnets,
			Online:         peer.Online,
			OS:             peer.OS,
			Role:           peer.Role,
			AllowedPorts:   ports,
		})
	}
	return out, nil
}

// Admin Operation Audit Logs

func (s *Store) RecordAudit(entry AuditLog) {
	if entry.ID == "" {
		entry.ID = "aud-" + shortID()
	}
	if entry.CreatedAt == 0 {
		entry.CreatedAt = time.Now().Unix()
	}
	_, _ = s.db.Exec(`INSERT INTO audit_logs(id, actor_user_id, actor_name, actor_role, action, target_type, target_id, detail, remote_ip, created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)`,
		entry.ID, entry.ActorUserID, entry.ActorName, entry.ActorRole, entry.Action,
		entry.TargetType, entry.TargetID, entry.Detail, entry.RemoteIP, entry.CreatedAt)
}

func (s *Store) ListAuditLogs(query string, limit int) ([]AuditLog, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	q := `SELECT id, actor_user_id, actor_name, actor_role, action, target_type, target_id, detail, remote_ip, created_at FROM audit_logs`
	var args []any
	if qs := strings.TrimSpace(query); qs != "" {
		like := "%" + qs + "%"
		q += ` WHERE actor_name LIKE ? OR action LIKE ? OR target_type LIKE ? OR target_id LIKE ? OR detail LIKE ? OR remote_ip LIKE ?`
		args = append(args, like, like, like, like, like, like)
	}
	q += fmt.Sprintf(` ORDER BY created_at DESC LIMIT %d`, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AuditLog, 0)
	for rows.Next() {
		var a AuditLog
		if err := rows.Scan(&a.ID, &a.ActorUserID, &a.ActorName, &a.ActorRole, &a.Action,
			&a.TargetType, &a.TargetID, &a.Detail, &a.RemoteIP, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// OIDC / GitHub OAuth2 Settings

func (s *Store) GetOIDCConfig(includeSecret bool) OIDCConfig {
	get := func(k string) string {
		v, _ := s.GetSetting(k)
		return v
	}
	sec := get("oidc_client_secret")
	cfg := OIDCConfig{
		Enabled:          strings.EqualFold(get("oidc_enabled"), "true"),
		Provider:         get("oidc_provider"),
		DisplayName:      get("oidc_display_name"),
		IssuerURL:        get("oidc_issuer_url"),
		ClientID:         get("oidc_client_id"),
		HasClientSecret:  sec != "",
		AllowedDomains:   get("oidc_allowed_domains"),
		AutoCreateMember: strings.EqualFold(get("oidc_auto_create"), "true"),
		DefaultGroupID:   get("oidc_default_group_id"),
	}
	if cfg.Provider == "" {
		cfg.Provider = "github"
	}
	if cfg.DisplayName == "" {
		if cfg.Provider == "github" {
			cfg.DisplayName = "GitHub"
		} else {
			cfg.DisplayName = "OIDC SSO"
		}
	}
	if includeSecret {
		cfg.ClientSecret = sec
	}
	return cfg
}

func (s *Store) SaveOIDCConfig(cfg OIDCConfig) error {
	bstr := func(b bool) string {
		if b {
			return "true"
		}
		return "false"
	}
	prov := strings.ToLower(strings.TrimSpace(cfg.Provider))
	if prov != "github" && prov != "oidc" {
		prov = "github"
	}
	_ = s.SetSetting("oidc_enabled", bstr(cfg.Enabled))
	_ = s.SetSetting("oidc_provider", prov)
	_ = s.SetSetting("oidc_display_name", strings.TrimSpace(cfg.DisplayName))
	_ = s.SetSetting("oidc_issuer_url", strings.TrimRight(strings.TrimSpace(cfg.IssuerURL), "/"))
	_ = s.SetSetting("oidc_client_id", strings.TrimSpace(cfg.ClientID))
	if strings.TrimSpace(cfg.ClientSecret) != "" {
		_ = s.SetSetting("oidc_client_secret", strings.TrimSpace(cfg.ClientSecret))
	}
	_ = s.SetSetting("oidc_allowed_domains", strings.TrimSpace(cfg.AllowedDomains))
	_ = s.SetSetting("oidc_auto_create", bstr(cfg.AutoCreateMember))
	_ = s.SetSetting("oidc_default_group_id", strings.TrimSpace(cfg.DefaultGroupID))
	return nil
}
