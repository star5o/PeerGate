package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/star5o/peergate/pkg/cidr"
	"github.com/star5o/peergate/pkg/hosts"
	"github.com/star5o/peergate/pkg/protocol"
	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

// ErrNodeRejected indicates a node is permanently rejected (disabled or expired) and should be kicked.
var ErrNodeRejected = errors.New("node is disabled or expired")

// Domain models stored in SQLite and returned by Control Plane REST APIs.

type Network struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	CIDR          string `json:"cidr"`
	DefaultAction string `json:"default_action"` // deny | allow
	Description   string `json:"description"`
	Warning       string `json:"warning,omitempty"`
	NodeCount     int    `json:"node_count"`
	OnlineCount   int    `json:"online_count"`
	CreatedAt     int64  `json:"created_at"`
	UpdatedAt     int64  `json:"updated_at"`
}

type User struct {
	ID           string   `json:"id"`
	Username     string   `json:"username"`
	DisplayName  string   `json:"display_name"`
	Email        string   `json:"email,omitempty"`
	Role         string   `json:"role"` // owner | admin | member | visitor
	Note         string   `json:"note"`
	HasPassword  bool     `json:"has_password"`
	OIDCProvider string   `json:"oidc_provider,omitempty"`
	OIDCSub      string   `json:"oidc_sub,omitempty"`
	Disabled     bool     `json:"disabled"`
	GroupIDs     []string `json:"group_ids"`
	GroupNames   []string `json:"group_names"`
	LastLoginAt  int64    `json:"last_login_at"`
	CreatedAt    int64    `json:"created_at"`
}

type Group struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Description   string   `json:"description"`
	AllowedRelays []string `json:"allowed_relays"` // empty = all relays; "lan" = LAN/jump relays only; "none" = no relays; or explicit relay IDs
	DisableDirect bool     `json:"disable_direct"` // true = force relay-only (no direct LAN probing/endpoints)
	MemberCount   int      `json:"member_count"`
	CreatedAt     int64    `json:"created_at"`
}

type Node struct {
	ID               string                   `json:"id"`
	NetworkID        string                   `json:"network_id"`
	UserID           string                   `json:"user_id"`
	Username         string                   `json:"username"`
	DisplayName      string                   `json:"display_name"`
	GroupNames       []string                 `json:"group_names"`
	Name             string                   `json:"name"`
	Hostname         string                   `json:"hostname"`
	Role             string                   `json:"role"` // owner | admin | server | member | visitor
	OverlayIP        string                   `json:"overlay_ip"`
	PubKey           string                   `json:"pub_key"`
	NodeToken        string                   `json:"-"` // never exposed in list APIs
	DirectEndpoints  []string                 `json:"direct_endpoints"`
	AdvertisedRoutes []string                 `json:"advertised_routes"`
	ApprovedRoutes   []string                 `json:"approved_routes"`
	OS               string                   `json:"os"`
	Arch             string                   `json:"arch"`
	Version          string                   `json:"version"`
	Mode             string                   `json:"mode"`
	Online           bool                     `json:"online"`
	Approved         bool                     `json:"approved"`
	PrimaryPath      string                   `json:"primary_path"`
	AvgRTTMs         float64                  `json:"avg_rtt_ms"`
	TxBytes          uint64                   `json:"tx_bytes"`
	RxBytes          uint64                   `json:"rx_bytes"`
	PeerStates       []protocol.PeerPathState `json:"peer_states"`
	RelayEnabled     bool                     `json:"relay_enabled"`
	RelaySecret      string                   `json:"-"` // per-node HMAC secret, never exposed in list APIs
	RelayUDPPort     int                      `json:"relay_udp_port,omitempty"`
	RelayWSSPort     int                      `json:"relay_wss_port,omitempty"`
	RelayPriority    int                      `json:"relay_priority,omitempty"`
	RelayCertSHA256  string                   `json:"relay_cert_sha256,omitempty"`
	RelayActive      bool                     `json:"relay_active"`
	LastSeen         int64                    `json:"last_seen"`
	ExpiresAt        int64                    `json:"expires_at"` // 0 = never
	Disabled         bool                     `json:"disabled"`
	CreatedAt        int64                    `json:"created_at"`
}

type Invite struct {
	ID           string `json:"id"`
	Code         string `json:"code"`
	NetworkID    string `json:"network_id"`
	UserID       string `json:"user_id"`
	Username     string `json:"username"`
	GroupID      string `json:"group_id"`
	GroupName    string `json:"group_name"`
	NamePrefix   string `json:"name_prefix"`
	Role         string `json:"role"`
	MaxUses      int    `json:"max_uses"`
	UsedCount    int    `json:"used_count"`
	NodeTTLHours int    `json:"node_ttl_hours"` // 0 = never expires
	AutoApprove  bool   `json:"auto_approve"`
	ExpiresAt    int64  `json:"expires_at"`
	Note         string `json:"note"`
	CreatedAt    int64  `json:"created_at"`
}

type AuditLog struct {
	ID          string `json:"id"`
	ActorUserID string `json:"actor_user_id"`
	ActorName   string `json:"actor_name"`
	ActorRole   string `json:"actor_role"`
	Action      string `json:"action"`
	TargetType  string `json:"target_type"`
	TargetID    string `json:"target_id"`
	Detail      string `json:"detail"`
	RemoteIP    string `json:"remote_ip"`
	CreatedAt   int64  `json:"created_at"`
}

type ACLRule struct {
	ID        string `json:"id"`
	NetworkID string `json:"network_id"`
	Name      string `json:"name"`
	Priority  int    `json:"priority"`
	Enabled   bool   `json:"enabled"`
	Action    string `json:"action"`   // allow | deny
	SrcType   string `json:"src_type"` // all | group | user | node
	SrcID     string `json:"src_id"`
	DstType   string `json:"dst_type"` // all | group | user | node
	DstID     string `json:"dst_id"`
	Protocols string `json:"protocols"` // all | tcp | udp | icmp | tcp,udp
	Ports     string `json:"ports"`     // * | 22,80,443,8000-8090
	Note      string `json:"note"`
	ExpiresAt int64  `json:"expires_at"` // 0 = never
	CreatedAt int64  `json:"created_at"`
}

type FlowFilter struct {
	NetworkID string
	Active    *bool
	Action    string // allowed | blocked | ""
	Query     string // matches src/dst name/ip/port
	Limit     int
}

type Store struct {
	db *sql.DB
}

// Open initializes the SQLite database with WAL mode and runs migrations + initial seeding.
func Open(dbPath string, defaultCIDR string, publicBaseURL string) (*Store, error) {
	dsn := dbPath
	if dsn != ":memory:" && !strings.Contains(dsn, "?") {
		dsn += "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite single-writer safety

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.seed(defaultCIDR, publicBaseURL); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	schema := `
CREATE TABLE IF NOT EXISTS settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS networks (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	cidr TEXT NOT NULL,
	default_action TEXT NOT NULL DEFAULT 'deny',
	description TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY,
	username TEXT NOT NULL UNIQUE,
	display_name TEXT NOT NULL DEFAULT '',
	role TEXT NOT NULL DEFAULT 'member',
	note TEXT NOT NULL DEFAULT '',
	disabled INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS groups (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	description TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS user_groups (
	user_id TEXT NOT NULL,
	group_id TEXT NOT NULL,
	PRIMARY KEY (user_id, group_id)
);
CREATE TABLE IF NOT EXISTS nodes (
	id TEXT PRIMARY KEY,
	network_id TEXT NOT NULL,
	user_id TEXT NOT NULL DEFAULT '',
	name TEXT NOT NULL,
	role TEXT NOT NULL DEFAULT 'member',
	overlay_ip TEXT NOT NULL,
	pub_key TEXT NOT NULL UNIQUE,
	node_token TEXT NOT NULL UNIQUE,
	direct_endpoints_json TEXT NOT NULL DEFAULT '[]',
	os TEXT NOT NULL DEFAULT '',
	arch TEXT NOT NULL DEFAULT '',
	version TEXT NOT NULL DEFAULT '',
	mode TEXT NOT NULL DEFAULT 'auto',
	online INTEGER NOT NULL DEFAULT 0,
	primary_path TEXT NOT NULL DEFAULT 'offline',
	avg_rtt_ms REAL NOT NULL DEFAULT 0,
	tx_bytes INTEGER NOT NULL DEFAULT 0,
	rx_bytes INTEGER NOT NULL DEFAULT 0,
	peer_states_json TEXT NOT NULL DEFAULT '[]',
	last_seen INTEGER NOT NULL DEFAULT 0,
	expires_at INTEGER NOT NULL DEFAULT 0,
	disabled INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	UNIQUE(network_id, overlay_ip)
);
CREATE TABLE IF NOT EXISTS invites (
	id TEXT PRIMARY KEY,
	code TEXT NOT NULL UNIQUE,
	network_id TEXT NOT NULL,
	user_id TEXT NOT NULL DEFAULT '',
	group_id TEXT NOT NULL DEFAULT '',
	name_prefix TEXT NOT NULL DEFAULT '',
	role TEXT NOT NULL DEFAULT 'visitor',
	max_uses INTEGER NOT NULL DEFAULT 1,
	used_count INTEGER NOT NULL DEFAULT 0,
	node_ttl_hours INTEGER NOT NULL DEFAULT 0,
	expires_at INTEGER NOT NULL DEFAULT 0,
	note TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS relays (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	region TEXT NOT NULL,
	priority INTEGER NOT NULL DEFAULT 50,
	udp_addr TEXT NOT NULL DEFAULT '',
	wss_url TEXT NOT NULL DEFAULT '',
	cert_sha256 TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS acl_rules (
	id TEXT PRIMARY KEY,
	network_id TEXT NOT NULL,
	name TEXT NOT NULL,
	priority INTEGER NOT NULL DEFAULT 100,
	enabled INTEGER NOT NULL DEFAULT 1,
	action TEXT NOT NULL DEFAULT 'allow',
	src_type TEXT NOT NULL,
	src_id TEXT NOT NULL DEFAULT '',
	dst_type TEXT NOT NULL,
	dst_id TEXT NOT NULL DEFAULT '',
	protocols TEXT NOT NULL DEFAULT 'all',
	ports TEXT NOT NULL DEFAULT '*',
	note TEXT NOT NULL DEFAULT '',
	expires_at INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS flow_logs (
	flow_key TEXT PRIMARY KEY,
	network_id TEXT NOT NULL,
	src_node_id TEXT NOT NULL DEFAULT '',
	src_name TEXT NOT NULL DEFAULT '',
	src_ip TEXT NOT NULL DEFAULT '',
	dst_node_id TEXT NOT NULL DEFAULT '',
	dst_name TEXT NOT NULL DEFAULT '',
	dst_ip TEXT NOT NULL DEFAULT '',
	protocol TEXT NOT NULL DEFAULT '',
	dst_port INTEGER NOT NULL DEFAULT 0,
	action TEXT NOT NULL DEFAULT 'allowed',
	rule_name TEXT NOT NULL DEFAULT '',
	path_type TEXT NOT NULL DEFAULT '',
	bytes_tx INTEGER NOT NULL DEFAULT 0,
	bytes_rx INTEGER NOT NULL DEFAULT 0,
	packets INTEGER NOT NULL DEFAULT 0,
	started_at INTEGER NOT NULL DEFAULT 0,
	last_seen INTEGER NOT NULL DEFAULT 0,
	active INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_flows_net_last ON flow_logs(network_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_flows_net_active ON flow_logs(network_id, active);
CREATE TABLE IF NOT EXISTS audit_logs (
	id TEXT PRIMARY KEY,
	actor_user_id TEXT NOT NULL DEFAULT '',
	actor_name TEXT NOT NULL DEFAULT '',
	actor_role TEXT NOT NULL DEFAULT '',
	action TEXT NOT NULL,
	target_type TEXT NOT NULL DEFAULT '',
	target_id TEXT NOT NULL DEFAULT '',
	detail TEXT NOT NULL DEFAULT '',
	remote_ip TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
CREATE TABLE IF NOT EXISTS peer_route_policies (
	id TEXT PRIMARY KEY,
	network_id TEXT NOT NULL,
	node_a_id TEXT NOT NULL,
	node_b_id TEXT NOT NULL,
	mode TEXT NOT NULL,
	relay_id TEXT NOT NULL DEFAULT '',
	comment TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_peer_route_pair ON peer_route_policies(network_id, node_a_id, node_b_id);
`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	// Idempotent schema upgrades for existing databases.
	cols := []struct{ table, col, def string }{
		{"users", "password_hash", "TEXT NOT NULL DEFAULT ''"},
		{"users", "email", "TEXT NOT NULL DEFAULT ''"},
		{"users", "oidc_provider", "TEXT NOT NULL DEFAULT ''"},
		{"users", "oidc_sub", "TEXT NOT NULL DEFAULT ''"},
		{"users", "last_login_at", "INTEGER NOT NULL DEFAULT 0"},
		{"nodes", "approved", "INTEGER NOT NULL DEFAULT 1"},
		{"nodes", "advertised_routes_json", "TEXT NOT NULL DEFAULT '[]'"},
		{"nodes", "approved_routes_json", "TEXT NOT NULL DEFAULT '[]'"},
		{"nodes", "relay_enabled", "INTEGER NOT NULL DEFAULT 0"},
		{"nodes", "relay_secret", "TEXT NOT NULL DEFAULT ''"},
		{"nodes", "relay_udp_port", "INTEGER NOT NULL DEFAULT 31821"},
		{"nodes", "relay_wss_port", "INTEGER NOT NULL DEFAULT 31444"},
		{"nodes", "relay_priority", "INTEGER NOT NULL DEFAULT 20"},
		{"nodes", "relay_cert_sha256", "TEXT NOT NULL DEFAULT ''"},
		{"nodes", "relay_active", "INTEGER NOT NULL DEFAULT 0"},
		{"invites", "auto_approve", "INTEGER NOT NULL DEFAULT 0"},
		{"groups", "allowed_relays_json", "TEXT NOT NULL DEFAULT '[]'"},
		{"groups", "disable_direct", "INTEGER NOT NULL DEFAULT 0"},
	}
	for _, c := range cols {
		if err := s.ensureColumn(c.table, c.col, c.def); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ensureColumn(table, col, def string) error {
	rows, err := s.db.Query(fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return err
	}
	found := false
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk) == nil && name == col {
			found = true
		}
	}
	rows.Close()
	if found {
		return nil
	}
	_, err = s.db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, col, def))
	return err
}

func (s *Store) seed(defaultCIDR, publicBaseURL string) error {
	now := time.Now().Unix()

	if _, err := s.GetSetting("jwt_secret"); err != nil {
		_ = s.SetSetting("jwt_secret", randomHex(32))
	}
	if _, err := s.GetSetting("relay_secret"); err != nil {
		_ = s.SetSetting("relay_secret", randomHex(32))
	}
	if _, err := s.GetSetting("config_version"); err != nil {
		_ = s.SetSetting("config_version", "1")
	}
	if _, err := s.GetSetting("audit_retention_days"); err != nil {
		_ = s.SetSetting("audit_retention_days", "30")
	}
	if _, err := s.GetSetting("host_domain"); err != nil {
		_ = s.SetSetting("host_domain", hosts.DefaultDomain)
	}
	if _, err := s.GetSetting("require_device_approval"); err != nil {
		_ = s.SetSetting("require_device_approval", "false")
	}

	// Ensure default owner user exists (and promote legacy usr-admin to owner if no owner exists).
	var userCount int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&userCount)
	if userCount == 0 {
		_, err := s.db.Exec(`INSERT INTO users(id, username, display_name, role, note, disabled, created_at) VALUES(?,?,?,?,?,0,?)`,
			"usr-admin", "admin", "管理员", "owner", "默认网络所有者", now)
		if err != nil {
			return err
		}
		_, _ = s.db.Exec(`INSERT INTO groups(id, name, description, created_at) VALUES(?,?,?,?)`,
			"grp-admins", "admins", "管理员组（拥有全网访问权限）", now)
		_, _ = s.db.Exec(`INSERT INTO groups(id, name, description, created_at) VALUES(?,?,?,?)`,
			"grp-servers", "servers", "服务器与计算节点（GPU 服务器、工作站等）", now)
		_, _ = s.db.Exec(`INSERT INTO groups(id, name, description, created_at) VALUES(?,?,?,?)`,
			"grp-visitors", "visitors", "协作者与受限访客组（按 ACL 规则访问）", now)
		_, _ = s.db.Exec(`INSERT OR IGNORE INTO user_groups(user_id, group_id) VALUES('usr-admin','grp-admins')`)
	} else {
		var ownerCount int
		_ = s.db.QueryRow(`SELECT COUNT(*) FROM users WHERE role='owner'`).Scan(&ownerCount)
		if ownerCount == 0 {
			_, _ = s.db.Exec(`UPDATE users SET role='owner' WHERE id='usr-admin'`)
		}
	}
	// Sync legacy admin_password_hash into usr-admin if usr-admin has no password_hash yet.
	if legacyHash, err := s.GetSetting("admin_password_hash"); err == nil && legacyHash != "" {
		_, _ = s.db.Exec(`UPDATE users SET password_hash=? WHERE id='usr-admin' AND password_hash=''`, legacyHash)
	}

	// Ensure default network exists with validated private CIDR.
	var netCount int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM networks`).Scan(&netCount)
	if netCount == 0 {
		c := strings.TrimSpace(defaultCIDR)
		if c == "" {
			c = "10.8.0.0/24"
		}
		info, err := cidr.Validate(c)
		if err != nil {
			info, _ = cidr.Validate("10.8.0.0/24")
		}
		_, err = s.db.Exec(`INSERT INTO networks(id, name, cidr, default_action, description, created_at, updated_at) VALUES(?,?,?,?,?,?,?)`,
			"net-default", "主网络", info.CIDR, "deny", "默认零信任私有组网（可自定义任意私网 CIDR）", now, now)
		if err != nil {
			return err
		}
		// Seed explicit default admin ACL rules (admin<->admin and admin->servers) so visitors stay invisible by default.
		_, _ = s.db.Exec(`INSERT INTO acl_rules(id, network_id, name, priority, enabled, action, src_type, src_id, dst_type, dst_id, protocols, ports, note, expires_at, created_at)
			VALUES(?,?,?,?,1,'allow','group','grp-admins','group','grp-admins','all','*','管理员个人设备间全端口互通（对访客默认隐身）',0,?)`,
			"acl-admin-all", "net-default", "管理员设备互通", 10, now)
		_, _ = s.db.Exec(`INSERT INTO acl_rules(id, network_id, name, priority, enabled, action, src_type, src_id, dst_type, dst_id, protocols, ports, note, expires_at, created_at)
			VALUES(?,?,?,?,1,'allow','group','grp-admins','group','grp-servers','all','*','管理员可访问全部服务器节点',0,?)`,
			"acl-admin-servers", "net-default", "管理员访问服务器", 12, now)
	}

	// Ensure control-plane built-in fallback WSS relay entry exists.
	var relayCount int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM relays`).Scan(&relayCount)
	if relayCount == 0 {
		wssURL := "wss://pg.example.com/ws/relay"
		if publicBaseURL != "" {
			u := strings.TrimRight(publicBaseURL, "/")
			if strings.HasPrefix(u, "https://") {
				wssURL = "wss://" + strings.TrimPrefix(u, "https://") + "/ws/relay"
			} else if strings.HasPrefix(u, "http://") {
				wssURL = "ws://" + strings.TrimPrefix(u, "http://") + "/ws/relay"
			}
		}
		_, _ = s.db.Exec(`INSERT INTO relays(id, name, region, priority, udp_addr, wss_url, cert_sha256, enabled, created_at) VALUES(?,?,?,?,?,?,?,1,?)`,
			"relay-builtin-wss", "控制面内置备用中继 (WSS)", "fallback", 90, "", wssURL, "", now)
	}
	return nil
}

// Settings helpers

func (s *Store) GetSetting(key string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	return v, err
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func (s *Store) BumpConfigVersion() int64 {
	tx, err := s.db.Begin()
	if err == nil {
		var cur int64 = 1
		var v string
		if tx.QueryRow(`SELECT value FROM settings WHERE key='config_version'`).Scan(&v) == nil {
			fmt.Sscanf(v, "%d", &cur)
		}
		next := cur + 1
		if _, werr := tx.Exec(`INSERT INTO settings(key, value) VALUES('config_version', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, fmt.Sprintf("%d", next)); werr == nil {
			if cerr := tx.Commit(); cerr == nil {
				return next
			}
		}
		_ = tx.Rollback()
	}
	var cur int64 = 1
	if v, err := s.GetSetting("config_version"); err == nil {
		fmt.Sscanf(v, "%d", &cur)
	}
	cur++
	_ = s.SetSetting("config_version", fmt.Sprintf("%d", cur))
	return cur
}

func (s *Store) ConfigVersion() int64 {
	var cur int64 = 1
	if v, err := s.GetSetting("config_version"); err == nil {
		fmt.Sscanf(v, "%d", &cur)
	}
	return cur
}

func (s *Store) RelaySecret() string {
	v, _ := s.GetSetting("relay_secret")
	return v
}

func (s *Store) EnsureAdminPassword(plain string) (string, bool, error) {
	if hash, err := s.GetSetting("admin_password_hash"); err == nil && hash != "" {
		_, _ = s.db.Exec(`UPDATE users SET password_hash=? WHERE id='usr-admin' AND password_hash=''`, hash)
		return "", false, nil
	}
	generated := false
	if strings.TrimSpace(plain) == "" {
		plain = "pg-" + randomHex(8)
		generated = true
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(plain), bcrypt.DefaultCost)
	if err != nil {
		return "", false, err
	}
	if err := s.SetSetting("admin_password_hash", string(hash)); err != nil {
		return "", false, err
	}
	_, _ = s.db.Exec(`UPDATE users SET password_hash=? WHERE id='usr-admin'`, string(hash))
	return plain, generated, nil
}

func (s *Store) VerifyAdminPassword(plain string) bool {
	u, err := s.AuthenticateUser("admin", plain)
	return err == nil && u != nil && IsAdminRole(u.Role)
}

func (s *Store) UpdateAdminPassword(plain string) error {
	return s.SetUserPassword("usr-admin", plain)
}

// Networks (with custom private CIDR support!)

func (s *Store) ListNetworks() ([]Network, error) {
	rows, err := s.db.Query(`
		SELECT n.id, n.name, n.cidr, n.default_action, n.description, n.created_at, n.updated_at,
		       COUNT(nd.id), COALESCE(SUM(CASE WHEN nd.online=1 THEN 1 ELSE 0 END), 0)
		FROM networks n
		LEFT JOIN nodes nd ON nd.network_id = n.id
		GROUP BY n.id
		ORDER BY n.created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Network
	for rows.Next() {
		var n Network
		if err := rows.Scan(&n.ID, &n.Name, &n.CIDR, &n.DefaultAction, &n.Description, &n.CreatedAt, &n.UpdatedAt, &n.NodeCount, &n.OnlineCount); err != nil {
			return nil, err
		}
		if info, err := cidr.Validate(n.CIDR); err == nil {
			n.Warning = info.Warning
		}
		out = append(out, n)
	}
	return out, nil
}

func (s *Store) GetNetwork(id string) (*Network, error) {
	var n Network
	err := s.db.QueryRow(`SELECT id, name, cidr, default_action, description, created_at, updated_at FROM networks WHERE id=?`, id).
		Scan(&n.ID, &n.Name, &n.CIDR, &n.DefaultAction, &n.Description, &n.CreatedAt, &n.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if info, err := cidr.Validate(n.CIDR); err == nil {
		n.Warning = info.Warning
	}
	return &n, nil
}

func (s *Store) CreateNetwork(name, rawCIDR, defaultAction, description string) (*Network, error) {
	info, err := cidr.Validate(rawCIDR)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("network name required")
	}
	if defaultAction != "allow" && defaultAction != "deny" {
		defaultAction = "deny"
	}
	now := time.Now().Unix()
	id := "net-" + shortID()
	_, err = s.db.Exec(`INSERT INTO networks(id, name, cidr, default_action, description, created_at, updated_at) VALUES(?,?,?,?,?,?,?)`,
		id, strings.TrimSpace(name), info.CIDR, defaultAction, strings.TrimSpace(description), now, now)
	if err != nil {
		return nil, err
	}
	// Seed default admin allow rules for the new network (admin<->admin + admin->servers; visitors remain isolated).
	_, _ = s.db.Exec(`INSERT INTO acl_rules(id, network_id, name, priority, enabled, action, src_type, src_id, dst_type, dst_id, protocols, ports, note, expires_at, created_at)
		VALUES(?,?,?,?,1,'allow','group','grp-admins','group','grp-admins','all','*','管理员个人设备间全端口互通',0,?)`,
		"acl-"+shortID(), id, "管理员设备互通", 10, now)
	_, _ = s.db.Exec(`INSERT INTO acl_rules(id, network_id, name, priority, enabled, action, src_type, src_id, dst_type, dst_id, protocols, ports, note, expires_at, created_at)
		VALUES(?,?,?,?,1,'allow','group','grp-admins','group','grp-servers','all','*','管理员可访问全部服务器节点',0,?)`,
		"acl-"+shortID(), id, "管理员访问服务器", 12, now)
	s.BumpConfigVersion()
	return s.GetNetwork(id)
}

// UpdateNetwork updates network name, default_action, description, and optionally migrates CIDR
// (automatically re-allocating overlay IPs of existing nodes if remapNodes=true).
func (s *Store) UpdateNetwork(id, name, rawCIDR, defaultAction, description string, remapNodes bool) (*Network, error) {
	cur, err := s.GetNetwork(id)
	if err != nil {
		return nil, err
	}
	newCIDR := cur.CIDR
	if strings.TrimSpace(rawCIDR) != "" {
		info, err := cidr.Validate(rawCIDR)
		if err != nil {
			return nil, err
		}
		newCIDR = info.CIDR
	}
	if strings.TrimSpace(name) != "" {
		cur.Name = strings.TrimSpace(name)
	}
	if defaultAction == "allow" || defaultAction == "deny" {
		cur.DefaultAction = defaultAction
	}
	cur.Description = strings.TrimSpace(description)

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if newCIDR != cur.CIDR {
		rows, err := tx.Query(`SELECT id, overlay_ip FROM nodes WHERE network_id=? ORDER BY created_at ASC`, id)
		if err != nil {
			return nil, err
		}
		type nodeIP struct{ id, ip string }
		var existing []nodeIP
		for rows.Next() {
			var ni nodeIP
			if err := rows.Scan(&ni.id, &ni.ip); err != nil {
				rows.Close()
				return nil, err
			}
			existing = append(existing, ni)
		}
		rows.Close()

		if len(existing) > 0 && !remapNodes {
			// Ensure every existing node IP fits inside newCIDR.
			for _, ni := range existing {
				if !cidr.Contains(newCIDR, ni.ip) {
					return nil, fmt.Errorf("existing node IP %s does not fit in %s; set remap_nodes=true to re-allocate IPs automatically", ni.ip, newCIDR)
				}
			}
		} else if len(existing) > 0 && remapNodes {
			var used []string
			// First assign temporary unique placeholders to avoid UNIQUE(network_id, overlay_ip) collisions.
			for i, ni := range existing {
				if _, err := tx.Exec(`UPDATE nodes SET overlay_ip=? WHERE id=?`, fmt.Sprintf("migrating-%d-%s", i, ni.id), ni.id); err != nil {
					return nil, err
				}
			}
			for _, ni := range existing {
				ip, err := cidr.Allocate(newCIDR, used, "")
				if err != nil {
					return nil, err
				}
				used = append(used, ip)
				if _, err := tx.Exec(`UPDATE nodes SET overlay_ip=? WHERE id=?`, ip, ni.id); err != nil {
					return nil, err
				}
			}
		}
	}

	_, err = tx.Exec(`UPDATE networks SET name=?, cidr=?, default_action=?, description=?, updated_at=? WHERE id=?`,
		cur.Name, newCIDR, cur.DefaultAction, cur.Description, time.Now().Unix(), id)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	s.BumpConfigVersion()
	return s.GetNetwork(id)
}

func (s *Store) DeleteNetwork(id string) error {
	if id == "net-default" {
		return errors.New("cannot delete default network")
	}
	_, err := s.db.Exec(`DELETE FROM acl_rules WHERE network_id=?`, id)
	if err != nil {
		return err
	}
	_, _ = s.db.Exec(`DELETE FROM invites WHERE network_id=?`, id)
	_, _ = s.db.Exec(`DELETE FROM nodes WHERE network_id=?`, id)
	_, _ = s.db.Exec(`DELETE FROM flow_logs WHERE network_id=?`, id)
	_, _ = s.db.Exec(`DELETE FROM peer_route_policies WHERE network_id=?`, id)
	_, err = s.db.Exec(`DELETE FROM networks WHERE id=?`, id)
	s.BumpConfigVersion()
	return err
}

// Users & Groups

func (s *Store) ListUsers() ([]User, error) {
	rows, err := s.db.Query(`SELECT id, username, display_name, email, role, note, password_hash, oidc_provider, oidc_sub, disabled, last_login_at, created_at FROM users ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	var users []User
	for rows.Next() {
		var u User
		var pwHash string
		var dis int
		if err := rows.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.Role, &u.Note, &pwHash, &u.OIDCProvider, &u.OIDCSub, &dis, &u.LastLoginAt, &u.CreatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		u.HasPassword = pwHash != ""
		u.Disabled = dis != 0
		u.GroupIDs = []string{}
		u.GroupNames = []string{}
		users = append(users, u)
	}
	rows.Close()
	ugRows, err := s.db.Query(`SELECT ug.user_id, g.id, g.name FROM user_groups ug JOIN groups g ON g.id = ug.group_id`)
	if err == nil {
		defer ugRows.Close()
		gMapID := map[string][]string{}
		gMapName := map[string][]string{}
		for ugRows.Next() {
			var uid, gid, gname string
			if ugRows.Scan(&uid, &gid, &gname) == nil {
				gMapID[uid] = append(gMapID[uid], gid)
				gMapName[uid] = append(gMapName[uid], gname)
			}
		}
		for i := range users {
			if ids, ok := gMapID[users[i].ID]; ok {
				users[i].GroupIDs = ids
				users[i].GroupNames = gMapName[users[i].ID]
			}
		}
	}
	return users, nil
}

func (s *Store) CreateUser(username, displayName, role, note string, groupIDs []string) (*User, error) {
	return s.CreateUserWithAuth(username, displayName, "", role, note, "", groupIDs)
}

func (s *Store) CreateUserWithAuth(username, displayName, email, role, note, plainPassword string, groupIDs []string) (*User, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return nil, errors.New("username required")
	}
	if displayName == "" {
		displayName = username
	}
	role = NormalizeUserRole(role)
	var pwHash string
	if plainPassword != "" {
		if len(plainPassword) < 6 {
			return nil, errors.New("password must be at least 6 characters")
		}
		h, err := bcrypt.GenerateFromPassword([]byte(plainPassword), bcrypt.DefaultCost)
		if err != nil {
			return nil, err
		}
		pwHash = string(h)
	}
	id := "usr-" + shortID()
	now := time.Now().Unix()
	_, err := s.db.Exec(`INSERT INTO users(id, username, display_name, email, role, note, password_hash, disabled, created_at) VALUES(?,?,?,?,?,?,?,0,?)`,
		id, username, displayName, strings.TrimSpace(email), role, strings.TrimSpace(note), pwHash, now)
	if err != nil {
		return nil, err
	}
	for _, gid := range groupIDs {
		if strings.TrimSpace(gid) != "" {
			_, _ = s.db.Exec(`INSERT OR IGNORE INTO user_groups(user_id, group_id) VALUES(?,?)`, id, strings.TrimSpace(gid))
		}
	}
	s.BumpConfigVersion()
	return s.GetUser(id)
}

func (s *Store) UpdateUser(id, displayName, role, note string, disabled bool, groupIDs []string) error {
	dis := 0
	if disabled {
		dis = 1
	}
	_, err := s.db.Exec(`UPDATE users SET display_name=?, role=?, note=?, disabled=? WHERE id=?`,
		displayName, role, note, dis, id)
	if err != nil {
		return err
	}
	if groupIDs != nil {
		_, _ = s.db.Exec(`DELETE FROM user_groups WHERE user_id=?`, id)
		for _, gid := range groupIDs {
			if strings.TrimSpace(gid) != "" {
				_, _ = s.db.Exec(`INSERT OR IGNORE INTO user_groups(user_id, group_id) VALUES(?,?)`, id, strings.TrimSpace(gid))
			}
		}
	}
	s.BumpConfigVersion()
	return nil
}

func (s *Store) DeleteUser(id string) error {
	if id == "usr-admin" {
		return errors.New("cannot delete default admin user")
	}
	_, _ = s.db.Exec(`DELETE FROM user_groups WHERE user_id=?`, id)
	_, err := s.db.Exec(`DELETE FROM users WHERE id=?`, id)
	s.BumpConfigVersion()
	return err
}

func (s *Store) ListGroups() ([]Group, error) {
	rows, err := s.db.Query(`
		SELECT g.id, g.name, g.description, g.allowed_relays_json, g.disable_direct, g.created_at, COUNT(ug.user_id)
		FROM groups g
		LEFT JOIN user_groups ug ON ug.group_id = g.id
		GROUP BY g.id
		ORDER BY g.created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Group
	for rows.Next() {
		var g Group
		var arJSON string
		var disDirect int
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &arJSON, &disDirect, &g.CreatedAt, &g.MemberCount); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(arJSON), &g.AllowedRelays)
		if g.AllowedRelays == nil {
			g.AllowedRelays = []string{}
		}
		g.DisableDirect = disDirect != 0
		out = append(out, g)
	}
	return out, nil
}

func (s *Store) GetGroup(id string) (*Group, error) {
	groups, err := s.ListGroups()
	if err != nil {
		return nil, err
	}
	for _, g := range groups {
		if g.ID == id {
			cp := g
			return &cp, nil
		}
	}
	return nil, sql.ErrNoRows
}

func sanitizeRelayAllowlist(list []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(list))
	for _, raw := range list {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func (s *Store) CreateGroup(name, description string) (*Group, error) {
	return s.CreateGroupWithPolicy(name, description, nil, false)
}

func (s *Store) CreateGroupWithPolicy(name, description string, allowedRelays []string, disableDirect bool) (*Group, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("group name required")
	}
	cleanRelays := sanitizeRelayAllowlist(allowedRelays)
	arJSON, _ := json.Marshal(cleanRelays)
	disDirect := 0
	if disableDirect {
		disDirect = 1
	}
	id := "grp-" + shortID()
	now := time.Now().Unix()
	_, err := s.db.Exec(`INSERT INTO groups(id, name, description, allowed_relays_json, disable_direct, created_at) VALUES(?,?,?,?,?,?)`,
		id, name, strings.TrimSpace(description), string(arJSON), disDirect, now)
	if err != nil {
		return nil, err
	}
	s.BumpConfigVersion()
	return &Group{
		ID:            id,
		Name:          name,
		Description:   strings.TrimSpace(description),
		AllowedRelays: cleanRelays,
		DisableDirect: disableDirect,
		CreatedAt:     now,
	}, nil
}

func (s *Store) UpdateGroup(id, name, description string, allowedRelays []string, disableDirect bool) (*Group, error) {
	cur, err := s.GetGroup(id)
	if err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = cur.Name
	}
	if id == "grp-admins" {
		name = cur.Name
	}
	cleanRelays := sanitizeRelayAllowlist(allowedRelays)
	arJSON, _ := json.Marshal(cleanRelays)
	disDirect := 0
	if disableDirect {
		disDirect = 1
	}
	_, err = s.db.Exec(`UPDATE groups SET name=?, description=?, allowed_relays_json=?, disable_direct=? WHERE id=?`,
		name, strings.TrimSpace(description), string(arJSON), disDirect, id)
	if err != nil {
		return nil, err
	}
	s.BumpConfigVersion()
	return s.GetGroup(id)
}

func (s *Store) DeleteGroup(id string) error {
	if id == "grp-admins" {
		return errors.New("cannot delete admins group")
	}
	_, _ = s.db.Exec(`DELETE FROM user_groups WHERE group_id=?`, id)
	_, err := s.db.Exec(`DELETE FROM groups WHERE id=?`, id)
	s.BumpConfigVersion()
	return err
}

// Relays

func (s *Store) ListRelays() ([]protocol.RelayInfo, error) {
	rows, err := s.db.Query(`SELECT id, name, region, priority, udp_addr, wss_url, cert_sha256, enabled FROM relays ORDER BY priority ASC, created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []protocol.RelayInfo
	for rows.Next() {
		var r protocol.RelayInfo
		var en int
		if err := rows.Scan(&r.ID, &r.Name, &r.Region, &r.Priority, &r.UDPAddr, &r.WSSURL, &r.CertSHA256, &en); err != nil {
			return nil, err
		}
		r.Enabled = en != 0
		out = append(out, r)
	}
	return out, nil
}

func (s *Store) UpsertRelay(r protocol.RelayInfo) (*protocol.RelayInfo, error) {
	if strings.TrimSpace(r.Name) == "" {
		return nil, errors.New("relay name required")
	}
	if r.ID == "" {
		r.ID = "relay-" + shortID()
	}
	r.Region = protocol.NormalizeRegion(r.Region)
	if r.Priority <= 0 {
		switch r.Region {
		case "lan":
			r.Priority = 10
		case "edge":
			r.Priority = 50
		default:
			r.Priority = 90
		}
	}
	en := 0
	if r.Enabled {
		en = 1
	}
	_, err := s.db.Exec(`INSERT INTO relays(id, name, region, priority, udp_addr, wss_url, cert_sha256, enabled, created_at)
		VALUES(?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name, region=excluded.region, priority=excluded.priority,
		udp_addr=excluded.udp_addr, wss_url=excluded.wss_url, cert_sha256=excluded.cert_sha256, enabled=excluded.enabled`,
		r.ID, strings.TrimSpace(r.Name), r.Region, r.Priority, strings.TrimSpace(r.UDPAddr),
		strings.TrimSpace(r.WSSURL), strings.ToUpper(strings.TrimSpace(r.CertSHA256)), en, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	s.BumpConfigVersion()
	return &r, nil
}

func (s *Store) DeleteRelay(id string) error {
	_, err := s.db.Exec(`DELETE FROM relays WHERE id=?`, id)
	s.BumpConfigVersion()
	return err
}

// Invites & Node Enrollment

func (s *Store) ListInvites(networkID string) ([]Invite, error) {
	q := `SELECT i.id, i.code, i.network_id, i.user_id, COALESCE(u.username,''), i.group_id, COALESCE(g.name,''),
	             i.name_prefix, i.role, i.max_uses, i.used_count, i.node_ttl_hours, i.auto_approve, i.expires_at, i.note, i.created_at
	      FROM invites i
	      LEFT JOIN users u ON u.id = i.user_id
	      LEFT JOIN groups g ON g.id = i.group_id`
	var args []any
	if networkID != "" {
		q += ` WHERE i.network_id=?`
		args = append(args, networkID)
	}
	q += ` ORDER BY i.created_at DESC`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Invite
	for rows.Next() {
		var inv Invite
		var autoApp int
		if err := rows.Scan(&inv.ID, &inv.Code, &inv.NetworkID, &inv.UserID, &inv.Username, &inv.GroupID, &inv.GroupName,
			&inv.NamePrefix, &inv.Role, &inv.MaxUses, &inv.UsedCount, &inv.NodeTTLHours, &autoApp, &inv.ExpiresAt, &inv.Note, &inv.CreatedAt); err != nil {
			return nil, err
		}
		inv.AutoApprove = autoApp != 0
		out = append(out, inv)
	}
	return out, nil
}

func (s *Store) CreateInvite(inv Invite) (*Invite, error) {
	if inv.NetworkID == "" {
		inv.NetworkID = "net-default"
	}
	if _, err := s.GetNetwork(inv.NetworkID); err != nil {
		return nil, fmt.Errorf("network not found: %w", err)
	}
	if inv.MaxUses <= 0 {
		inv.MaxUses = 1
	}
	if inv.Role == "" {
		inv.Role = "visitor"
	}
	inv.ID = "inv-" + shortID()
	inv.Code = fmt.Sprintf("PG-%s-%s", strings.ToUpper(randomHex(2)), strings.ToUpper(randomHex(2)))
	inv.CreatedAt = time.Now().Unix()
	if inv.ExpiresAt == 0 {
		inv.ExpiresAt = time.Now().Add(7 * 24 * time.Hour).Unix()
	}
	autoApp := 0
	if inv.AutoApprove {
		autoApp = 1
	}
	_, err := s.db.Exec(`INSERT INTO invites(id, code, network_id, user_id, group_id, name_prefix, role, max_uses, used_count, node_ttl_hours, auto_approve, expires_at, note, created_at)
		VALUES(?,?,?,?,?,?,?,?,0,?,?,?,?,?)`,
		inv.ID, inv.Code, inv.NetworkID, inv.UserID, inv.GroupID, strings.TrimSpace(inv.NamePrefix),
		inv.Role, inv.MaxUses, inv.NodeTTLHours, autoApp, inv.ExpiresAt, strings.TrimSpace(inv.Note), inv.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &inv, nil
}

func (s *Store) DeleteInvite(id string) error {
	_, err := s.db.Exec(`DELETE FROM invites WHERE id=?`, id)
	return err
}

// JoinWithInvite consumes an invite code, registers a new node with its locally-generated pubKey,
// allocates an IP inside the network's custom CIDR, and returns the node + secret nodeToken.
func (s *Store) JoinWithInvite(code, nodeName, pubKey, osName, arch, version, preferredIP string) (*Node, string, error) {
	if _, err := protocol.DecodePubKey(pubKey); err != nil {
		return nil, "", fmt.Errorf("invalid public key: %w", err)
	}
	code = strings.TrimSpace(strings.ToUpper(code))
	var inv Invite
	var autoApp int
	err := s.db.QueryRow(`SELECT id, code, network_id, user_id, group_id, name_prefix, role, max_uses, used_count, node_ttl_hours, auto_approve, expires_at
		FROM invites WHERE UPPER(code)=?`, code).
		Scan(&inv.ID, &inv.Code, &inv.NetworkID, &inv.UserID, &inv.GroupID, &inv.NamePrefix, &inv.Role, &inv.MaxUses, &inv.UsedCount, &inv.NodeTTLHours, &autoApp, &inv.ExpiresAt)
	inv.AutoApprove = autoApp != 0
	if err != nil {
		return nil, "", errors.New("invalid invite code")
	}
	now := time.Now().Unix()
	if inv.ExpiresAt > 0 && now > inv.ExpiresAt {
		return nil, "", errors.New("invite code expired")
	}
	if inv.MaxUses > 0 && inv.UsedCount >= inv.MaxUses {
		return nil, "", errors.New("invite code has reached max uses")
	}

	userID := inv.UserID
	if userID == "" {
		// Create a dedicated user entry for this invitee if none was pre-bound.
		uname := strings.TrimSpace(nodeName)
		if uname == "" {
			uname = "user-" + shortID()
		}
		uname = sanitizeUsername(uname)
		// Ensure uniqueness if same name joins twice.
		var cnt int
		_ = s.db.QueryRow(`SELECT COUNT(*) FROM users WHERE username=?`, uname).Scan(&cnt)
		if cnt > 0 {
			uname = uname + "-" + shortID()[:4]
		}
		var gids []string
		if inv.GroupID != "" {
			gids = []string{inv.GroupID}
		}
		u, err := s.CreateUser(uname, nodeName, inv.Role, "通过邀请码 "+inv.Code+" 加入", gids)
		if err != nil {
			return nil, "", err
		}
		userID = u.ID
	} else if inv.GroupID != "" {
		_, _ = s.db.Exec(`INSERT OR IGNORE INTO user_groups(user_id, group_id) VALUES(?,?)`, userID, inv.GroupID)
	}

	finalName := strings.TrimSpace(nodeName)
	if finalName == "" {
		finalName = inv.NamePrefix + "-" + shortID()[:4]
	} else if inv.NamePrefix != "" && !strings.HasPrefix(finalName, inv.NamePrefix) {
		finalName = inv.NamePrefix + "-" + finalName
	}

	var expiresAt int64
	if inv.NodeTTLHours > 0 {
		expiresAt = time.Now().Add(time.Duration(inv.NodeTTLHours) * time.Hour).Unix()
	}

	approved := true
	if s.RequireDeviceApproval() && !inv.AutoApprove && !IsAdminRole(inv.Role) {
		if u, uErr := s.GetUser(userID); uErr != nil || !IsAdminRole(u.Role) {
			approved = false
		}
	}

	node, token, err := s.createNodeInternal(inv.NetworkID, userID, finalName, inv.Role, pubKey, preferredIP, osName, arch, version, expiresAt, approved)
	if err != nil {
		return nil, "", err
	}
	_, _ = s.db.Exec(`UPDATE invites SET used_count = used_count + 1 WHERE id=?`, inv.ID)
	return node, token, nil
}

// CreateNode creates a node directly (used by admin API or invite enrollment).
func (s *Store) CreateNode(networkID, userID, name, role, pubKey, preferredIP, osName, arch, version string, expiresAt int64) (*Node, string, error) {
	return s.createNodeInternal(networkID, userID, name, role, pubKey, preferredIP, osName, arch, version, expiresAt, true)
}

func (s *Store) createNodeInternal(networkID, userID, name, role, pubKey, preferredIP, osName, arch, version string, expiresAt int64, approved bool) (*Node, string, error) {
	if _, err := protocol.DecodePubKey(pubKey); err != nil {
		return nil, "", err
	}
	netObj, err := s.GetNetwork(networkID)
	if err != nil {
		return nil, "", fmt.Errorf("network not found: %w", err)
	}
	usedIPs, err := s.usedIPsInNetwork(networkID)
	if err != nil {
		return nil, "", err
	}
	ip, err := cidr.Allocate(netObj.CIDR, usedIPs, preferredIP)
	if err != nil {
		return nil, "", err
	}
	if role == "" {
		role = "member"
	}
	if strings.TrimSpace(name) == "" {
		name = "node-" + shortID()[:4]
	}

	id := "node-" + shortID()
	token := "pgn_" + randomHex(24)
	now := time.Now().Unix()
	appInt := 0
	if approved {
		appInt = 1
	}

	_, err = s.db.Exec(`INSERT INTO nodes(id, network_id, user_id, name, role, overlay_ip, pub_key, node_token, os, arch, version, approved, expires_at, created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		id, networkID, userID, strings.TrimSpace(name), role, ip, strings.TrimSpace(pubKey), token, osName, arch, version, appInt, expiresAt, now)
	if err != nil {
		return nil, "", err
	}
	s.BumpConfigVersion()
	n, err := s.GetNode(id)
	return n, token, err
}

func (s *Store) usedIPsInNetwork(networkID string) ([]string, error) {
	rows, err := s.db.Query(`SELECT overlay_ip FROM nodes WHERE network_id=?`, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ips []string
	for rows.Next() {
		var ip string
		if rows.Scan(&ip) == nil {
			ips = append(ips, ip)
		}
	}
	return ips, nil
}

func (s *Store) ListNodes(networkID string) ([]Node, error) {
	q := `SELECT n.id, n.network_id, n.user_id, COALESCE(u.username,''), COALESCE(u.display_name,''),
	             n.name, n.role, n.overlay_ip, n.pub_key, n.node_token, n.direct_endpoints_json,
	             n.advertised_routes_json, n.approved_routes_json,
	             n.os, n.arch, n.version, n.mode, n.online, n.approved, n.primary_path, n.avg_rtt_ms,
	             n.tx_bytes, n.rx_bytes, n.peer_states_json,
	             n.relay_enabled, n.relay_secret, n.relay_udp_port, n.relay_wss_port, n.relay_priority, n.relay_cert_sha256, n.relay_active,
	             n.last_seen, n.expires_at, n.disabled, n.created_at
	      FROM nodes n
	      LEFT JOIN users u ON u.id = n.user_id`
	var args []any
	if networkID != "" {
		q += ` WHERE n.network_id=?`
		args = append(args, networkID)
	}
	q += ` ORDER BY n.created_at ASC`
	userGroups := s.loadUserGroupNames()
	dom := s.HostDomain()
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Node
	for rows.Next() {
		n, err := scanNode(rows, userGroups, dom)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

func (s *Store) GetNode(id string) (*Node, error) {
	q := `SELECT n.id, n.network_id, n.user_id, COALESCE(u.username,''), COALESCE(u.display_name,''),
	             n.name, n.role, n.overlay_ip, n.pub_key, n.node_token, n.direct_endpoints_json,
	             n.advertised_routes_json, n.approved_routes_json,
	             n.os, n.arch, n.version, n.mode, n.online, n.approved, n.primary_path, n.avg_rtt_ms,
	             n.tx_bytes, n.rx_bytes, n.peer_states_json,
	             n.relay_enabled, n.relay_secret, n.relay_udp_port, n.relay_wss_port, n.relay_priority, n.relay_cert_sha256, n.relay_active,
	             n.last_seen, n.expires_at, n.disabled, n.created_at
	      FROM nodes n
	      LEFT JOIN users u ON u.id = n.user_id
	      WHERE n.id=?`
	userGroups := s.loadUserGroupNames()
	dom := s.HostDomain()
	rows, err := s.db.Query(q, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		if rerr := rows.Err(); rerr != nil {
			return nil, rerr
		}
		return nil, sql.ErrNoRows
	}
	n, err := scanNode(rows, userGroups, dom)
	if err != nil {
		return nil, err
	}
	if rerr := rows.Err(); rerr != nil {
		return nil, rerr
	}
	return &n, nil
}

func (s *Store) GetNodeByToken(token string) (*Node, error) {
	var id string
	if err := s.db.QueryRow(`SELECT id FROM nodes WHERE node_token=?`, strings.TrimSpace(token)).Scan(&id); err != nil {
		return nil, err
	}
	return s.GetNode(id)
}

func (s *Store) UpdateNode(id, name, role, overlayIP string, disabled bool, expiresAt int64) (*Node, error) {
	cur, err := s.GetNode(id)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(name) != "" {
		cur.Name = strings.TrimSpace(name)
	}
	if role != "" {
		cur.Role = role
	}
	if strings.TrimSpace(overlayIP) != "" && strings.TrimSpace(overlayIP) != cur.OverlayIP {
		netObj, err := s.GetNetwork(cur.NetworkID)
		if err != nil {
			return nil, err
		}
		if !cidr.Contains(netObj.CIDR, overlayIP) {
			return nil, fmt.Errorf("IP %s is outside network CIDR %s", overlayIP, netObj.CIDR)
		}
		cur.OverlayIP = strings.TrimSpace(overlayIP)
	}
	dis := 0
	if disabled {
		dis = 1
	}
	_, err = s.db.Exec(`UPDATE nodes SET name=?, role=?, overlay_ip=?, disabled=?, expires_at=? WHERE id=?`,
		cur.Name, cur.Role, cur.OverlayIP, dis, expiresAt, id)
	if err != nil {
		return nil, err
	}
	s.BumpConfigVersion()
	return s.GetNode(id)
}

func (s *Store) DeleteNode(id string) error {
	_, _ = s.db.Exec(`DELETE FROM peer_route_policies WHERE node_a_id=? OR node_b_id=? OR relay_id=?`, id, id, "node-"+id)
	_, err := s.db.Exec(`DELETE FROM nodes WHERE id=?`, id)
	s.BumpConfigVersion()
	return err
}

// SetNodeJumpRelay toggles whether a regular client node hosts an embedded stateless L4 jump-relay.
func (s *Store) SetNodeJumpRelay(id string, enabled bool, udpPort, wssPort, priority int) (*Node, error) {
	cur, err := s.GetNode(id)
	if err != nil {
		return nil, err
	}
	secret := cur.RelaySecret
	if enabled && secret == "" {
		secret = randomHex(32)
	}
	if udpPort <= 0 {
		udpPort = cur.RelayUDPPort
		if udpPort <= 0 {
			udpPort = protocol.DefaultLANRelayPort
		}
	}
	if wssPort <= 0 {
		wssPort = cur.RelayWSSPort
		if wssPort <= 0 {
			wssPort = protocol.DefaultRelayWSSPort + 1
		}
	}
	if priority <= 0 {
		priority = cur.RelayPriority
		if priority <= 0 {
			priority = 20
		}
	}
	enInt := 0
	activeInt := 0
	if enabled {
		enInt = 1
		if cur.RelayActive {
			activeInt = 1
		}
	}
	_, err = s.db.Exec(`UPDATE nodes SET relay_enabled=?, relay_secret=?, relay_udp_port=?, relay_wss_port=?, relay_priority=?, relay_active=? WHERE id=?`,
		enInt, secret, udpPort, wssPort, priority, activeInt, id)
	if err != nil {
		return nil, err
	}
	s.BumpConfigVersion()
	return s.GetNode(id)
}

func (s *Store) UpdateNodeHeartbeat(nodeID string, hb protocol.NodeHeartbeat) (endpointsChanged bool, err error) {
	epJSON, _ := json.Marshal(hb.DirectEndpoints)
	psJSON, _ := json.Marshal(hb.PeerStates)
	validAdv, _ := cidr.ValidateSubnetRoutes(hb.AdvertisedRoutes)
	if validAdv == nil {
		validAdv = []string{}
	}
	advJSON, _ := json.Marshal(validAdv)

	var oldEP, oldCert, role, userID string
	var oldEnabled, oldActive, oldUDP, oldWSS int
	_ = s.db.QueryRow(`SELECT direct_endpoints_json, relay_enabled, relay_active, relay_udp_port, relay_wss_port, relay_cert_sha256, role, user_id FROM nodes WHERE id=?`, nodeID).
		Scan(&oldEP, &oldEnabled, &oldActive, &oldUDP, &oldWSS, &oldCert, &role, &userID)
	endpointsChanged = oldEP != string(epJSON)

	// Allow admin/owner nodes to self-enable jump-relay from Desktop/CLI, and allow any node to opt-out.
	if hb.JumpRelayWanted != nil {
		want := *hb.JumpRelayWanted
		if !want && oldEnabled != 0 {
			if _, jerr := s.SetNodeJumpRelay(nodeID, false, oldUDP, oldWSS, 0); jerr == nil {
				endpointsChanged = true
				oldEnabled = 0
				oldActive = 0
			}
		} else if want && oldEnabled == 0 {
			canAuto := IsAdminRole(role)
			if !canAuto && userID != "" {
				if u, uerr := s.GetUser(userID); uerr == nil && IsAdminRole(u.Role) {
					canAuto = true
				}
			}
			if canAuto {
				if _, jerr := s.SetNodeJumpRelay(nodeID, true, oldUDP, oldWSS, 20); jerr == nil {
					endpointsChanged = true
					oldEnabled = 1
				}
			}
		}
	}

	newActive := 0
	newUDP := oldUDP
	newWSS := oldWSS
	newCert := oldCert
	if hb.JumpRelay != nil && hb.JumpRelay.Active && oldEnabled != 0 {
		newActive = 1
		if hb.JumpRelay.UDPPort > 0 {
			newUDP = hb.JumpRelay.UDPPort
		}
		if hb.JumpRelay.WSSPort > 0 {
			newWSS = hb.JumpRelay.WSSPort
		}
		if hb.JumpRelay.CertSHA256 != "" {
			newCert = strings.ToUpper(strings.TrimSpace(hb.JumpRelay.CertSHA256))
		}
	}
	if newActive != oldActive || newUDP != oldUDP || newWSS != oldWSS || newCert != oldCert {
		endpointsChanged = true
	}

	_, err = s.db.Exec(`UPDATE nodes SET direct_endpoints_json=?, advertised_routes_json=?, os=CASE WHEN ?!='' THEN ? ELSE os END,
		arch=CASE WHEN ?!='' THEN ? ELSE arch END, version=CASE WHEN ?!='' THEN ? ELSE version END,
		mode=CASE WHEN ?!='' THEN ? ELSE mode END, online=1, primary_path=?, avg_rtt_ms=?,
		tx_bytes=?, rx_bytes=?, peer_states_json=?, relay_active=?, relay_udp_port=?, relay_wss_port=?, relay_cert_sha256=?, last_seen=? WHERE id=?`,
		string(epJSON), string(advJSON), hb.OS, hb.OS, hb.Arch, hb.Arch, hb.Version, hb.Version, hb.Mode, hb.Mode,
		hb.PrimaryPath, hb.AvgRTTMs, hb.TxBytes, hb.RxBytes, string(psJSON), newActive, newUDP, newWSS, newCert, time.Now().Unix(), nodeID)
	if endpointsChanged {
		s.BumpConfigVersion()
	}
	return endpointsChanged, err
}

func (s *Store) SetNodeOnline(nodeID string, online bool) error {
	v := 0
	path := protocol.PathNone
	if online {
		v = 1
		_, err := s.db.Exec(`UPDATE nodes SET online=1, last_seen=? WHERE id=?`, time.Now().Unix(), nodeID)
		return err
	}
	// Preserve relay_active across transient control-plane disconnects so LAN jump-relays
	// stay distributed without split-brain; clients independently probe relay liveness.
	_, err := s.db.Exec(`UPDATE nodes SET online=?, primary_path=?, last_seen=? WHERE id=?`, v, path, time.Now().Unix(), nodeID)
	return err
}

func (s *Store) ResetAllNodesOffline() {
	_, _ = s.db.Exec(`UPDATE nodes SET online=0, primary_path='offline'`)
}

// Pairwise Node-to-Node Route Policies (A <-> B)

func canonicalPair(a, b string) (string, string) {
	if a <= b {
		return a, b
	}
	return b, a
}

func (s *Store) ListPeerRoutePolicies(networkID string) ([]protocol.PeerRoutePolicy, error) {
	q := `SELECT id, network_id, node_a_id, node_b_id, mode, relay_id, comment, created_at FROM peer_route_policies`
	var args []any
	if networkID != "" {
		q += ` WHERE network_id=?`
		args = append(args, networkID)
	}
	q += ` ORDER BY created_at DESC`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []protocol.PeerRoutePolicy
	for rows.Next() {
		var p protocol.PeerRoutePolicy
		if err := rows.Scan(&p.ID, &p.NetworkID, &p.NodeAID, &p.NodeBID, &p.Mode, &p.RelayID, &p.Comment, &p.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return []protocol.PeerRoutePolicy{}, nil
	}

	// Enrich display names for nodes and relays (standalone + jump-relays).
	nodeNames := map[string]string{}
	if nodes, err := s.ListNodes(networkID); err == nil {
		for _, n := range nodes {
			nodeNames[n.ID] = n.Name
		}
	}
	relayNames := map[string]string{}
	if relays, err := s.ListRelays(); err == nil {
		for _, r := range relays {
			relayNames[r.ID] = r.Name
		}
	}
	for id, name := range nodeNames {
		relayNames["node-"+id] = name + " (节点跳板)"
	}

	for i := range out {
		out[i].NodeAName = nodeNames[out[i].NodeAID]
		out[i].NodeBName = nodeNames[out[i].NodeBID]
		if out[i].RelayID != "" {
			if rn, ok := relayNames[out[i].RelayID]; ok {
				out[i].RelayName = rn
			} else {
				out[i].RelayName = out[i].RelayID
			}
		}
	}
	return out, nil
}

func (s *Store) UpsertPeerRoutePolicy(p protocol.PeerRoutePolicy) (*protocol.PeerRoutePolicy, error) {
	p.NodeAID = strings.TrimSpace(p.NodeAID)
	p.NodeBID = strings.TrimSpace(p.NodeBID)
	p.Mode = strings.TrimSpace(p.Mode)
	p.RelayID = strings.TrimSpace(p.RelayID)
	p.Comment = strings.TrimSpace(p.Comment)

	if p.NodeAID == "" || p.NodeBID == "" {
		return nil, errors.New("both node_a_id and node_b_id are required")
	}
	if p.NodeAID == p.NodeBID {
		return nil, errors.New("node_a_id and node_b_id must be different")
	}
	nodeA, err := s.GetNode(p.NodeAID)
	if err != nil {
		return nil, fmt.Errorf("node A not found: %w", err)
	}
	nodeB, err := s.GetNode(p.NodeBID)
	if err != nil {
		return nil, fmt.Errorf("node B not found: %w", err)
	}
	if nodeA.NetworkID != nodeB.NetworkID {
		return nil, errors.New("both nodes must belong to the same network")
	}
	p.NetworkID = nodeA.NetworkID
	p.NodeAID, p.NodeBID = canonicalPair(p.NodeAID, p.NodeBID)

	switch p.Mode {
	case protocol.RouteModeDirect:
		p.RelayID = ""
	case protocol.RouteModeRelay, protocol.RouteModeRelayFallback:
		if p.RelayID == "" {
			return nil, errors.New("relay_id is required for relay routing modes")
		}
		if p.RelayID == "node-"+p.NodeAID || p.RelayID == "node-"+p.NodeBID {
			return nil, errors.New("cannot use one of the two endpoints as its own jump relay")
		}
	default:
		return nil, fmt.Errorf("invalid route mode %q (expected direct|relay|relay-fallback)", p.Mode)
	}

	if p.ID == "" {
		p.ID = "prp-" + shortID()
	}
	p.CreatedAt = time.Now().Unix()

	_, err = s.db.Exec(`INSERT INTO peer_route_policies(id, network_id, node_a_id, node_b_id, mode, relay_id, comment, created_at)
		VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(network_id, node_a_id, node_b_id) DO UPDATE SET
			mode=excluded.mode, relay_id=excluded.relay_id, comment=excluded.comment, created_at=excluded.created_at`,
		p.ID, p.NetworkID, p.NodeAID, p.NodeBID, p.Mode, p.RelayID, p.Comment, p.CreatedAt)
	if err != nil {
		return nil, err
	}
	s.BumpConfigVersion()

	all, err := s.ListPeerRoutePolicies(p.NetworkID)
	if err != nil {
		return &p, nil
	}
	for i := range all {
		if all[i].NodeAID == p.NodeAID && all[i].NodeBID == p.NodeBID {
			return &all[i], nil
		}
	}
	return &p, nil
}

func (s *Store) DeletePeerRoutePolicy(id string) (string, error) {
	var netID string
	_ = s.db.QueryRow(`SELECT network_id FROM peer_route_policies WHERE id=?`, id).Scan(&netID)
	_, err := s.db.Exec(`DELETE FROM peer_route_policies WHERE id=?`, id)
	s.BumpConfigVersion()
	return netID, err
}

// SynthesizedJumpRelays returns RelayInfo descriptors for all enabled, active node jump-relays.
// Jump-relays remain distributed even if their host temporarily loses public control-plane WS
// connectivity, so LAN peers keep relaying without split-brain; clients independently probe relay health.
func (s *Store) SynthesizedJumpRelays(networkID string) ([]protocol.RelayInfo, map[string]Node) {
	nodes, err := s.ListNodes(networkID)
	if err != nil {
		return nil, nil
	}
	var out []protocol.RelayInfo
	byRelayID := map[string]Node{}
	now := time.Now().Unix()
	for _, n := range nodes {
		if n.Disabled || !n.Approved || !n.RelayEnabled || !n.RelayActive || n.RelaySecret == "" || n.RelayCertSHA256 == "" {
			continue
		}
		if n.ExpiresAt > 0 && now > n.ExpiresAt {
			continue
		}
		host := firstReachableHost(n.DirectEndpoints)
		if host == "" {
			continue
		}
		id := "node-" + n.ID
		prio := n.RelayPriority
		if prio <= 0 {
			prio = 20
		}
		r := protocol.RelayInfo{
			ID:         id,
			Name:       n.Name + " (节点跳板)",
			Region:     "lan",
			Priority:   prio,
			CertSHA256: n.RelayCertSHA256,
			NodeID:     n.ID,
			Enabled:    true,
		}
		if n.RelayUDPPort > 0 {
			r.UDPAddr = fmt.Sprintf("%s:%d", host, n.RelayUDPPort)
		}
		if n.RelayWSSPort > 0 {
			r.WSSURL = fmt.Sprintf("wss://%s:%d/ws/relay", host, n.RelayWSSPort)
		}
		out = append(out, r)
		byRelayID[id] = n
	}
	return out, byRelayID
}

func firstReachableHost(endpoints []string) string {
	for _, ep := range endpoints {
		if h, _, err := net.SplitHostPort(strings.TrimSpace(ep)); err == nil && h != "" {
			return h
		}
	}
	return ""
}

// ACL Rules

func (s *Store) ListACLRules(networkID string) ([]ACLRule, error) {
	q := `SELECT id, network_id, name, priority, enabled, action, src_type, src_id, dst_type, dst_id, protocols, ports, note, expires_at, created_at FROM acl_rules`
	var args []any
	if networkID != "" {
		q += ` WHERE network_id=?`
		args = append(args, networkID)
	}
	q += ` ORDER BY priority ASC, created_at ASC`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ACLRule
	for rows.Next() {
		var r ACLRule
		var en int
		if err := rows.Scan(&r.ID, &r.NetworkID, &r.Name, &r.Priority, &en, &r.Action,
			&r.SrcType, &r.SrcID, &r.DstType, &r.DstID, &r.Protocols, &r.Ports, &r.Note, &r.ExpiresAt, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.Enabled = en != 0
		out = append(out, r)
	}
	return out, nil
}

func (s *Store) CreateACLRule(r ACLRule) (*ACLRule, error) {
	if r.NetworkID == "" {
		r.NetworkID = "net-default"
	}
	if strings.TrimSpace(r.Name) == "" {
		return nil, errors.New("rule name required")
	}
	if r.Action != "allow" && r.Action != "deny" {
		r.Action = "allow"
	}
	if r.Ports == "" {
		r.Ports = "*"
	}
	if _, err := protocol.ParsePortRanges(r.Ports); err != nil {
		return nil, err
	}
	if r.Protocols == "" {
		r.Protocols = "all"
	}
	if r.Priority <= 0 {
		r.Priority = 100
	}
	r.ID = "acl-" + shortID()
	r.CreatedAt = time.Now().Unix()
	en := 0
	if r.Enabled {
		en = 1
	}
	_, err := s.db.Exec(`INSERT INTO acl_rules(id, network_id, name, priority, enabled, action, src_type, src_id, dst_type, dst_id, protocols, ports, note, expires_at, created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.NetworkID, strings.TrimSpace(r.Name), r.Priority, en, r.Action,
		r.SrcType, r.SrcID, r.DstType, r.DstID, r.Protocols, r.Ports, strings.TrimSpace(r.Note), r.ExpiresAt, r.CreatedAt)
	if err != nil {
		return nil, err
	}
	s.BumpConfigVersion()
	return &r, nil
}

func (s *Store) UpdateACLRule(r ACLRule) (*ACLRule, error) {
	if r.Ports == "" {
		r.Ports = "*"
	}
	if _, err := protocol.ParsePortRanges(r.Ports); err != nil {
		return nil, err
	}
	en := 0
	if r.Enabled {
		en = 1
	}
	_, err := s.db.Exec(`UPDATE acl_rules SET name=?, priority=?, enabled=?, action=?, src_type=?, src_id=?, dst_type=?, dst_id=?, protocols=?, ports=?, note=?, expires_at=? WHERE id=?`,
		strings.TrimSpace(r.Name), r.Priority, en, r.Action, r.SrcType, r.SrcID, r.DstType, r.DstID,
		r.Protocols, r.Ports, strings.TrimSpace(r.Note), r.ExpiresAt, r.ID)
	if err != nil {
		return nil, err
	}
	s.BumpConfigVersion()
	return &r, nil
}

func (s *Store) DeleteACLRule(id string) error {
	_, err := s.db.Exec(`DELETE FROM acl_rules WHERE id=?`, id)
	s.BumpConfigVersion()
	return err
}

// CompileNodeBundle compiles the least-privilege peer list, concrete inbound ACL rules,
// active relays, and a fresh HMAC-signed relay ticket for a single node.
func (s *Store) CompileNodeBundle(nodeID string) (*protocol.NodeConfigBundle, error) {
	target, err := s.GetNode(nodeID)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if target.Disabled || (target.ExpiresAt > 0 && now.Unix() > target.ExpiresAt) {
		return nil, ErrNodeRejected
	}

	netObj, err := s.GetNetwork(target.NetworkID)
	if err != nil {
		return nil, err
	}
	hostDomain := s.HostDomain()

	// Unapproved devices stay isolated (empty peers/relays/rules) until an Owner/Admin approves them.
	if !target.Approved {
		return &protocol.NodeConfigBundle{
			ConfigVersion:    s.ConfigVersion(),
			GeneratedAt:      now.Unix(),
			NetworkID:        netObj.ID,
			NetworkName:      netObj.Name,
			NetworkCIDR:      netObj.CIDR,
			HostDomain:       hostDomain,
			NodeID:           target.ID,
			NodeName:         target.Name,
			OverlayIP:        target.OverlayIP,
			Role:             target.Role,
			Approved:         false,
			DefaultAction:    "deny",
			AdvertisedRoutes: target.AdvertisedRoutes,
			ApprovedRoutes:   []string{},
			Peers:            []protocol.PeerInfo{},
			InboundRules:     []protocol.CompiledRule{},
			Relays:           []protocol.RelayInfo{},
		}, nil
	}

	allNodes, err := s.ListNodes(target.NetworkID)
	if err != nil {
		return nil, err
	}
	rules, err := s.ListACLRules(target.NetworkID)
	if err != nil {
		return nil, err
	}
	relays, err := s.ListRelays()
	if err != nil {
		return nil, err
	}

	userGroupIDs := s.loadUserGroupIDs()
	allGroups, _ := s.ListGroups()
	groupsByID := make(map[string]Group, len(allGroups))
	for _, g := range allGroups {
		groupsByID[g.ID] = g
	}
	targetRelayPol := resolveNodeRelayPolicy(*target, groupsByID, userGroupIDs)

	activeNodes := make([]Node, 0, len(allNodes))
	for _, n := range allNodes {
		if n.Disabled || !n.Approved || (n.ExpiresAt > 0 && now.Unix() > n.ExpiresAt) {
			continue
		}
		activeNodes = append(activeNodes, n)
	}

	// Filter enabled & non-expired ACL rules.
	activeRules := make([]ACLRule, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if r.ExpiresAt > 0 && now.Unix() > r.ExpiresAt {
			continue
		}
		activeRules = append(activeRules, r)
	}

	// 1. Compile concrete inbound rules for target (overlay IP + any approved LAN subnets behind target).
	var inbound []protocol.CompiledRule
	for _, r := range activeRules {
		var dstCIDR string
		if r.DstType == "cidr" {
			if !nodeOwnsSubnet(target.ApprovedRoutes, r.DstID) {
				continue
			}
			dstCIDR = strings.TrimSpace(r.DstID)
		} else if !matchSelector(r.DstType, r.DstID, *target, userGroupIDs) {
			continue
		}
		portRanges, err := protocol.ParsePortRanges(r.Ports)
		if err != nil {
			continue
		}
		protos := splitCSV(r.Protocols)
		for _, src := range activeNodes {
			if src.ID == target.ID {
				continue
			}
			if !matchSelector(r.SrcType, r.SrcID, src, userGroupIDs) {
				continue
			}
			inbound = append(inbound, protocol.CompiledRule{
				RuleID:     r.ID,
				RuleName:   r.Name,
				Priority:   r.Priority,
				Action:     r.Action,
				SrcNodeID:  src.ID,
				SrcName:    src.Name,
				SrcIP:      src.OverlayIP,
				DstCIDR:    dstCIDR,
				Protocols:  protos,
				PortRanges: portRanges,
			})
		}
	}

	// Load pairwise route policies for this network and index overrides affecting target.
	pairPolicies := map[string]protocol.PeerRoutePolicy{}
	if pols, perr := s.ListPeerRoutePolicies(target.NetworkID); perr == nil {
		for _, pol := range pols {
			if pol.NodeAID == target.ID {
				pairPolicies[pol.NodeBID] = pol
			} else if pol.NodeBID == target.ID {
				pairPolicies[pol.NodeAID] = pol
			}
		}
	}

	// 2. Least-privilege peer visibility: include peer P only if target<->P or target->P's approved subnet is allowed.
	var visiblePeers []protocol.PeerInfo
	for _, peer := range activeNodes {
		if peer.ID == target.ID {
			continue
		}
		outPorts := allowedSummary(*target, peer, activeRules, netObj.DefaultAction, userGroupIDs)
		inPorts := allowedSummary(peer, *target, activeRules, netObj.DefaultAction, userGroupIDs)
		permittedSubnets, subnetPorts := allowedSubnetsForPeer(*target, peer, activeRules, netObj.DefaultAction, userGroupIDs)
		inSubnets, _ := allowedSubnetsForPeer(peer, *target, activeRules, netObj.DefaultAction, userGroupIDs)
		if outPorts == "" && inPorts == "" && len(permittedSubnets) == 0 && len(inSubnets) == 0 {
			continue
		}
		summaryPorts := outPorts
		if summaryPorts == "" && subnetPorts != "" {
			summaryPorts = subnetPorts
		}
		pi := protocol.PeerInfo{
			NodeID:          peer.ID,
			Name:            peer.Name,
			Hostname:        hosts.Hostname(peer.Name, hostDomain),
			UserID:          peer.UserID,
			Username:        peer.Username,
			Groups:          peer.GroupNames,
			OverlayIP:       peer.OverlayIP,
			PubKey:          peer.PubKey,
			DirectEndpoints: peer.DirectEndpoints,
			ApprovedRoutes:  permittedSubnets,
			Online:          peer.Online,
			OS:              peer.OS,
			Role:            peer.Role,
			AllowedPorts:    summaryPorts,
		}
		peerRelayPol := resolveNodeRelayPolicy(peer, groupsByID, userGroupIDs)
		if pol, ok := pairPolicies[peer.ID]; ok {
			pi.RouteMode = pol.Mode
			pi.RouteRelayID = pol.RelayID
		} else if targetRelayPol.disableDirect || peerRelayPol.disableDirect {
			// Group policy enforces relay-only forwarding (no direct endpoints leaked or probed).
			pi.RouteMode = protocol.RouteModeRelay
			pi.RouteRelayID = ""
			pi.DirectEndpoints = nil
		}
		visiblePeers = append(visiblePeers, pi)
	}

	enabledRelays := make([]protocol.RelayInfo, 0, len(relays))
	hasStandaloneRelay := false
	for _, r := range relays {
		if !r.Enabled {
			continue
		}
		if !targetRelayPol.allows(r) {
			continue
		}
		enabledRelays = append(enabledRelays, r)
		hasStandaloneRelay = true
	}

	// Synthesize active node jump-relays (excluding target itself) and issue per-relay zero-trust tickets.
	relayTickets := map[string]protocol.RelayTicket{}
	jumpRelays, jumpNodes := s.SynthesizedJumpRelays(target.NetworkID)
	for _, jr := range jumpRelays {
		if jr.NodeID == target.ID {
			continue
		}
		if !targetRelayPol.allows(jr) {
			continue
		}
		enabledRelays = append(enabledRelays, jr)
		if jn, ok := jumpNodes[jr.ID]; ok && jn.RelaySecret != "" {
			jtk := protocol.RelayTicket{
				NodeID:    target.ID,
				PubKey:    target.PubKey,
				NetworkID: target.NetworkID,
				ExpiresAt: now.Add(24 * time.Hour).Unix(),
			}
			jtk.Sign(jn.RelaySecret)
			relayTickets[jr.ID] = jtk
		}
	}
	sort.Slice(enabledRelays, func(i, j int) bool { return enabledRelays[i].Priority < enabledRelays[j].Priority })

	// Only sign the global standalone/builtin relay ticket if this node is allowed to use at least one non-jump relay.
	// When restricted purely to jump-relays (e.g. LAN-only visitors), omit the global ticket so public relays cryptographically reject it.
	var ticket protocol.RelayTicket
	if hasStandaloneRelay {
		ticket = protocol.RelayTicket{
			NodeID:    target.ID,
			PubKey:    target.PubKey,
			NetworkID: target.NetworkID,
			ExpiresAt: now.Add(24 * time.Hour).Unix(),
		}
		ticket.Sign(s.RelaySecret())
	}

	var jumpCfg *protocol.JumpRelayConfig
	if target.RelayEnabled && target.RelaySecret != "" {
		jumpCfg = &protocol.JumpRelayConfig{
			Enabled:  true,
			UDPPort:  target.RelayUDPPort,
			WSSPort:  target.RelayWSSPort,
			Secret:   target.RelaySecret,
			Priority: target.RelayPriority,
		}
	}
	if len(relayTickets) == 0 {
		relayTickets = nil
	}

	return &protocol.NodeConfigBundle{
		ConfigVersion:    s.ConfigVersion(),
		GeneratedAt:      now.Unix(),
		NetworkID:        netObj.ID,
		NetworkName:      netObj.Name,
		NetworkCIDR:      netObj.CIDR,
		HostDomain:       hostDomain,
		NodeID:           target.ID,
		NodeName:         target.Name,
		OverlayIP:        target.OverlayIP,
		Role:             target.Role,
		Approved:         true,
		DefaultAction:    netObj.DefaultAction,
		AdvertisedRoutes: target.AdvertisedRoutes,
		ApprovedRoutes:   target.ApprovedRoutes,
		Peers:            visiblePeers,
		InboundRules:     inbound,
		Relays:           enabledRelays,
		RelayTicket:      ticket,
		RelayTickets:     relayTickets,
		JumpRelay:        jumpCfg,
	}, nil
}

func matchSelector(selType, selID string, node Node, userGroupIDs map[string][]string) bool {
	switch selType {
	case "all", "*":
		return true
	case "node":
		return node.ID == selID
	case "user":
		return node.UserID == selID
	case "group":
		for _, gid := range userGroupIDs[node.UserID] {
			if gid == selID {
				return true
			}
		}
		// Also treat role="server" as belonging to grp-servers for convenience.
		if selID == "grp-servers" && node.Role == "server" {
			return true
		}
		if selID == "grp-admins" && (node.Role == "admin" || node.Role == "owner") {
			return true
		}
		return false
	default:
		return false
	}
}

func allowedSummary(src, dst Node, rules []ACLRule, defaultAction string, userGroupIDs map[string][]string) string {
	var parts []string
	for _, r := range rules {
		if !matchSelector(r.SrcType, r.SrcID, src, userGroupIDs) {
			continue
		}
		if !matchSelector(r.DstType, r.DstID, dst, userGroupIDs) {
			continue
		}
		if r.Action == "deny" && (r.Ports == "*" || r.Ports == "") && (r.Protocols == "all" || r.Protocols == "*") {
			// Full deny before any allow stops access.
			if len(parts) == 0 {
				return ""
			}
			break
		}
		if r.Action == "allow" {
			if r.Ports == "*" || r.Ports == "" {
				return "*"
			}
			parts = append(parts, r.Ports)
		}
	}
	if len(parts) > 0 {
		return strings.Join(parts, ",")
	}
	if defaultAction == "allow" {
		return "*"
	}
	return ""
}

// Flow Audit Logs

func (s *Store) UpsertFlowEvents(networkID string, events []protocol.FlowEvent) error {
	if len(events) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT INTO flow_logs(
		flow_key, network_id, src_node_id, src_name, src_ip, dst_node_id, dst_name, dst_ip,
		protocol, dst_port, action, rule_name, path_type, bytes_tx, bytes_rx, packets, started_at, last_seen, active
	) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	ON CONFLICT(flow_key) DO UPDATE SET
		src_name=excluded.src_name, dst_name=excluded.dst_name,
		action=excluded.action, rule_name=excluded.rule_name, path_type=excluded.path_type,
		bytes_tx=MAX(flow_logs.bytes_tx, excluded.bytes_tx),
		bytes_rx=MAX(flow_logs.bytes_rx, excluded.bytes_rx),
		packets=MAX(flow_logs.packets, excluded.packets),
		last_seen=MAX(flow_logs.last_seen, excluded.last_seen),
		active=excluded.active`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, ev := range events {
		act := 0
		if ev.Active {
			act = 1
		}
		if _, err := stmt.Exec(
			ev.FlowKey, networkID, ev.SrcNodeID, ev.SrcName, ev.SrcIP, ev.DstNodeID, ev.DstName, ev.DstIP,
			ev.Protocol, ev.DstPort, ev.Action, ev.RuleName, ev.PathType, ev.BytesTx, ev.BytesRx, ev.Packets,
			ev.StartedAt, ev.LastSeen, act,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ListFlowEvents(f FlowFilter) ([]protocol.FlowEvent, error) {
	q := `SELECT flow_key, src_node_id, src_name, src_ip, dst_node_id, dst_name, dst_ip,
	             protocol, dst_port, action, rule_name, path_type, bytes_tx, bytes_rx, packets,
	             started_at, last_seen, active
	      FROM flow_logs WHERE 1=1`
	var args []any
	if f.NetworkID != "" {
		q += ` AND network_id=?`
		args = append(args, f.NetworkID)
	}
	if f.Active != nil {
		v := 0
		if *f.Active {
			v = 1
		}
		q += ` AND active=?`
		args = append(args, v)
	}
	if f.Action != "" {
		q += ` AND action=?`
		args = append(args, f.Action)
	}
	if qStr := strings.TrimSpace(f.Query); qStr != "" {
		like := "%" + qStr + "%"
		q += ` AND (src_name LIKE ? OR dst_name LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ? OR rule_name LIKE ? OR CAST(dst_port AS TEXT) LIKE ?)`
		args = append(args, like, like, like, like, like, like)
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	q += fmt.Sprintf(` ORDER BY active DESC, last_seen DESC LIMIT %d`, limit)

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []protocol.FlowEvent
	for rows.Next() {
		var ev protocol.FlowEvent
		var act int
		if err := rows.Scan(&ev.FlowKey, &ev.SrcNodeID, &ev.SrcName, &ev.SrcIP, &ev.DstNodeID, &ev.DstName, &ev.DstIP,
			&ev.Protocol, &ev.DstPort, &ev.Action, &ev.RuleName, &ev.PathType, &ev.BytesTx, &ev.BytesRx, &ev.Packets,
			&ev.StartedAt, &ev.LastSeen, &act); err != nil {
			return nil, err
		}
		ev.Active = act != 0
		out = append(out, ev)
	}
	return out, nil
}

func (s *Store) PruneOldFlows(retentionDays int) {
	if retentionDays <= 0 {
		retentionDays = 30
	}
	cutoff := time.Now().Add(-time.Duration(retentionDays) * 24 * time.Hour).Unix()
	_, _ = s.db.Exec(`DELETE FROM flow_logs WHERE active=0 AND last_seen < ?`, cutoff)
	_, _ = s.db.Exec(`DELETE FROM audit_logs WHERE created_at < ?`, cutoff)
	// Also mark stale active flows (>5 min without heartbeat) inactive.
	stale := time.Now().Add(-5 * time.Minute).Unix()
	_, _ = s.db.Exec(`UPDATE flow_logs SET active=0 WHERE active=1 AND last_seen < ?`, stale)
}

// Helpers

func (s *Store) loadUserGroupIDs() map[string][]string {
	m := map[string][]string{}
	rows, err := s.db.Query(`SELECT user_id, group_id FROM user_groups`)
	if err != nil {
		return m
	}
	defer rows.Close()
	for rows.Next() {
		var uid, gid string
		if rows.Scan(&uid, &gid) == nil {
			m[uid] = append(m[uid], gid)
		}
	}
	return m
}

func (s *Store) loadUserGroupNames() map[string][]string {
	m := map[string][]string{}
	rows, err := s.db.Query(`SELECT ug.user_id, g.name FROM user_groups ug JOIN groups g ON g.id = ug.group_id`)
	if err != nil {
		return m
	}
	defer rows.Close()
	for rows.Next() {
		var uid, gname string
		if rows.Scan(&uid, &gname) == nil {
			m[uid] = append(m[uid], gname)
		}
	}
	return m
}

func scanNode(rows *sql.Rows, userGroups map[string][]string, hostDomain string) (Node, error) {
	var n Node
	var epJSON, advJSON, appJSON, psJSON string
	var online, approved, disabled, relayEnabled, relayActive int
	err := rows.Scan(
		&n.ID, &n.NetworkID, &n.UserID, &n.Username, &n.DisplayName,
		&n.Name, &n.Role, &n.OverlayIP, &n.PubKey, &n.NodeToken, &epJSON,
		&advJSON, &appJSON,
		&n.OS, &n.Arch, &n.Version, &n.Mode, &online, &approved, &n.PrimaryPath, &n.AvgRTTMs,
		&n.TxBytes, &n.RxBytes, &psJSON,
		&relayEnabled, &n.RelaySecret, &n.RelayUDPPort, &n.RelayWSSPort, &n.RelayPriority, &n.RelayCertSHA256, &relayActive,
		&n.LastSeen, &n.ExpiresAt, &disabled, &n.CreatedAt,
	)
	if err != nil {
		return n, err
	}
	n.Hostname = hosts.Hostname(n.Name, hostDomain)
	n.Online = online != 0
	n.Approved = approved != 0
	n.Disabled = disabled != 0
	n.RelayEnabled = relayEnabled != 0
	n.RelayActive = relayActive != 0
	_ = json.Unmarshal([]byte(epJSON), &n.DirectEndpoints)
	if n.DirectEndpoints == nil {
		n.DirectEndpoints = []string{}
	}
	_ = json.Unmarshal([]byte(advJSON), &n.AdvertisedRoutes)
	if n.AdvertisedRoutes == nil {
		n.AdvertisedRoutes = []string{}
	}
	_ = json.Unmarshal([]byte(appJSON), &n.ApprovedRoutes)
	if n.ApprovedRoutes == nil {
		n.ApprovedRoutes = []string{}
	}
	_ = json.Unmarshal([]byte(psJSON), &n.PeerStates)
	if n.PeerStates == nil {
		n.PeerStates = []protocol.PeerPathState{}
	}
	n.GroupNames = userGroups[n.UserID]
	if n.GroupNames == nil {
		n.GroupNames = []string{}
	}
	return n, nil
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	var out []string
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func sanitizeUsername(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "user"
	}
	return b.String()
}

func shortID() string {
	return strings.ReplaceAll(uuid.New().String(), "-", "")[:10]
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
