package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
	"github.com/star5o/peergate/pkg/acl"
	"github.com/star5o/peergate/pkg/cidr"
	"github.com/star5o/peergate/pkg/hosts"
	"github.com/star5o/peergate/pkg/protocol"
	"github.com/star5o/peergate/pkg/transport"
	"github.com/star5o/peergate/pkg/userspace"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// Version is the PeerGate release version (may be overridden at build time via -ldflags -X).
var Version = protocol.Version

const (
	// DefaultMTU is 1360: fits without IPv4 fragmentation over both PPPoE/Ethernet
	// PeerGate UDP relays (1360+96=1456 <= 1492) and nested 1420-MTU direct tunnels (1360+60=1420).
	DefaultMTU = 1360
)

// PersistedState is stored locally with mode 0600 (never logged or returned with private key).
type PersistedState struct {
	ServerURL        string                     `json:"server_url"`
	NodeID           string                     `json:"node_id"`
	NodeName         string                     `json:"node_name"`
	NodeToken        string                     `json:"node_token"`
	PrivateKey       string                     `json:"private_key"`
	PublicKey        string                     `json:"public_key"`
	Mode             string                     `json:"mode"`
	PreferredRelayID string                     `json:"preferred_relay_id,omitempty"`
	AdvertisedRoutes []string                   `json:"advertised_routes,omitempty"`
	ManageHosts      *bool                      `json:"manage_hosts,omitempty"`
	JumpRelayWanted  *bool                      `json:"jump_relay_wanted,omitempty"`
	CachedBundle     *protocol.NodeConfigBundle `json:"cached_bundle,omitempty"`
}

// Options configures an Engine instance.
type Options struct {
	StatePath       string
	InterfaceName   string
	DirectPort      uint16
	MTU             int
	CustomTUN       tun.Device // Optional: injected Android VpnService TUN or in-memory test TUN
	SkipIfaceConfig bool       // True when CustomTUN manages IP/routes (Android / unit tests)
	TUNMode         string     // "" or "system" (default OS TUN), "userspace" (rootless gVisor netstack), or "auto" (fallback to userspace)
	UserspaceProxy  string     // Combined SOCKS5+HTTP proxy listen addr in userspace mode (default 127.0.0.1:1055; "off" disables)
	AutoInboundTCP  *bool      // Nil = enabled by default in userspace mode (forward overlay :<port> to 127.0.0.1:<port>)
	InboundForwards   map[uint16]string
	LocalForwards     []userspace.LocalForwardSpec
	UpstreamProxy     string // Optional: "off" (default, direct), "env", or proxy URL (http/https/socks5/socks5h)
	UpstreamProxyFile string // Optional: file path re-read on every reconnect for rotating proxy credentials
	Protector         transport.SocketProtector
	DisableDirect   bool
	DisableUDP      bool
	ManageHosts     *bool    // Nil = enabled by default when !SkipIfaceConfig
	HostsPath       string   // Optional override (tests)
	AdvertiseRoutes []string // Optional initial LAN subnets to advertise
	ProbeInterval   time.Duration
	HeartbeatPeriod time.Duration
	Logf            func(format string, args ...any)
}

// PeerStatusView combines control-plane metadata with live transport telemetry for UI & CLI.
type PeerStatusView struct {
	NodeID         string   `json:"node_id"`
	Name           string   `json:"name"`
	Hostname       string   `json:"hostname"`
	Username       string   `json:"username"`
	OverlayIP      string   `json:"overlay_ip"`
	ApprovedRoutes []string `json:"approved_routes,omitempty"`
	OS             string   `json:"os"`
	Role           string   `json:"role"`
	Online          bool     `json:"online"`
	ControlOnline   bool     `json:"control_online,omitempty"`
	DataPlaneAlive  bool     `json:"data_plane_alive,omitempty"`
	AllowedPorts    string   `json:"allowed_ports"`
	RouteMode       string   `json:"route_mode,omitempty"`
	RouteRelayID    string   `json:"route_relay_id,omitempty"`
	PathType        string   `json:"path_type"`
	RelayID         string   `json:"relay_id,omitempty"`
	Endpoint        string   `json:"endpoint"`
	RTTMs           float64  `json:"rtt_ms"`
	DirectReachable bool     `json:"direct_reachable,omitempty"`
	DirectRTTMs     float64  `json:"direct_rtt_ms,omitempty"`
	TxBytes         uint64   `json:"tx_bytes"`
	RxBytes         uint64   `json:"rx_bytes"`
}

// StatusSnapshot is returned by Engine.Status() for CLI, Desktop UI, and Android UI.
type StatusSnapshot struct {
	Version          string               `json:"version"`
	Running          bool                 `json:"running"`
	ControlOnline    bool                 `json:"control_online"`
	Joined           bool                 `json:"joined"`
	Approved         bool                 `json:"approved"`
	ServerURL        string               `json:"server_url"`
	NetworkID        string               `json:"network_id"`
	NetworkName      string               `json:"network_name"`
	NetworkCIDR      string               `json:"network_cidr"`
	HostDomain       string               `json:"host_domain"`
	NodeID           string               `json:"node_id"`
	NodeName         string               `json:"node_name"`
	Hostname         string               `json:"hostname"`
	OverlayIP        string               `json:"overlay_ip"`
	Role             string               `json:"role"`
	Mode             string               `json:"mode"`
	PreferredRelayID string               `json:"preferred_relay_id,omitempty"`
	PrimaryPath      string               `json:"primary_path"`
	AvgRTTMs         float64              `json:"avg_rtt_ms"`
	DirectPort       uint16               `json:"direct_port"`
	DirectEndpoints  []string             `json:"direct_endpoints"`
	AdvertisedRoutes []string             `json:"advertised_routes"`
	ApprovedRoutes   []string             `json:"approved_routes"`
	ManageHosts      bool                      `json:"manage_hosts"`
	Userspace        bool                      `json:"userspace,omitempty"`
	ProxyAddr        string                    `json:"proxy_addr,omitempty"`
	InboundForwards  []string                  `json:"inbound_forwards,omitempty"`
	LocalForwards    []string                  `json:"local_forwards,omitempty"`
	UpstreamProxy    string                    `json:"upstream_proxy,omitempty"`
	JumpRelayWanted  bool                      `json:"jump_relay_wanted"`
	JumpRelay        *protocol.JumpRelayStatus `json:"jump_relay,omitempty"`
	TxBytes          uint64                    `json:"tx_bytes"`
	RxBytes          uint64               `json:"rx_bytes"`
	ConfigVersion    int64                `json:"config_version"`
	LastError        string               `json:"last_error,omitempty"`
	Peers            []PeerStatusView     `json:"peers"`
	Relays           []protocol.RelayInfo `json:"relays"`
	ActiveFlows      []protocol.FlowEvent `json:"active_flows"`
}

// Engine manages a complete PeerGate node lifecycle: WG data plane, multi-transport routing,
// stateful ACL/audit, Subnet Router, managed /etc/hosts, control-plane WS sync, and offline cache.
type Engine struct {
	opts Options

	mu                sync.RWMutex
	state             PersistedState
	running           bool
	controlOnline     bool
	lastErr           string
	appliedIP         string
	appliedCIDR       string
	appliedPeerRoutes []string
	ifaceName         string

	wgSyncMu       sync.Mutex
	lifecycleMu    sync.Mutex
	runGen         uint64
	appliedWGPeers map[string][]string

	ctx             context.Context
	cancel          context.CancelFunc
	wgDev           *device.Device
	bind            *transport.Bind
	acl             *acl.Engine
	tunDev          tun.Device
	userspaceStack  *userspace.Stack
	skipIfaceActive bool
	jumpRelay       *jumpRelayRunner
	upstreamProxy   *transport.UpstreamProxy
	controlWakeCh   chan struct{}
	refreshConfigCh chan struct{}
	controlConn     *websocket.Conn
}

// DefaultStatePath returns ~/.config/peergate/state.json.
func DefaultStatePath() string {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		dir = "."
	}
	return filepath.Join(dir, "peergate", "state.json")
}

// New creates a new PeerGate Engine and loads persisted state if present.
func New(opts Options) *Engine {
	if opts.StatePath == "" {
		opts.StatePath = DefaultStatePath()
	}
	if opts.MTU <= 0 {
		opts.MTU = DefaultMTU
	}
	if opts.DirectPort == 0 && !opts.SkipIfaceConfig {
		opts.DirectPort = protocol.DefaultDirectUDPPort
	}
	if opts.HeartbeatPeriod <= 0 {
		opts.HeartbeatPeriod = 5 * time.Second
	}
	if opts.Logf == nil {
		opts.Logf = log.Printf
	}
	upProxy, upErr := transport.NewUpstreamProxy(opts.UpstreamProxy, opts.UpstreamProxyFile)
	if upErr != nil {
		opts.Logf("upstream proxy configuration warning: %v", upErr)
		upProxy, _ = transport.NewUpstreamProxy("off", "")
	}
	e := &Engine{
		opts:            opts,
		acl:             acl.NewEngine(),
		jumpRelay:       newJumpRelayRunner(opts.Logf),
		upstreamProxy:   upProxy,
		controlWakeCh:   make(chan struct{}, 1),
		refreshConfigCh: make(chan struct{}, 1),
	}
	e.loadState()
	if len(opts.AdvertiseRoutes) > 0 {
		if clean, err := cidr.ValidateSubnetRoutes(opts.AdvertiseRoutes); err == nil {
			e.state.AdvertisedRoutes = clean
		}
	}
	return e
}

func (e *Engine) loadState() {
	b, err := os.ReadFile(e.opts.StatePath)
	if err != nil {
		return
	}
	var st PersistedState
	if json.Unmarshal(b, &st) == nil {
		if st.Mode == "" {
			st.Mode = protocol.ModeAuto
		}
		e.state = st
	}
}

func (e *Engine) saveStateLocked() error {
	if e.opts.StatePath == "" || e.opts.StatePath == ":memory:" {
		return nil
	}
	dir := filepath.Dir(e.opts.StatePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(e.state, "", "  ")
	if err != nil {
		return err
	}
	// Atomic write via same-directory temp file + fsync + rename to prevent corrupt/empty state on crash.
	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, e.opts.StatePath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// SetCustomTUN allows injecting a platform TUN (such as Android VpnService fd) right before Start().
func (e *Engine) SetCustomTUN(dev tun.Device, skipIfaceConfig bool) {
	e.mu.Lock()
	e.opts.CustomTUN = dev
	e.opts.SkipIfaceConfig = skipIfaceConfig
	e.mu.Unlock()
}

// Join registers this device against the Control Plane using an invite code.
// The WireGuard private key is generated strictly locally and never transmitted.
func (e *Engine) Join(ctx context.Context, serverURL, inviteCode, nodeName, preferredIP string) (*protocol.NodeConfigBundle, error) {
	serverURL = strings.TrimRight(strings.TrimSpace(serverURL), "/")
	if serverURL == "" {
		return nil, errors.New("server URL is required")
	}
	if strings.TrimSpace(inviteCode) == "" {
		return nil, errors.New("invite code is required")
	}
	if strings.TrimSpace(nodeName) == "" {
		hn, _ := os.Hostname()
		nodeName = hn
		if nodeName == "" {
			nodeName = runtime.GOOS + "-device"
		}
	}

	kp, err := protocol.GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("generate keypair: %w", err)
	}

	reqBody := map[string]string{
		"code":         strings.TrimSpace(inviteCode),
		"name":         strings.TrimSpace(nodeName),
		"pub_key":      kp.PublicKey,
		"os":           runtime.GOOS,
		"arch":         runtime.GOARCH,
		"version":      Version,
		"preferred_ip": strings.TrimSpace(preferredIP),
	}
	rawReq, _ := json.Marshal(reqBody)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, serverURL+"/api/v1/join", bytes.NewReader(rawReq))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	client := e.httpClient(15 * time.Second)
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode >= 300 {
		var er struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &er) == nil && er.Error != "" {
			return nil, errors.New(er.Error)
		}
		return nil, fmt.Errorf("join failed (HTTP %d): %s", resp.StatusCode, string(body))
	}

	var jr struct {
		NodeID      string                     `json:"node_id"`
		NodeName    string                     `json:"node_name"`
		NodeToken   string                     `json:"node_token"`
		OverlayIP   string                     `json:"overlay_ip"`
		NetworkCIDR string                     `json:"network_cidr"`
		Config      *protocol.NodeConfigBundle `json:"config"`
	}
	if err := json.Unmarshal(body, &jr); err != nil {
		return nil, err
	}

	e.mu.Lock()
	prevRoutes := e.state.AdvertisedRoutes
	prevManageHosts := e.state.ManageHosts
	e.state = PersistedState{
		ServerURL:        serverURL,
		NodeID:           jr.NodeID,
		NodeName:         jr.NodeName,
		NodeToken:        jr.NodeToken,
		PrivateKey:       kp.PrivateKey,
		PublicKey:        kp.PublicKey,
		Mode:             protocol.ModeAuto,
		AdvertisedRoutes: prevRoutes,
		ManageHosts:      prevManageHosts,
		CachedBundle:     jr.Config,
	}
	err = e.saveStateLocked()
	e.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return jr.Config, nil
}

// ConfigureDirect sets credentials directly (useful for admin pre-created nodes or tests).
func (e *Engine) ConfigureDirect(serverURL, nodeID, nodeName, nodeToken string, kp protocol.KeyPair, initialBundle *protocol.NodeConfigBundle) error {
	e.mu.Lock()
	prevRoutes := e.state.AdvertisedRoutes
	prevManageHosts := e.state.ManageHosts
	e.state = PersistedState{
		ServerURL:        strings.TrimRight(strings.TrimSpace(serverURL), "/"),
		NodeID:           nodeID,
		NodeName:         nodeName,
		NodeToken:        nodeToken,
		PrivateKey:       kp.PrivateKey,
		PublicKey:        kp.PublicKey,
		Mode:             protocol.ModeAuto,
		AdvertisedRoutes: prevRoutes,
		ManageHosts:      prevManageHosts,
		CachedBundle:     initialBundle,
	}
	err := e.saveStateLocked()
	e.mu.Unlock()
	return err
}

// CachedBundle returns the last synced NodeConfigBundle (e.g. for Android VpnService.Builder before Start).
func (e *Engine) CachedBundle() *protocol.NodeConfigBundle {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.state.CachedBundle == nil {
		return nil
	}
	cp := *e.state.CachedBundle
	return &cp
}

// FetchConfig pulls the latest bundle over HTTPS before opening the TUN (used by Android VpnService).
func (e *Engine) FetchConfig(ctx context.Context) (*protocol.NodeConfigBundle, error) {
	e.mu.RLock()
	srv := e.state.ServerURL
	tok := e.state.NodeToken
	e.mu.RUnlock()
	if srv == "" || tok == "" {
		return nil, errors.New("device not joined")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv+"/api/v1/node/config", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	client := e.httpClient(10 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("fetch config HTTP %d", resp.StatusCode)
	}
	var bundle protocol.NodeConfigBundle
	if err := json.NewDecoder(resp.Body).Decode(&bundle); err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.state.CachedBundle = &bundle
	_ = e.saveStateLocked()
	e.mu.Unlock()
	return &bundle, nil
}

// Start brings up the WireGuard TUN device, PeerGateBind transport mux, in-process ACL, and control WS.
func (e *Engine) Start(parentCtx context.Context) error {
	e.lifecycleMu.Lock()
	defer e.lifecycleMu.Unlock()

	e.mu.Lock()
	if e.running {
		e.mu.Unlock()
		return nil
	}
	if e.state.NodeToken == "" || e.state.PrivateKey == "" {
		e.mu.Unlock()
		return errors.New("device has not joined a PeerGate network yet")
	}
	localPub, err := protocol.DecodePubKey(e.state.PublicKey)
	if err != nil {
		e.mu.Unlock()
		return err
	}
	customTUN := e.opts.CustomTUN
	skipCfg := e.opts.SkipIfaceConfig
	privKeyB64 := e.state.PrivateKey
	mode := e.state.Mode
	if mode == "" {
		mode = protocol.ModeAuto
	}
	prefRelay := e.state.PreferredRelayID
	cached := e.state.CachedBundle
	e.mu.Unlock()

	var (
		rawTUN  tun.Device
		usStack *userspace.Stack
	)
	if customTUN != nil {
		rawTUN = customTUN
	} else {
		tunMode := strings.ToLower(strings.TrimSpace(e.opts.TUNMode))
		useUserspace := tunMode == "userspace"
		if !useUserspace {
			rawTUN, err = createOSTUN(e.opts.InterfaceName, e.opts.MTU)
			if err != nil {
				if tunMode == "auto" {
					e.opts.Logf("system TUN unavailable (%v); falling back to userspace networking", err)
					useUserspace = true
				} else {
					err = fmt.Errorf("create TUN: %w (hint: use --userspace or --tun=auto in rootless/container environments without NET_ADMIN)", err)
					e.setErr(err.Error())
					return err
				}
			}
		}
		if useUserspace {
			var initIP netip.Addr
			if cached != nil && cached.OverlayIP != "" {
				if ip, perr := netip.ParseAddr(strings.TrimSpace(cached.OverlayIP)); perr == nil {
					initIP = ip
				}
			}
			proxyAddr := strings.TrimSpace(e.opts.UserspaceProxy)
			if proxyAddr == "" {
				proxyAddr = userspace.DefaultProxyAddr
			}
			autoInbound := true
			if e.opts.AutoInboundTCP != nil {
				autoInbound = *e.opts.AutoInboundTCP
			}
			usStack, err = userspace.New(userspace.Config{
				MTU:             e.opts.MTU,
				LocalIP:         initIP,
				ProxyAddr:       proxyAddr,
				AutoInboundTCP:  autoInbound,
				InboundForwards: e.opts.InboundForwards,
				LocalForwards:   e.opts.LocalForwards,
				ResolveHost:     e.resolvePeerHostname,
				Logf:            e.opts.Logf,
			})
			if err != nil {
				e.setErr(fmt.Sprintf("create userspace TUN: %v", err))
				return err
			}
			rawTUN = usStack
			skipCfg = true
			e.opts.Logf("userspace networking active (no NET_ADMIN required; proxy=%s, inbound=%v)",
				usStack.ProxyAddr(), usStack.InboundForwardSummary())
		}
	}
	ifaceName, _ := rawTUN.Name()

	bind := transport.NewBind(localPub, transport.Options{
		DirectPort:    e.opts.DirectPort,
		Protector:     e.opts.Protector,
		UpstreamProxy: e.upstreamProxy,
		DisableDirect: e.opts.DisableDirect,
		DisableUDP:    e.opts.DisableUDP,
		ProbeInterval: e.opts.ProbeInterval,
		OnTicketExpired: func() {
			if e.refreshConfigCh != nil {
				select {
				case e.refreshConfigCh <- struct{}{}:
				default:
				}
			}
		},
	})
	bind.SetMode(mode)
	bind.SetPreferredRelay(prefRelay)

	auditingTUN := NewAuditingTUN(rawTUN, e.acl, bind)
	wgLogger := device.NewLogger(device.LogLevelError, "[peergate-wg] ")
	wgDev := device.NewDevice(auditingTUN, bind, wgLogger)
	// Keep WireGuard locked to our logical pg:<pubkey> endpoints so PeerGateBind owns all
	// direct/relay path switching (prevents SetEndpointFromPacket from latching onto raw UDP IPs).
	wgDev.DisableSomeRoamingForBrokenMobileSemantics()

	privHex, err := protocol.KeyBase64ToHex(privKeyB64)
	if err != nil {
		wgDev.Close()
		return err
	}
	initIPC := fmt.Sprintf("private_key=%s\nlisten_port=%d\n", privHex, e.opts.DirectPort)
	if err := wgDev.IpcSet(initIPC); err != nil {
		wgDev.Close()
		return fmt.Errorf("wireguard init IPC: %w", err)
	}
	if err := wgDev.Up(); err != nil {
		wgDev.Close()
		return fmt.Errorf("wireguard up: %w", err)
	}

	ctx, cancel := context.WithCancel(parentCtx)
	e.mu.Lock()
	e.runGen++
	gen := e.runGen
	e.ctx = ctx
	e.cancel = cancel
	e.wgDev = wgDev
	e.bind = bind
	e.tunDev = rawTUN
	e.userspaceStack = usStack
	e.skipIfaceActive = skipCfg
	e.ifaceName = ifaceName
	e.appliedWGPeers = nil
	e.running = true
	e.lastErr = ""
	e.mu.Unlock()

	// Apply cached bundle immediately for instant offline resilience!
	if cached != nil {
		if err := e.applyBundleLocked(cached, gen); err != nil {
			e.opts.Logf("apply cached bundle warning: %v", err)
		}
	}

	go e.controlLoop(ctx, gen)
	go e.gcLoop(ctx)
	return nil
}

// Stop tears down the WireGuard tunnel and control-plane connection cleanly.
func (e *Engine) Stop() {
	e.stopIfGen(0)
}

func (e *Engine) stopIfGen(expectedGen uint64) {
	e.lifecycleMu.Lock()
	defer e.lifecycleMu.Unlock()

	e.mu.Lock()
	if !e.running || (expectedGen != 0 && e.runGen != expectedGen) {
		e.mu.Unlock()
		return
	}
	e.running = false
	e.controlOnline = false
	cancel := e.cancel
	ctrlConn := e.controlConn
	wgDev := e.wgDev
	ifaceName := e.ifaceName
	prevRoutes := e.appliedPeerRoutes
	skipCfg := e.opts.SkipIfaceConfig || e.skipIfaceActive
	usStack := e.userspaceStack
	manageHosts := e.shouldManageHostsLocked()
	hostsPath := e.opts.HostsPath
	e.controlConn = nil
	e.wgDev = nil
	e.bind = nil
	e.tunDev = nil
	e.userspaceStack = nil
	e.skipIfaceActive = false
	e.appliedIP = ""
	e.appliedCIDR = ""
	e.appliedPeerRoutes = nil
	e.appliedWGPeers = nil
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if ctrlConn != nil {
		_ = ctrlConn.Close()
	}
	if !skipCfg && len(prevRoutes) > 0 && ifaceName != "" {
		_ = syncSubnetRoutes(ifaceName, "", prevRoutes, nil)
	}
	if !skipCfg && manageHosts {
		_ = hosts.Remove(hostsPath)
	}
	if e.jumpRelay != nil {
		e.jumpRelay.stop()
	}
	if wgDev != nil {
		wgDev.Close()
	}
	if usStack != nil {
		_ = usStack.Close()
	}
}

func (e *Engine) shouldManageHostsLocked() bool {
	if e.state.ManageHosts != nil {
		return *e.state.ManageHosts
	}
	if e.opts.ManageHosts != nil {
		return *e.opts.ManageHosts
	}
	return true
}

// SetAdvertisedRoutes updates the LAN subnets this node advertises to the control plane as a Subnet Router.
func (e *Engine) SetAdvertisedRoutes(routes []string) error {
	clean, err := cidr.ValidateSubnetRoutes(routes)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.state.AdvertisedRoutes = clean
	err = e.saveStateLocked()
	e.mu.Unlock()
	return err
}

// SetManageHosts enables or disables automatic /etc/hosts management (zero DNS / Clash conflict).
func (e *Engine) SetManageHosts(enabled bool) error {
	e.mu.Lock()
	v := enabled
	e.state.ManageHosts = &v
	err := e.saveStateLocked()
	skipCfg := e.opts.SkipIfaceConfig
	hostsPath := e.opts.HostsPath
	bundle := e.state.CachedBundle
	running := e.running
	e.mu.Unlock()
	if err != nil {
		return err
	}
	if !skipCfg {
		if !enabled {
			_ = hosts.Remove(hostsPath)
		} else if running && bundle != nil {
			e.syncHostsFromBundle(bundle, hostsPath)
		}
	}
	return nil
}

func (e *Engine) syncHostsFromBundle(b *protocol.NodeConfigBundle, hostsPath string) {
	if b == nil || !b.Approved {
		_ = hosts.Remove(hostsPath)
		return
	}
	entries := make([]hosts.Entry, 0, len(b.Peers)+1)
	if b.OverlayIP != "" && b.NodeName != "" {
		entries = append(entries, hosts.Entry{IP: b.OverlayIP, Name: b.NodeName})
	}
	for _, p := range b.Peers {
		entries = append(entries, hosts.Entry{IP: p.OverlayIP, Name: p.Name})
	}
	if err := hosts.Sync(hostsPath, b.HostDomain, entries); err != nil {
		e.opts.Logf("managed hosts sync warning (non-fatal): %v", err)
	}
}

// SetMode changes path selection mode (auto | direct | relay | fallback) and persists it.
func (e *Engine) SetMode(mode string) error {
	norm, ok := protocol.NormalizeMode(mode)
	if !ok {
		return fmt.Errorf("invalid mode %q (expected auto|direct|relay|fallback)", mode)
	}
	mode = norm
	e.mu.Lock()
	e.state.Mode = mode
	_ = e.saveStateLocked()
	bind := e.bind
	e.mu.Unlock()
	if bind != nil {
		bind.SetMode(mode)
	}
	return nil
}

// SetPreferredRelay pins a specific relay ID when routing via relay (empty = auto-pick best).
func (e *Engine) SetPreferredRelay(relayID string) error {
	relayID = strings.TrimSpace(relayID)
	e.mu.Lock()
	e.state.PreferredRelayID = relayID
	_ = e.saveStateLocked()
	bind := e.bind
	e.mu.Unlock()
	if bind != nil {
		bind.SetPreferredRelay(relayID)
	}
	return nil
}

// SetJumpRelayWanted toggles this node's opt-in to serve as a stateless jump-relay for other peers.
func (e *Engine) SetJumpRelayWanted(enabled bool) error {
	e.mu.Lock()
	v := enabled
	e.state.JumpRelayWanted = &v
	err := e.saveStateLocked()
	e.mu.Unlock()
	if !enabled && e.jumpRelay != nil {
		e.jumpRelay.stop()
	}
	return err
}

// TriggerProbe forces an immediate direct LAN/campus probe cycle.
func (e *Engine) TriggerProbe() {
	e.mu.RLock()
	bind := e.bind
	e.mu.RUnlock()
	if bind != nil {
		bind.TriggerProbe()
	}
}

// ACL exposes the in-process ACL & flow audit engine (useful for tests & local inspection).
func (e *Engine) ACL() *acl.Engine { return e.acl }

// Bind exposes the transport bind (useful for tests).
func (e *Engine) Bind() *transport.Bind {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.bind
}

// Status returns a full point-in-time snapshot of the node's state.
func (e *Engine) Status() StatusSnapshot {
	e.mu.RLock()
	st := e.state
	running := e.running
	ctrlOnline := e.controlOnline
	lastErr := e.lastErr
	bind := e.bind
	usStack := e.userspaceStack
	manageHosts := e.shouldManageHostsLocked()
	e.mu.RUnlock()

	snap := StatusSnapshot{
		Version:          Version,
		Running:          running,
		ControlOnline:    ctrlOnline,
		Joined:           st.NodeToken != "",
		Approved:         true,
		ServerURL:        st.ServerURL,
		HostDomain:       hosts.DefaultDomain,
		NodeID:           st.NodeID,
		NodeName:         st.NodeName,
		Mode:             st.Mode,
		PreferredRelayID: st.PreferredRelayID,
		PrimaryPath:      protocol.PathNone,
		AdvertisedRoutes: append([]string{}, st.AdvertisedRoutes...),
		ApprovedRoutes:   []string{},
		ManageHosts:      manageHosts,
		Userspace:        usStack != nil,
		JumpRelayWanted:  st.JumpRelayWanted != nil && *st.JumpRelayWanted,
		LastError:        lastErr,
		Peers:            []PeerStatusView{},
		Relays:           []protocol.RelayInfo{},
		ActiveFlows:      []protocol.FlowEvent{},
	}
	if usStack != nil {
		snap.ProxyAddr = usStack.ProxyAddr()
		snap.InboundForwards = usStack.InboundForwardSummary()
		snap.LocalForwards = usStack.LocalForwardSummary()
	}
	if e.upstreamProxy != nil && e.upstreamProxy.Configured() {
		snap.UpstreamProxy = e.upstreamProxy.Summary()
	}
	if e.jumpRelay != nil {
		snap.JumpRelay = e.jumpRelay.status()
		if snap.JumpRelay != nil && snap.JumpRelay.Enabled {
			snap.JumpRelayWanted = true
		}
	}
	if snap.AdvertisedRoutes == nil {
		snap.AdvertisedRoutes = []string{}
	}
	if snap.Mode == "" {
		snap.Mode = protocol.ModeAuto
	}

	var peerTelemetry map[string]protocol.PeerPathState
	if bind != nil {
		snap.DirectPort = bind.DirectPort()
		var pStates []protocol.PeerPathState
		pStates, snap.PrimaryPath, snap.AvgRTTMs, snap.TxBytes, snap.RxBytes = bind.SnapshotPeerStates()
		peerTelemetry = make(map[string]protocol.PeerPathState, len(pStates))
		for _, ps := range pStates {
			peerTelemetry[ps.PeerNodeID] = ps
		}
		if st.CachedBundle != nil {
			snap.DirectEndpoints = discoverDirectEndpoints(snap.DirectPort, st.CachedBundle.NetworkCIDR)
		}
	}

	if st.CachedBundle != nil {
		b := st.CachedBundle
		snap.NetworkID = b.NetworkID
		snap.NetworkName = b.NetworkName
		snap.NetworkCIDR = b.NetworkCIDR
		if b.HostDomain != "" {
			snap.HostDomain = b.HostDomain
		}
		snap.Hostname = hosts.Hostname(b.NodeName, snap.HostDomain)
		snap.OverlayIP = b.OverlayIP
		snap.Role = b.Role
		snap.Approved = b.Approved
		if len(b.ApprovedRoutes) > 0 {
			snap.ApprovedRoutes = append([]string{}, b.ApprovedRoutes...)
		}
		snap.ConfigVersion = b.ConfigVersion
		snap.Relays = b.Relays

		for _, p := range b.Peers {
			hn := p.Hostname
			if hn == "" {
				hn = hosts.Hostname(p.Name, snap.HostDomain)
			}
			pv := PeerStatusView{
				NodeID:         p.NodeID,
				Name:           p.Name,
				Hostname:       hn,
				Username:       p.Username,
				OverlayIP:      p.OverlayIP,
				ApprovedRoutes: p.ApprovedRoutes,
				OS:             p.OS,
				Role:           p.Role,
				Online:         p.Online,
				ControlOnline:  p.Online,
				AllowedPorts:   p.AllowedPorts,
				RouteMode:      p.RouteMode,
				RouteRelayID:   p.RouteRelayID,
				PathType:       protocol.PathNone,
			}
			if pt, ok := peerTelemetry[p.NodeID]; ok {
				pv.PathType = pt.PathType
				pv.RelayID = pt.RelayID
				pv.Endpoint = pt.Endpoint
				pv.RTTMs = pt.RTTMs
				pv.DirectReachable = pt.DirectReachable
				pv.DirectRTTMs = pt.DirectRTTMs
				pv.DataPlaneAlive = pt.DataPlaneAlive
				if pt.DataPlaneAlive {
					pv.Online = true
				}
				pv.TxBytes = pt.TxBytes
				pv.RxBytes = pt.RxBytes
			}
			snap.Peers = append(snap.Peers, pv)
		}
	}

	if e.acl != nil {
		snap.ActiveFlows = e.acl.SnapshotFlows(false)
	}
	return snap
}

func (e *Engine) applyBundle(b *protocol.NodeConfigBundle, expectedGen uint64) error {
	e.lifecycleMu.Lock()
	defer e.lifecycleMu.Unlock()
	return e.applyBundleLocked(b, expectedGen)
}

func (e *Engine) applyBundleLocked(b *protocol.NodeConfigBundle, expectedGen uint64) error {
	e.mu.Lock()
	if !e.running || (expectedGen != 0 && e.runGen != expectedGen) {
		e.mu.Unlock()
		return nil
	}
	e.state.CachedBundle = b
	e.state.NodeName = b.NodeName
	_ = e.saveStateLocked()
	wgDev := e.wgDev
	bind := e.bind
	ifaceName := e.ifaceName
	skipCfg := e.opts.SkipIfaceConfig || e.skipIfaceActive
	usStack := e.userspaceStack
	prevIP := e.appliedIP
	prevCIDR := e.appliedCIDR
	prevPeerRoutes := e.appliedPeerRoutes
	manageHosts := e.shouldManageHostsLocked()
	hostsPath := e.opts.HostsPath
	if !b.Approved {
		e.lastErr = "设备等待管理员审批中（批准后自动恢复互通）"
	} else if strings.Contains(e.lastErr, "等待管理员审批") {
		e.lastErr = ""
	}
	e.mu.Unlock()

	if usStack != nil && b.OverlayIP != "" {
		if ip, err := netip.ParseAddr(strings.TrimSpace(b.OverlayIP)); err == nil {
			if err := usStack.SetLocalIP(ip); err != nil {
				e.opts.Logf("userspace SetLocalIP warning: %v", err)
			}
		}
	}

	if !skipCfg && ifaceName != "" && (b.OverlayIP != prevIP || b.NetworkCIDR != prevCIDR) {
		if err := configureInterface(ifaceName, b.OverlayIP, b.NetworkCIDR, e.opts.MTU); err != nil {
			e.setErr(err.Error())
			return err
		}
		e.mu.Lock()
		e.appliedIP = b.OverlayIP
		e.appliedCIDR = b.NetworkCIDR
		e.mu.Unlock()
	}

	// Collect all approved LAN subnets reachable through peers (Subnet Router clients).
	newPeerRoutes := make([]string, 0)
	seenRoute := map[string]struct{}{}
	for _, p := range b.Peers {
		for _, r := range p.ApprovedRoutes {
			if _, ok := seenRoute[r]; !ok {
				seenRoute[r] = struct{}{}
				newPeerRoutes = append(newPeerRoutes, r)
			}
		}
	}
	if !skipCfg && ifaceName != "" {
		if err := syncSubnetRoutes(ifaceName, b.OverlayIP, prevPeerRoutes, newPeerRoutes); err != nil {
			e.opts.Logf("subnet route sync warning: %v", err)
		} else {
			e.mu.Lock()
			e.appliedPeerRoutes = newPeerRoutes
			e.mu.Unlock()
		}
		if len(b.ApprovedRoutes) > 0 {
			if err := enableIPForwarding(); err != nil {
				e.opts.Logf("enable IP forwarding warning (non-fatal): %v", err)
			}
		}
	}

	// Zero-Clash-conflict managed /etc/hosts sync (never touches system DNS).
	if !skipCfg && manageHosts {
		e.syncHostsFromBundle(b, hostsPath)
	}

	// Update in-process stateful ACL immediately (including Subnet Router approved routes!).
	if e.acl != nil {
		e.acl.SetApprovedRoutes(b.ApprovedRoutes)
		killed := e.acl.UpdatePolicy(b.NodeID, b.NodeName, b.OverlayIP, b.DefaultAction, b.InboundRules, b.Peers)
		if killed > 0 {
			e.opts.Logf("ACL hot-reload evicted %d active flow(s)", killed)
		}
	}

	// Reconcile embedded stateless jump-relay (enabled by Control Plane or local admin opt-in).
	if e.jumpRelay != nil && b.Approved {
		e.jumpRelay.reconcile(b.JumpRelay, e.opts.StatePath, b.NetworkCIDR)
	} else if e.jumpRelay != nil {
		e.jumpRelay.stop()
	}

	// Update multi-transport peer endpoints, relays (excluding self jump-relay), and tickets.
	if bind != nil {
		filteredRelays := make([]protocol.RelayInfo, 0, len(b.Relays))
		for _, r := range b.Relays {
			if r.NodeID != "" && r.NodeID == b.NodeID {
				continue
			}
			filteredRelays = append(filteredRelays, r)
		}
		bind.SetRelayTickets(b.RelayTickets)
		bind.ApplyConfig(b.Peers, filteredRelays, b.RelayTicket)
	}

	// Incrementally sync WireGuard UAPI peers (least-privilege, zero handshake disruption):
	// NEVER send replace_peers=true on routine config_push updates, as wireguard-go tears down
	// active peer sessions/keypairs and causes transient disconnects whenever any node flaps.
	if wgDev != nil {
		e.wgSyncMu.Lock()
		e.mu.RLock()
		prevPeers := e.appliedWGPeers
		e.mu.RUnlock()

		ipc, nextPeers := buildWGPeerDiffIPC(prevPeers, b.Peers)
		var ipcErr error
		if ipc != "" {
			ipcErr = wgDev.IpcSet(ipc)
		}
		if ipcErr == nil {
			e.mu.Lock()
			e.appliedWGPeers = nextPeers
			e.mu.Unlock()
		}
		e.wgSyncMu.Unlock()
		if ipcErr != nil {
			return fmt.Errorf("wireguard peer sync: %w", ipcErr)
		}
	}
	return nil
}

// buildWGPeerDiffIPC computes a minimal incremental WireGuard UAPI config update.
// Unchanged peers are omitted completely so active Noise handshakes and keypairs stay intact.
func buildWGPeerDiffIPC(prev map[string][]string, peers []protocol.PeerInfo) (string, map[string][]string) {
	next := make(map[string][]string, len(peers))
	for _, p := range peers {
		pubHex, err := protocol.KeyBase64ToHex(p.PubKey)
		if err != nil {
			continue
		}
		seen := make(map[string]struct{}, 1+len(p.ApprovedRoutes))
		allowed := make([]string, 0, 1+len(p.ApprovedRoutes))
		if ip := strings.TrimSpace(p.OverlayIP); ip != "" {
			cidr := ip + "/32"
			seen[cidr] = struct{}{}
			allowed = append(allowed, cidr)
		}
		for _, sub := range p.ApprovedRoutes {
			sub = strings.TrimSpace(sub)
			if sub == "" {
				continue
			}
			if _, ok := seen[sub]; !ok {
				seen[sub] = struct{}{}
				allowed = append(allowed, sub)
			}
		}
		sort.Strings(allowed)
		next[pubHex] = allowed
	}

	var sb strings.Builder
	// 1. Remove peers that are no longer authorized.
	var removed []string
	for pubHex := range prev {
		if _, ok := next[pubHex]; !ok {
			removed = append(removed, pubHex)
		}
	}
	sort.Strings(removed)
	for _, pubHex := range removed {
		sb.WriteString("public_key=" + pubHex + "\n")
		sb.WriteString("remove=true\n")
	}

	// 2. Add new peers or update allowed_ips on existing peers without destroying sessions.
	keys := make([]string, 0, len(next))
	for pubHex := range next {
		keys = append(keys, pubHex)
	}
	sort.Strings(keys)
	for _, pubHex := range keys {
		allowed := next[pubHex]
		oldAllowed, existed := prev[pubHex]
		if !existed {
			sb.WriteString("public_key=" + pubHex + "\n")
			sb.WriteString("endpoint=pg:" + pubHex + "\n")
			sb.WriteString("replace_allowed_ips=true\n")
			for _, cidr := range allowed {
				sb.WriteString("allowed_ip=" + cidr + "\n")
			}
			sb.WriteString("persistent_keepalive_interval=25\n")
		} else if !equalStringSlice(oldAllowed, allowed) {
			sb.WriteString("public_key=" + pubHex + "\n")
			sb.WriteString("replace_allowed_ips=true\n")
			for _, cidr := range allowed {
				sb.WriteString("allowed_ip=" + cidr + "\n")
			}
		}
	}
	return sb.String(), next
}

func equalStringSlice(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (e *Engine) httpClient(timeout time.Duration) *http.Client {
	if e.upstreamProxy != nil && e.upstreamProxy.Configured() {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = e.upstreamProxy.HTTPProxyFunc()
		return &http.Client{Timeout: timeout, Transport: tr}
	}
	return &http.Client{Timeout: timeout}
}

// SetUpstreamProxy hot-updates the upstream proxy spec and/or file path at runtime.
// It immediately wakes any disconnected control-plane or relay reconnect loops (e.g. after 407)
// without restarting the daemon; set forceReconnect=true to also cycle active WSS sessions.
func (e *Engine) SetUpstreamProxy(spec, filePath string, forceReconnect bool) error {
	if e.upstreamProxy == nil {
		up, err := transport.NewUpstreamProxy(spec, filePath)
		if err != nil {
			return err
		}
		e.upstreamProxy = up
	} else if err := e.upstreamProxy.Set(spec, filePath); err != nil {
		return err
	}

	e.mu.RLock()
	bind := e.bind
	ctrlConn := e.controlConn
	e.mu.RUnlock()

	if e.controlWakeCh != nil {
		select {
		case e.controlWakeCh <- struct{}{}:
		default:
		}
	}
	if forceReconnect && ctrlConn != nil {
		_ = ctrlConn.Close()
	}
	if bind != nil {
		bind.WakeRelays(forceReconnect)
	}
	return nil
}

func (e *Engine) controlLoop(ctx context.Context, gen uint64) {
	backoff := 1 * time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		kicked, connected, err := e.runControlSession(ctx, gen)
		e.mu.Lock()
		if e.runGen == gen {
			e.controlOnline = false
			e.controlConn = nil
			if err != nil && ctx.Err() == nil {
				e.lastErr = err.Error()
			}
		}
		e.mu.Unlock()

		if kicked {
			e.opts.Logf("kicked by control plane; stopping tunnel")
			go e.stopIfGen(gen)
			return
		}
		if connected {
			backoff = 1 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-e.controlWakeCh:
			backoff = 1 * time.Second
		case <-time.After(backoff):
			if backoff < 15*time.Second {
				backoff *= 2
			}
		}
	}
}

func (e *Engine) runControlSession(ctx context.Context, gen uint64) (kicked bool, connected bool, err error) {
	e.mu.RLock()
	srvURL := e.state.ServerURL
	tok := e.state.NodeToken
	e.mu.RUnlock()

	wsURL, err := buildControlWSURL(srvURL, tok)
	if err != nil {
		return false, false, err
	}

	dialer := websocket.Dialer{HandshakeTimeout: 10 * time.Second}
	nd := &net.Dialer{Timeout: 10 * time.Second}
	if e.opts.Protector != nil {
		prot := e.opts.Protector
		nd.Control = func(network, address string, c syscall.RawConn) error {
			_ = c.Control(func(fd uintptr) { prot.Protect(int(fd)) })
			return nil
		}
	}
	if e.upstreamProxy != nil {
		dialer.NetDialContext = e.upstreamProxy.WebsocketNetDialContext(wsURL, nd.DialContext)
	} else if e.opts.Protector != nil {
		dialer.NetDialContext = nd.DialContext
	}

	ws, _, err := dialer.DialContext(ctx, wsURL, nil)
	if err != nil {
		return false, false, err
	}

	sessCtx, sessCancel := context.WithCancel(ctx)
	closeSession := func() {
		sessCancel()
		_ = ws.Close()
	}
	defer closeSession()

	e.mu.Lock()
	if e.runGen != gen || !e.running {
		e.mu.Unlock()
		return false, false, net.ErrClosed
	}
	e.controlOnline = true
	e.controlConn = ws
	e.lastErr = ""
	e.mu.Unlock()
	connected = true

	var writeMu sync.Mutex
	sendJSON := func(v any) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = ws.SetWriteDeadline(time.Now().Add(8 * time.Second))
		return ws.WriteJSON(v)
	}

	hbDone := make(chan struct{})
	go func() {
		defer close(hbDone)
		if err := e.sendTelemetry(sendJSON); err != nil {
			closeSession()
			return
		}
		ticker := time.NewTicker(e.opts.HeartbeatPeriod)
		defer ticker.Stop()
		var lastRefreshReq time.Time
		for {
			select {
			case <-sessCtx.Done():
				_ = ws.Close()
				return
			case <-e.refreshConfigCh:
				if time.Since(lastRefreshReq) >= 30*time.Second {
					lastRefreshReq = time.Now()
					if err := sendJSON(protocol.WSMessage{Type: "refresh_config"}); err != nil {
						closeSession()
						return
					}
				}
			case <-ticker.C:
				if err := e.sendTelemetry(sendJSON); err != nil {
					closeSession()
					return
				}
			}
		}
	}()

	// Detect silent half-open TCP drops (e.g. NAT/proxy resets) by extending a 75s read deadline
	// on every incoming control message or server WebSocket Ping (sent every 25s).
	const controlReadTimeout = 75 * time.Second
	defaultPing := ws.PingHandler()
	ws.SetPingHandler(func(appData string) error {
		_ = ws.SetReadDeadline(time.Now().Add(controlReadTimeout))
		return defaultPing(appData)
	})
	_ = ws.SetReadDeadline(time.Now().Add(controlReadTimeout))

	for {
		_, data, err := ws.ReadMessage()
		if err != nil {
			closeSession()
			<-hbDone
			return false, connected, err
		}
		_ = ws.SetReadDeadline(time.Now().Add(controlReadTimeout))
		var env struct {
			Type    string          `json:"type"`
			Payload json.RawMessage `json:"payload"`
		}
		if json.Unmarshal(data, &env) != nil {
			continue
		}
		switch env.Type {
		case "config_push":
			var bundle protocol.NodeConfigBundle
			if json.Unmarshal(env.Payload, &bundle) == nil {
				if err := e.applyBundle(&bundle, gen); err != nil {
					e.opts.Logf("apply config_push error: %v", err)
				}
			}
		case "kick":
			var kr struct {
				Reason string `json:"reason"`
			}
			_ = json.Unmarshal(env.Payload, &kr)
			e.setErr("kicked: " + kr.Reason)
			closeSession()
			<-hbDone
			return true, connected, errors.New("kicked: " + kr.Reason)
		}
	}
}

func (e *Engine) sendTelemetry(sendJSON func(any) error) error {
	e.mu.RLock()
	bind := e.bind
	mode := e.state.Mode
	advRoutes := append([]string{}, e.state.AdvertisedRoutes...)
	var jumpWanted *bool
	if e.state.JumpRelayWanted != nil {
		v := *e.state.JumpRelayWanted
		jumpWanted = &v
	}
	var overlayCIDR string
	if e.state.CachedBundle != nil {
		overlayCIDR = e.state.CachedBundle.NetworkCIDR
	}
	e.mu.RUnlock()

	hb := protocol.NodeHeartbeat{
		OS:               runtime.GOOS,
		Arch:             runtime.GOARCH,
		Version:          Version,
		Mode:             mode,
		AdvertisedRoutes: advRoutes,
		JumpRelayWanted:  jumpWanted,
	}
	if e.jumpRelay != nil {
		hb.JumpRelay = e.jumpRelay.status()
	}
	if bind != nil {
		hb.DirectEndpoints = discoverDirectEndpoints(bind.DirectPort(), overlayCIDR)
		hb.PeerStates, hb.PrimaryPath, hb.AvgRTTMs, hb.TxBytes, hb.RxBytes = bind.SnapshotPeerStates()
		hb.RelayVersions, hb.RelayRTTMs = bind.SnapshotRelayTelemetry()
	}
	if err := sendJSON(protocol.WSMessage{Type: "heartbeat", Payload: hb}); err != nil {
		return err
	}

	if e.acl != nil {
		flows := e.acl.SnapshotFlows(true)
		if len(flows) > 0 {
			if err := sendJSON(protocol.WSMessage{Type: "flow_report", Payload: flows}); err != nil {
				return err
			}
		}
	}
	return nil
}

func (e *Engine) gcLoop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if e.acl != nil {
				// Keep established TCP flows across Linux's default 2h tcp_keepalive_time,
				// while quickly expiring closing (FIN) TCP, UDP, and ICMP flows.
				e.acl.GCByProtocol(3*time.Hour, 90*time.Second)
			}
		}
	}
}

func (e *Engine) setErr(msg string) {
	e.mu.Lock()
	e.lastErr = msg
	e.mu.Unlock()
}

func buildControlWSURL(serverURL, token string) (string, error) {
	u, err := url.Parse(serverURL)
	if err != nil {
		return "", err
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/ws/node"
	q := u.Query()
	q.Set("token", token)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// discoverDirectEndpoints enumerates non-loopback, non-overlay, non-Docker IPv4 LAN/campus addresses.
func discoverDirectEndpoints(port uint16, overlayCIDR string) []string {
	if port == 0 {
		return nil
	}
	var overlayPrefix netip.Prefix
	if overlayCIDR != "" {
		overlayPrefix, _ = netip.ParsePrefix(overlayCIDR)
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var eps []string
	seen := map[string]struct{}{}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isExcludedDirectInterface(ifc.Name) {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || v4.IsLoopback() || v4.IsLinkLocalUnicast() {
				continue
			}
			addr, ok := netip.AddrFromSlice(v4)
			if !ok {
				continue
			}
			if overlayPrefix.IsValid() && overlayPrefix.Contains(addr) {
				continue
			}
			// Skip Clash Fake-IP range 198.18.0.0/15
			if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
				continue
			}
			ep := fmt.Sprintf("%s:%d", addr.String(), port)
			if _, dup := seen[ep]; !dup {
				seen[ep] = struct{}{}
				eps = append(eps, ep)
			}
		}
	}
	return eps
}

// isExcludedDirectInterface filters out PeerGate/WireGuard/Docker/VM overlay
// interfaces while deliberately preserving generic VPN/tunnel interfaces (e.g.
// corporate tun/ppp adapters) so PeerGate can still discover direct paths over them.
func isExcludedDirectInterface(name string) bool {
	lname := strings.ToLower(strings.TrimSpace(name))
	return strings.HasPrefix(lname, "utun") ||
		strings.HasPrefix(lname, "pg") ||
		strings.HasPrefix(lname, "wg") ||
		strings.HasPrefix(lname, "rf") ||
		strings.HasPrefix(lname, "docker") ||
		isDockerBridge(lname) ||
		strings.HasPrefix(lname, "veth") ||
		strings.HasPrefix(lname, "virbr") ||
		strings.HasPrefix(lname, "tailscale")
}

// isDockerBridge matches Docker-created bridge interfaces (br-<12 hex chars>) while preserving
// real router LAN bridges such as OpenWrt's "br-lan".
func isDockerBridge(lname string) bool {
	if !strings.HasPrefix(lname, "br-") || len(lname) != 15 {
		return false
	}
	for i := 3; i < 15; i++ {
		c := lname[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// resolvePeerHostname resolves PeerGate overlay hostnames (e.g. "server.pg" or "server")
// from the current cached bundle for userspace SOCKS5/HTTP proxy and local port forwards.
func (e *Engine) resolvePeerHostname(host string) (netip.Addr, bool) {
	q := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if q == "" {
		return netip.Addr{}, false
	}
	e.mu.RLock()
	b := e.state.CachedBundle
	e.mu.RUnlock()
	if b == nil {
		return netip.Addr{}, false
	}
	domain := strings.ToLower(strings.TrimSpace(b.HostDomain))
	if domain == "" {
		domain = hosts.DefaultDomain
	}
	match := func(name, hostname, ipStr string) (netip.Addr, bool) {
		if ipStr == "" {
			return netip.Addr{}, false
		}
		ln := strings.ToLower(strings.TrimSpace(name))
		lhn := strings.ToLower(strings.TrimSpace(hostname))
		if lhn == "" && ln != "" {
			lhn = strings.ToLower(hosts.Hostname(name, domain))
		}
		if q == lhn || q == ln || (ln != "" && q == ln+"."+domain) {
			if ip, err := netip.ParseAddr(strings.TrimSpace(ipStr)); err == nil {
				return ip, true
			}
		}
		return netip.Addr{}, false
	}
	if ip, ok := match(b.NodeName, "", b.OverlayIP); ok {
		return ip, true
	}
	for _, p := range b.Peers {
		if ip, ok := match(p.Name, p.Hostname, p.OverlayIP); ok {
			return ip, true
		}
	}
	return netip.Addr{}, false
}
