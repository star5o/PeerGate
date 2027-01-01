package transport

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
	"github.com/star5o/peergate/internal/relay"
	"github.com/star5o/peergate/pkg/protocol"
	"golang.zx2c4.com/wireguard/conn"
)

// SocketProtector is an optional hook (used by Android VpnService.protect(fd))
// to exclude underlay sockets from the local VPN TUN loop.
type SocketProtector interface {
	Protect(fd int) bool
}

// PeerEndpoint implements wireguard-go's conn.Endpoint keyed by peer public key.
type PeerEndpoint struct {
	pubKey       [32]byte
	hasPub       bool
	fallbackAddr *net.UDPAddr
}

func (e *PeerEndpoint) ClearSrc()           {}
func (e *PeerEndpoint) SrcToString() string { return "" }
func (e *PeerEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

func (e *PeerEndpoint) DstToString() string {
	if e.hasPub {
		return "pg:" + hex.EncodeToString(e.pubKey[:])
	}
	if e.fallbackAddr != nil {
		return e.fallbackAddr.String()
	}
	return ""
}

func (e *PeerEndpoint) DstToBytes() []byte {
	if e.hasPub {
		cp := make([]byte, 32)
		copy(cp, e.pubKey[:])
		return cp
	}
	if e.fallbackAddr != nil {
		return []byte(e.fallbackAddr.String())
	}
	return nil
}

func (e *PeerEndpoint) DstIP() netip.Addr {
	if e.fallbackAddr != nil {
		if ip, ok := netip.AddrFromSlice(e.fallbackAddr.IP); ok {
			return ip.Unmap()
		}
	}
	return netip.AddrFrom4([4]byte{127, 0, 0, 1})
}

const (
	bindBatchSize = 32
	pooledBufCap  = 2048
)

var pktPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, pooledBufCap)
		return &b
	},
}

func getPooledBuf(size int) (*[]byte, []byte) {
	if size <= pooledBufCap {
		bp := pktPool.Get().(*[]byte)
		return bp, (*bp)[:size]
	}
	return nil, make([]byte, size)
}

func putPooledBuf(bp *[]byte) {
	if bp != nil && cap(*bp) == pooledBufCap {
		*bp = (*bp)[:0]
		pktPool.Put(bp)
	}
}

type incomingPacket struct {
	data   []byte
	bufPtr *[]byte // non-nil when data is backed by pktPool
	ep     conn.Endpoint
}

type rxRelayObs struct {
	relayID  string
	seenNano int64
}

type pendingProbe struct {
	pub    [32]byte
	sentAt time.Time
}

type peerState struct {
	nodeID          string
	overlayIP       string
	pubKey          [32]byte
	pubB64          string
	selfEndpoint    *PeerEndpoint
	directEndpoints []string
	probeCandidates []netip.AddrPort // candidate NAT addresses learned from incoming pings (unverified until Pong)
	directAddr      netip.AddrPort
	directSeenUnix  atomic.Int64 // UnixNano
	directRTTMs     float64
	routeMode       string                      // optional pairwise policy: direct | relay | relay-fallback
	routeRelayID    string                      // optional pinned relay ID for this peer
	reachableRelays   map[string]struct{}        // relay IDs this peer is currently authenticated on (from control plane)
	rxRelay           atomic.Pointer[rxRelayObs] // most recent relay ID + timestamp observed arriving from this peer
	upgradeTargetID   string                     // higher-ranked relay we are actively upgrading toward (guarded by Bind.mu)
	upgradeGraceUntil atomic.Int64               // UnixNano until which lower-ranked in-flight rx packets cannot hijack rxRelay
	lastRxUnix        atomic.Int64               // UnixNano of most recent real WG packet received via direct or relay

	activePath     string
	activePathAtom atomic.Value // stores string for lock-free reads
	activeRelayID  string
	activeEP       string
	activeRTTMs    float64
	txBytes        atomic.Uint64
	rxBytes        atomic.Uint64
	lastHandshake  int64
}

func (ps *peerState) setActivePathLocked(pt string) {
	ps.activePath = pt
	ps.activePathAtom.Store(pt)
}

func (ps *peerState) loadActivePath() string {
	if v := ps.activePathAtom.Load(); v != nil {
		if s, ok := v.(string); ok && s != "" {
			return s
		}
	}
	return protocol.PathNone
}

func (ps *peerState) isDirectFresh(nowNano int64) bool {
	return ps.directAddr.IsValid() && nowNano-ps.directSeenUnix.Load() < int64(15*time.Second)
}

// isDataPlaneAlive reports whether this peer has proven live data-plane reachability recently
// (either a fresh direct UDP probe/packet within 15s, or any direct/relayed WireGuard packet within 90s).
func (ps *peerState) isDataPlaneAlive(nowNano int64) bool {
	if ps.isDirectFresh(nowNano) {
		return true
	}
	rx := ps.lastRxUnix.Load()
	return rx > 0 && nowNano-rx < int64(90*time.Second)
}

type wsSession struct {
	conn     *websocket.Conn
	sendCh   chan []byte
	stopCh   chan struct{}
	stopOnce sync.Once
}

func newWSSession(conn *websocket.Conn) *wsSession {
	return &wsSession{
		conn:   conn,
		sendCh: make(chan []byte, 2048),
		stopCh: make(chan struct{}),
	}
}

func (s *wsSession) stop() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
		_ = s.conn.Close()
	})
}

func (s *wsSession) isStopped() bool {
	select {
	case <-s.stopCh:
		return true
	default:
		return false
	}
}

func (s *wsSession) trySend(frame []byte) error {
	select {
	case <-s.stopCh:
		return errors.New("relay WSS closed")
	default:
	}
	select {
	case <-s.stopCh:
		return errors.New("relay WSS closed")
	case s.sendCh <- frame:
		return nil
	default:
		return errors.New("relay WSS send buffer full")
	}
}

type relayClient struct {
	info   protocol.RelayInfo
	bind   *Bind
	ctx    context.Context
	cancel context.CancelFunc
	wakeCh chan struct{}

	mu            sync.RWMutex
	udpConn       *net.UDPConn
	udpAuthed     bool
	udpSeen       time.Time
	udpRTTMs      float64
	wsSess        *wsSession
	wsAuthed      bool
	wsSeen        time.Time
	wsRTTMs       float64
	remoteVersion string
	closed        bool
}

// Options tunes PeerGateBind behavior (including test toggles for simulating network restrictions).
type Options struct {
	DirectPort      uint16
	Protector       SocketProtector
	UpstreamProxy   *UpstreamProxy
	DisableDirect   bool
	DisableUDP      bool
	ProbeInterval   time.Duration
	UDPReadTimeout  time.Duration // optional override for UDP relay session read timeout (default 30s)
	OnTicketExpired func()        // optional callback when relay requests reauth and ticket is near/past expiry
}

// Bind implements wireguard-go's conn.Bind with strict 4-tier routing:
// P0 Direct LAN/Campus UDP -> P1 Campus Relay -> P2 Beijing UDP -> P3 Beijing WSS -> P4 Hong Kong WSS.
type Bind struct {
	localPub [32]byte
	opts     Options

	mu               sync.RWMutex
	opened           bool
	closed           bool
	ctx              context.Context
	cancel           context.CancelFunc
	mode             string // auto | direct | relay | fallback
	preferredRelayID string // optional pinned relay ID when mode == relay
	ticket           protocol.RelayTicket
	relayTickets     map[string]protocol.RelayTicket // per-relay tickets (e.g. node jump-relays)
	directConn       *net.UDPConn
	actualPort       uint16
	peers            map[[32]byte]*peerState
	ipToPub          map[string][32]byte
	ipAddrToPeer     map[netip.Addr]*peerState
	addrToPeer       map[netip.AddrPort]*peerState
	relays           map[string]*relayClient
	relayInfos       map[string]protocol.RelayInfo
	relayOrder       []string
	pendingPing      map[uint64]pendingProbe

	incomingCh chan incomingPacket
	txTotal    atomic.Uint64
	rxTotal    atomic.Uint64
}

// NewBind creates a PeerGate multi-transport conn.Bind for a local WireGuard public key.
func NewBind(localPub [32]byte, opts Options) *Bind {
	if opts.ProbeInterval <= 0 {
		opts.ProbeInterval = 4 * time.Second
	}
	return &Bind{
		localPub:     localPub,
		opts:         opts,
		mode:         protocol.ModeAuto,
		peers:        make(map[[32]byte]*peerState),
		ipToPub:      make(map[string][32]byte),
		ipAddrToPeer: make(map[netip.Addr]*peerState),
		addrToPeer:   make(map[netip.AddrPort]*peerState),
		relays:       make(map[string]*relayClient),
		relayInfos:   make(map[string]protocol.RelayInfo),
		pendingPing:  make(map[uint64]pendingProbe),
		incomingCh:   make(chan incomingPacket, 4096),
	}
}

// Open implements conn.Bind.Open.
func (b *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.opened {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	listenPort := port
	if listenPort == 0 {
		listenPort = b.opts.DirectPort
	}

	b.ctx, b.cancel = context.WithCancel(context.Background())
	b.closed = false

	lc := net.ListenConfig{}
	if b.opts.Protector != nil {
		prot := b.opts.Protector
		lc.Control = func(network, address string, c syscall.RawConn) error {
			var cerr error
			_ = c.Control(func(fd uintptr) {
				if !prot.Protect(int(fd)) {
					cerr = errors.New("socket protect failed")
				}
			})
			return cerr
		}
	}

	pc, err := lc.ListenPacket(b.ctx, "udp4", fmt.Sprintf(":%d", listenPort))
	if err != nil && listenPort != 0 {
		// Fall back to ephemeral port if preferred direct port is occupied.
		pc, err = lc.ListenPacket(b.ctx, "udp4", ":0")
	}
	if err != nil {
		return nil, 0, err
	}
	udpConn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, 0, errors.New("expected UDPConn")
	}
	_ = udpConn.SetReadBuffer(4 * 1024 * 1024)
	_ = udpConn.SetWriteBuffer(4 * 1024 * 1024)

	b.directConn = udpConn
	b.actualPort = uint16(udpConn.LocalAddr().(*net.UDPAddr).Port)
	b.opened = true

	go b.directReadLoop(b.ctx, udpConn)
	go b.probeLoop(b.ctx)

	// Always recreate fresh relayClient instances on Open (handles WireGuard Close/Open cycles cleanly).
	freshRelays := make(map[string]*relayClient, len(b.relayOrder))
	toStart := make([]*relayClient, 0, len(b.relayOrder))
	for _, id := range b.relayOrder {
		info, ok := b.relayInfos[id]
		if !ok {
			if prev, exists := b.relays[id]; exists {
				info = prev.info
			} else {
				continue
			}
		}
		rcCtx, rcCancel := context.WithCancel(b.ctx)
		rc := &relayClient{
			info:   info,
			bind:   b,
			ctx:    rcCtx,
			cancel: rcCancel,
			wakeCh: make(chan struct{}, 1),
		}
		freshRelays[id] = rc
		toStart = append(toStart, rc)
	}
	b.relays = freshRelays
	for _, rc := range toStart {
		go rc.run()
	}

	openCtx := b.ctx
	recvFn := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		return b.receiveWithCtx(openCtx, packets, sizes, eps)
	}
	return []conn.ReceiveFunc{recvFn}, b.actualPort, nil
}

// DirectPort returns the actual bound direct UDP port.
func (b *Bind) DirectPort() uint16 {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.actualPort
}

// Close implements conn.Bind.Close.
func (b *Bind) Close() error {
	b.mu.Lock()
	if !b.opened {
		b.mu.Unlock()
		return nil
	}
	b.opened = false
	b.closed = true
	cancel := b.cancel
	dconn := b.directConn
	relays := make([]*relayClient, 0, len(b.relays))
	for _, rc := range b.relays {
		relays = append(relays, rc)
	}
	b.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if dconn != nil {
		_ = dconn.Close()
	}
	for _, rc := range relays {
		rc.stop()
	}
	return nil
}

func (b *Bind) SetMark(mark uint32) error { return nil }
func (b *Bind) BatchSize() int            { return bindBatchSize }

// ParseEndpoint accepts "pg:<64-hex-pubkey>" or standard "ip:port".
func (b *Bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "pg:") {
		raw, err := hex.DecodeString(strings.TrimPrefix(s, "pg:"))
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("invalid peergate endpoint %q", s)
		}
		var pub [32]byte
		copy(pub[:], raw)
		return &PeerEndpoint{pubKey: pub, hasPub: true}, nil
	}
	addr, err := net.ResolveUDPAddr("udp", s)
	if err != nil {
		return nil, err
	}
	return &PeerEndpoint{fallbackAddr: addr}, nil
}

// SetMode changes routing mode (auto | direct | relay | fallback) immediately.
func (b *Bind) SetMode(mode string) {
	if norm, ok := protocol.NormalizeMode(mode); ok {
		mode = norm
	} else {
		mode = protocol.ModeAuto
	}
	b.mu.Lock()
	b.mode = mode
	b.refreshPeerPathsLocked()
	b.mu.Unlock()
	b.TriggerProbe()
}

// SetPreferredRelay pins a specific relay ID when routing in relay mode (empty = auto-pick best).
func (b *Bind) SetPreferredRelay(relayID string) {
	b.mu.Lock()
	b.preferredRelayID = strings.TrimSpace(relayID)
	b.refreshPeerPathsLocked()
	b.mu.Unlock()
}

// SetRelayTickets configures per-relay signed tickets (used for node-hosted jump relays).
func (b *Bind) SetRelayTickets(tickets map[string]protocol.RelayTicket) {
	b.mu.Lock()
	if len(tickets) == 0 {
		b.relayTickets = nil
	} else {
		cp := make(map[string]protocol.RelayTicket, len(tickets))
		for k, v := range tickets {
			cp[k] = v
		}
		b.relayTickets = cp
	}
	b.mu.Unlock()
}

func (b *Bind) ticketForRelayLocked(relayID string) protocol.RelayTicket {
	if b.relayTickets != nil {
		if tk, ok := b.relayTickets[relayID]; ok && tk.Signature != "" {
			return tk
		}
	}
	return b.ticket
}

func (b *Bind) refreshPeerPathsLocked() {
	for pub, ps := range b.peers {
		pt, _, rc, _, epDesc, rtt := b.pickTransportLocked(pub, ps, b.mode)
		ps.setActivePathLocked(pt)
		if rc != nil {
			ps.activeRelayID = rc.info.ID
		} else {
			ps.activeRelayID = ""
		}
		ps.activeEP = epDesc
		if rtt > 0 {
			ps.activeRTTMs = rtt
		}
	}
}

// Mode returns current routing mode.
func (b *Bind) Mode() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.mode
}

// ApplyConfig updates peers, relays, and signed relay ticket from Control Plane bundle.
func (b *Bind) ApplyConfig(peers []protocol.PeerInfo, relays []protocol.RelayInfo, ticket protocol.RelayTicket) {
	b.mu.Lock()
	b.ticket = ticket

	nextPeers := make(map[[32]byte]*peerState, len(peers))
	nextIP := make(map[string][32]byte, len(peers))
	nextIPAddr := make(map[netip.Addr]*peerState, len(peers))
	nextAddr := make(map[netip.AddrPort]*peerState)
	for _, p := range peers {
		pub, err := protocol.DecodePubKey(p.PubKey)
		if err != nil {
			continue
		}
		ps, exists := b.peers[pub]
		if !exists {
			ps = &peerState{
				pubKey:       pub,
				pubB64:       p.PubKey,
				selfEndpoint: &PeerEndpoint{pubKey: pub, hasPub: true},
			}
			ps.setActivePathLocked(protocol.PathNone)
		}
		ps.nodeID = p.NodeID
		ps.overlayIP = p.OverlayIP
		ps.directEndpoints = append([]string(nil), p.DirectEndpoints...)
		ps.routeMode = strings.TrimSpace(p.RouteMode)
		ps.routeRelayID = strings.TrimSpace(p.RouteRelayID)
		if len(p.ReachableRelays) > 0 {
			rr := make(map[string]struct{}, len(p.ReachableRelays))
			for _, rid := range p.ReachableRelays {
				if rid = strings.TrimSpace(rid); rid != "" {
					rr[rid] = struct{}{}
				}
			}
			prevRR := ps.reachableRelays
			ps.reachableRelays = rr
			// If the peer just gained a locally-healthy relay that strictly outranks our current
			// rxRelay (e.g. peer returned to office LAN jump-relay while traffic was on relay-bj),
			// clear rxRelay stickiness so the next packet upgrades immediately.
			if obs := ps.rxRelay.Load(); obs != nil && obs.relayID != "" {
				if oldRC, hasOld := b.relays[obs.relayID]; hasOld {
					nowCheck := time.Now()
					for rid := range rr {
						if _, hadBefore := prevRR[rid]; hadBefore {
							continue
						}
						if newRC, hasNew := b.relays[rid]; hasNew && relayOutranks(newRC.info, oldRC.info) {
							uOK, wOK, _, _ := newRC.healthState(nowCheck, b.opts.DisableUDP)
							if uOK || wOK {
								ps.rxRelay.Store(nil)
								ps.upgradeTargetID = rid
								ps.upgradeGraceUntil.Store(nowCheck.Add(5 * time.Second).UnixNano())
								break
							}
						}
					}
				}
			}
		} else {
			ps.reachableRelays = nil
		}
		nextPeers[pub] = ps
		if p.OverlayIP != "" {
			nextIP[p.OverlayIP] = pub
			if parsedIP, err := netip.ParseAddr(strings.TrimSpace(p.OverlayIP)); err == nil {
				nextIPAddr[parsedIP.Unmap()] = ps
			}
		}
		epSet := make(map[netip.AddrPort]struct{}, len(p.DirectEndpoints))
		for _, ep := range p.DirectEndpoints {
			if ap, err := netip.ParseAddrPort(ep); err == nil {
				ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
				nextAddr[ap] = ps
				epSet[ap] = struct{}{}
			} else if addr, err := net.ResolveUDPAddr("udp4", ep); err == nil {
				ap := addr.AddrPort()
				ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
				nextAddr[ap] = ps
				epSet[ap] = struct{}{}
			}
		}
		// Prune stale directAddr that is no longer in the peer's reported DirectEndpoints.
		if ps.directAddr.IsValid() {
			if _, inNew := epSet[ps.directAddr]; inNew || ps.isDirectFresh(time.Now().UnixNano()) {
				nextAddr[ps.directAddr] = ps
			} else {
				ps.directAddr = netip.AddrPort{}
			}
		}
		ps.probeCandidates = nil
	}
	b.peers = nextPeers
	b.ipToPub = nextIP
	b.ipAddrToPeer = nextIPAddr
	b.addrToPeer = nextAddr

	// Reconcile relays.
	sortedRelays := append([]protocol.RelayInfo(nil), relays...)
	sort.Slice(sortedRelays, func(i, j int) bool { return sortedRelays[i].Priority < sortedRelays[j].Priority })

	wanted := make(map[string]protocol.RelayInfo, len(sortedRelays))
	order := make([]string, 0, len(sortedRelays))
	for _, r := range sortedRelays {
		if !r.Enabled {
			continue
		}
		wanted[r.ID] = r
		order = append(order, r.ID)
	}
	b.relayInfos = wanted

	var toStop []*relayClient
	for id, rc := range b.relays {
		want, keep := wanted[id]
		if !keep || want.UDPAddr != rc.info.UDPAddr || want.WSSURL != rc.info.WSSURL || want.CertSHA256 != rc.info.CertSHA256 || want.Region != rc.info.Region || want.Priority != rc.info.Priority {
			toStop = append(toStop, rc)
			delete(b.relays, id)
		}
	}

	var toStart []*relayClient
	for _, id := range order {
		if _, exists := b.relays[id]; !exists {
			rc := &relayClient{
				info:   wanted[id],
				bind:   b,
				wakeCh: make(chan struct{}, 1),
			}
			if b.opened && b.ctx != nil {
				rc.ctx, rc.cancel = context.WithCancel(b.ctx)
				toStart = append(toStart, rc)
			}
			b.relays[id] = rc
		}
	}
	b.relayOrder = order
	b.refreshPeerPathsLocked()
	b.mu.Unlock()

	for _, rc := range toStop {
		rc.stop()
	}
	for _, rc := range toStart {
		go rc.run()
	}
	b.TriggerProbe()
}

// PathForAddr returns the current active path type for an overlay netip.Addr with zero string allocation.
func (b *Bind) PathForAddr(ip netip.Addr) string {
	b.mu.RLock()
	ps := b.ipAddrToPeer[ip.Unmap()]
	b.mu.RUnlock()
	if ps != nil {
		return ps.loadActivePath()
	}
	return protocol.PathNone
}

// PathForIP returns the current active path type for an overlay IP (used by AuditingTUN).
func (b *Bind) PathForIP(overlayIP string) string {
	if ip, err := netip.ParseAddr(overlayIP); err == nil {
		return b.PathForAddr(ip)
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if pub, ok := b.ipToPub[overlayIP]; ok {
		if ps, exists := b.peers[pub]; exists && ps.activePath != "" {
			return ps.activePath
		}
	}
	return protocol.PathNone
}

// SnapshotPeerStates returns live telemetry for every configured peer.
func (b *Bind) SnapshotPeerStates() ([]protocol.PeerPathState, string, float64, uint64, uint64) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	states := make([]protocol.PeerPathState, 0, len(b.peers))
	pathScore := map[string]int{
		protocol.PathDirect:      5,
		protocol.PathLANRelay:    4,
		protocol.PathRelayUDP:    3,
		protocol.PathRelayWSS:    2,
		protocol.PathFallbackWSS: 1,
		protocol.PathNone:        0,
	}
	bestPath := protocol.PathNone
	var rttSum float64
	var rttCnt int

	nowNano := time.Now().UnixNano()
	for _, ps := range b.peers {
		directOK := ps.isDirectFresh(nowNano)
		st := protocol.PeerPathState{
			PeerNodeID:      ps.nodeID,
			PeerPubKey:      ps.pubB64,
			PeerIP:          ps.overlayIP,
			PathType:        ps.activePath,
			RelayID:         ps.activeRelayID,
			Endpoint:        ps.activeEP,
			RTTMs:           ps.activeRTTMs,
			DirectReachable: directOK,
			DirectRTTMs:     ps.directRTTMs,
			DataPlaneAlive:  ps.isDataPlaneAlive(nowNano),
			TxBytes:         ps.txBytes.Load(),
			RxBytes:         ps.rxBytes.Load(),
			LastHandshake:   ps.lastHandshake,
		}
		if st.PathType == "" {
			st.PathType = protocol.PathNone
		}
		if pathScore[st.PathType] > pathScore[bestPath] {
			bestPath = st.PathType
		}
		if st.RTTMs > 0 {
			rttSum += st.RTTMs
			rttCnt++
		}
		states = append(states, st)
	}
	var avgRTT float64
	if rttCnt > 0 {
		avgRTT = rttSum / float64(rttCnt)
	}
	return states, bestPath, avgRTT, b.txTotal.Load(), b.rxTotal.Load()
}

// SnapshotRelayTelemetry returns observed versions and live RTTs for reachable relays.
// This lets the Control Plane display live versions even for private LAN relays it cannot probe directly.
func (b *Bind) SnapshotRelayTelemetry() (map[string]string, map[string]float64) {
	b.mu.RLock()
	relays := make([]*relayClient, 0, len(b.relays))
	for _, rc := range b.relays {
		relays = append(relays, rc)
	}
	b.mu.RUnlock()

	versions := map[string]string{}
	rtts := map[string]float64{}
	now := time.Now()
	for _, rc := range relays {
		rc.mu.RLock()
		ver := rc.remoteVersion
		udpOK := !b.opts.DisableUDP && rc.udpAuthed && rc.udpConn != nil && !rc.closed && now.Sub(rc.udpSeen) < 45*time.Second
		wsOK := rc.wsAuthed && rc.wsSess != nil && !rc.wsSess.isStopped() && !rc.closed && now.Sub(rc.wsSeen) < 45*time.Second
		rtt := 0.0
		if udpOK && rc.udpRTTMs > 0 {
			rtt = rc.udpRTTMs
		} else if wsOK && rc.wsRTTMs > 0 {
			rtt = rc.wsRTTMs
		}
		rc.mu.RUnlock()
		if !udpOK && !wsOK {
			continue
		}
		if ver != "" {
			versions[rc.info.ID] = ver
		}
		if rtt > 0 {
			rtts[rc.info.ID] = rtt
		} else {
			rtts[rc.info.ID] = 0.1
		}
	}
	if len(versions) == 0 {
		versions = nil
	}
	if len(rtts) == 0 {
		rtts = nil
	}
	return versions, rtts
}

// Send implements conn.Bind.Send, routing WireGuard packets through the best permitted path.
// Hot-path steady-state sends take a single RLock, update counters atomically, and use pooled buffers.
func (b *Bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	pe, ok := ep.(*PeerEndpoint)
	if !ok {
		return errors.New("unexpected endpoint type")
	}

	b.mu.RLock()
	if b.closed || !b.opened {
		b.mu.RUnlock()
		return net.ErrClosed
	}
	dconn := b.directConn
	if !pe.hasPub {
		fallbackAddr := pe.fallbackAddr
		b.mu.RUnlock()
		if fallbackAddr != nil && dconn != nil && !b.opts.DisableDirect {
			var total uint64
			for _, pkt := range bufs {
				_, _ = dconn.WriteToUDP(pkt, fallbackAddr)
				total += uint64(len(pkt))
			}
			b.txTotal.Add(total)
			return nil
		}
		return errors.New("no reachable direct or relay path")
	}

	ps := b.peers[pe.pubKey]
	pathType, directAddr, rc, useWS, epDesc, rtt := b.pickTransportLocked(pe.pubKey, ps, b.mode)
	var wantRelayID string
	if rc != nil {
		wantRelayID = rc.info.ID
	}
	needMetaUpdate := ps != nil && (ps.activePath != pathType || ps.activeRelayID != wantRelayID || ps.activeEP != epDesc)
	b.mu.RUnlock()

	if needMetaUpdate {
		b.mu.Lock()
		if ps == b.peers[pe.pubKey] {
			ps.setActivePathLocked(pathType)
			ps.activeRelayID = wantRelayID
			ps.activeEP = epDesc
			if rtt > 0 {
				ps.activeRTTMs = rtt
			}
		}
		b.mu.Unlock()
	}

	switch {
	case pathType == protocol.PathDirect && directAddr.IsValid() && dconn != nil:
		var total uint64
		for _, pkt := range bufs {
			if _, err := dconn.WriteToUDPAddrPort(pkt, directAddr); err != nil {
				if total > 0 {
					b.txTotal.Add(total)
					if ps != nil {
						ps.txBytes.Add(total)
					}
				}
				return err
			}
			total += uint64(len(pkt))
		}
		b.txTotal.Add(total)
		if ps != nil {
			ps.txBytes.Add(total)
		}
		return nil

	case rc != nil:
		var total uint64
		if !useWS {
			for _, pkt := range bufs {
				bp, frame := getPooledBuf(protocol.RelayDataHeader + len(pkt))
				frame[0] = protocol.FrameMagic0
				frame[1] = protocol.FrameMagic1
				frame[2] = protocol.TypeRelayData
				frame[3] = 0
				copy(frame[4:36], pe.pubKey[:])
				copy(frame[36:], pkt)
				err := rc.sendUDP(frame)
				putPooledBuf(bp)
				if err != nil {
					if total > 0 {
						b.txTotal.Add(total)
						if ps != nil {
							ps.txBytes.Add(total)
						}
					}
					return err
				}
				total += uint64(len(pkt))
			}
		} else {
			for _, pkt := range bufs {
				frame := protocol.BuildRelayDataFrame(pe.pubKey, pkt)
				if err := rc.sendWS(frame); err != nil {
					if total > 0 {
						b.txTotal.Add(total)
						if ps != nil {
							ps.txBytes.Add(total)
						}
					}
					return err
				}
				total += uint64(len(pkt))
			}
		}
		b.txTotal.Add(total)
		if ps != nil {
			ps.txBytes.Add(total)
		}
		return nil
	}

	return errors.New("no reachable direct or relay path")
}

func (b *Bind) pickTransport(pub [32]byte, ps *peerState, mode string) (pathType string, directAddr netip.AddrPort, rc *relayClient, useWS bool, epDesc string, rtt float64) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.pickTransportLocked(pub, ps, mode)
}

func (b *Bind) pickTransportLocked(pub [32]byte, ps *peerState, mode string) (pathType string, directAddr netip.AddrPort, rc *relayClient, useWS bool, epDesc string, rtt float64) {
	nowNano := time.Now().UnixNano()

	// Check control-plane pairwise route policy for this specific peer (A <-> B) first.
	if ps != nil && ps.routeMode != "" && ps.routeMode != protocol.RouteModeAuto {
		switch ps.routeMode {
		case protocol.RouteModeDirect:
			if !b.opts.DisableDirect {
				if ps.isDirectFresh(nowNano) {
					return protocol.PathDirect, ps.directAddr, nil, false, ps.directAddr.String(), ps.directRTTMs
				}
				if len(ps.directEndpoints) > 0 {
					if ap, err := netip.ParseAddrPort(ps.directEndpoints[0]); err == nil {
						ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
						return protocol.PathDirect, ap, nil, false, ap.String(), 0
					}
					if addr, err := net.ResolveUDPAddr("udp4", ps.directEndpoints[0]); err == nil {
						ap := addr.AddrPort()
						ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
						return protocol.PathDirect, ap, nil, false, ap.String(), 0
					}
				}
			}
			return protocol.PathNone, netip.AddrPort{}, nil, false, "", 0

		case protocol.RouteModeRelay:
			if ps.routeRelayID != "" && ps.peerReachesRelay(ps.routeRelayID, nowNano) {
				if rc, ws, pt, desc, r := b.findHealthyRelayByIDLocked(ps.routeRelayID); rc != nil {
					return pt, netip.AddrPort{}, rc, ws, desc, r
				}
			}
			// Graceful fallback if pinned relay is unreachable by either side: prefer common/rx healthy relay first.
			if rc, ws, pt, desc, r := b.pickBestRelayForPeerLocked(ps); rc != nil {
				return pt, netip.AddrPort{}, rc, ws, desc, r
			}
			if ps.routeRelayID != "" {
				if rc, ws, pt, desc, r := b.findHealthyRelayByIDLocked(ps.routeRelayID); rc != nil {
					return pt, netip.AddrPort{}, rc, ws, desc, r
				}
			}
			return protocol.PathNone, netip.AddrPort{}, nil, false, "", 0

		case protocol.RouteModeRelayFallback:
			if !b.opts.DisableDirect && ps.isDirectFresh(nowNano) {
				return protocol.PathDirect, ps.directAddr, nil, false, ps.directAddr.String(), ps.directRTTMs
			}
			if ps.routeRelayID != "" && ps.peerReachesRelay(ps.routeRelayID, nowNano) {
				if rc, ws, pt, desc, r := b.findHealthyRelayByIDLocked(ps.routeRelayID); rc != nil {
					return pt, netip.AddrPort{}, rc, ws, desc, r
				}
			}
			if rc, ws, pt, desc, r := b.pickBestRelayForPeerLocked(ps); rc != nil {
				return pt, netip.AddrPort{}, rc, ws, desc, r
			}
			if ps.routeRelayID != "" {
				if rc, ws, pt, desc, r := b.findHealthyRelayByIDLocked(ps.routeRelayID); rc != nil {
					return pt, netip.AddrPort{}, rc, ws, desc, r
				}
			}
			return protocol.PathNone, netip.AddrPort{}, nil, false, "", 0
		}
	}

	// P0: Direct LAN/Campus UDP (allowed in ModeAuto and ModeDirectOnly)
	if !b.opts.DisableDirect && (mode == protocol.ModeAuto || mode == protocol.ModeDirectOnly) && ps != nil {
		if ps.isDirectFresh(nowNano) {
			return protocol.PathDirect, ps.directAddr, nil, false, ps.directAddr.String(), ps.directRTTMs
		}
		if mode == protocol.ModeDirectOnly && len(ps.directEndpoints) > 0 {
			if ap, err := netip.ParseAddrPort(ps.directEndpoints[0]); err == nil {
				ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
				return protocol.PathDirect, ap, nil, false, ap.String(), 0
			}
			if addr, err := net.ResolveUDPAddr("udp4", ps.directEndpoints[0]); err == nil {
				ap := addr.AddrPort()
				ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
				return protocol.PathDirect, ap, nil, false, ap.String(), 0
			}
		}
	}

	if mode == protocol.ModeDirectOnly {
		// In strict direct-only mode, allow LAN relay only (prefer rxRelay or common LAN relay), never public relays.
		if rc, ws, pt, desc, r := b.freshRxRelayLocked(ps, "lan", nowNano); rc != nil {
			return pt, netip.AddrPort{}, rc, ws, desc, r
		}
		if rc, ws, pt, desc, r := b.findHealthyRelayForPeerLocked("lan", ps, true); rc != nil {
			return pt, netip.AddrPort{}, rc, ws, desc, r
		}
		if rc, ws, pt, desc, r := b.findHealthyRelayForPeerLocked("lan", ps, false); rc != nil {
			return pt, netip.AddrPort{}, rc, ws, desc, r
		}
		return protocol.PathNone, netip.AddrPort{}, nil, false, "", 0
	}

	// Explicit relay pinning (supports any number of configured relays, including built-in control relay).
	// Respect peerReachesRelay (which accounts for both ReachableRelays and fresh rxRelay): if the peer
	// is proven to be arriving via a different relay or excludes preferredRelayID, prefer a common/rx relay
	// first so pinning a LAN jump-relay on one host never blackholes WAN peers.
	if mode == protocol.ModeRelay && b.preferredRelayID != "" {
		if ps == nil || ps.peerReachesRelay(b.preferredRelayID, nowNano) {
			if rc, ws, pt, desc, r := b.findHealthyRelayByIDLocked(b.preferredRelayID); rc != nil {
				return pt, netip.AddrPort{}, rc, ws, desc, r
			}
		} else {
			if rc, ws, pt, desc, r := b.pickBestRelayForPeerLocked(ps); rc != nil {
				return pt, netip.AddrPort{}, rc, ws, desc, r
			}
			if rc, ws, pt, desc, r := b.findHealthyRelayByIDLocked(b.preferredRelayID); rc != nil {
				return pt, netip.AddrPort{}, rc, ws, desc, r
			}
		}
	}

	// Mode-specific relay pinning (prefer fresh rxRelay / common relay in that tier first, then common relay across tiers).
	if mode == protocol.ModeRelay {
		if rc, ws, pt, desc, r := b.freshRxRelayLocked(ps, "edge", nowNano); rc != nil {
			return pt, netip.AddrPort{}, rc, ws, desc, r
		}
		if rc, ws, pt, desc, r := b.findHealthyRelayForPeerLocked("edge", ps, true); rc != nil {
			return pt, netip.AddrPort{}, rc, ws, desc, r
		}
		if ps != nil && len(ps.reachableRelays) > 0 {
			if rc, ws, pt, desc, r := b.pickBestRelayForPeerLocked(ps); rc != nil {
				return pt, netip.AddrPort{}, rc, ws, desc, r
			}
		}
		if rc, ws, pt, desc, r := b.findHealthyRelayForPeerLocked("edge", ps, false); rc != nil {
			return pt, netip.AddrPort{}, rc, ws, desc, r
		}
	}
	if mode == protocol.ModeFallback {
		if rc, ws, pt, desc, r := b.freshRxRelayLocked(ps, "fallback", nowNano); rc != nil {
			return pt, netip.AddrPort{}, rc, ws, desc, r
		}
		if rc, ws, pt, desc, r := b.findHealthyRelayForPeerLocked("fallback", ps, true); rc != nil {
			return pt, netip.AddrPort{}, rc, ws, desc, r
		}
		if rc, ws, pt, desc, r := b.findHealthyRelayForPeerLocked("fallback", ps, false); rc != nil {
			return pt, netip.AddrPort{}, rc, ws, desc, r
		}
	}

	// Auto tier order: fresh rxRelay -> P1 lan -> P2/P3 edge -> P4 fallback -> any, strictly preferring
	// relays where BOTH local node AND target peer are authenticated (prevents relay split-brain).
	if rc, ws, pt, desc, r := b.pickBestRelayForPeerLocked(ps); rc != nil {
		return pt, netip.AddrPort{}, rc, ws, desc, r
	}
	return protocol.PathNone, netip.AddrPort{}, nil, false, "", 0
}

func (b *Bind) freshRxRelayLocked(ps *peerState, requiredRegion string, nowNano int64) (*relayClient, bool, string, string, float64) {
	if ps == nil {
		return nil, false, protocol.PathNone, "", 0
	}
	obs := ps.rxRelay.Load()
	if obs == nil || obs.relayID == "" || nowNano-obs.seenNano >= int64(35*time.Second) {
		return nil, false, protocol.PathNone, "", 0
	}
	rc, ok := b.relays[obs.relayID]
	if !ok {
		return nil, false, protocol.PathNone, "", 0
	}
	if requiredRegion != "" && protocol.NormalizeRegion(rc.info.Region) != requiredRegion {
		return nil, false, protocol.PathNone, "", 0
	}
	return b.findHealthyRelayByIDLocked(obs.relayID)
}

func relayTierRank(region string) int {
	switch protocol.NormalizeRegion(region) {
	case "lan":
		return 0
	case "edge":
		return 1
	case "fallback":
		return 2
	default:
		return 3
	}
}

func relayOutranks(cand, cur protocol.RelayInfo) bool {
	ct, ot := relayTierRank(cand.Region), relayTierRank(cur.Region)
	if ct != ot {
		return ct < ot
	}
	return cand.Priority < cur.Priority
}

func (b *Bind) onRelayHealthyLocked(relayID string) {
	rc, ok := b.relays[relayID]
	if !ok {
		return
	}
	// If a higher-tier/priority relay just became healthy and a peer is known to reach it,
	// clear any lower-ranked rxRelay stickiness so the next packet upgrades seamlessly
	// (e.g. returning from WAN relay-bj back to office LAN jump-relay).
	for _, ps := range b.peers {
		if ps == nil || len(ps.reachableRelays) == 0 {
			continue
		}
		if _, peerHas := ps.reachableRelays[relayID]; !peerHas {
			continue
		}
		obs := ps.rxRelay.Load()
		if obs == nil || obs.relayID == "" || obs.relayID == relayID {
			continue
		}
		if oldRC, exists := b.relays[obs.relayID]; exists && relayOutranks(rc.info, oldRC.info) {
			ps.rxRelay.Store(nil)
			ps.upgradeTargetID = relayID
			ps.upgradeGraceUntil.Store(time.Now().Add(5 * time.Second).UnixNano())
		}
	}
}

func (b *Bind) pickBestRelayForPeerLocked(ps *peerState) (*relayClient, bool, string, string, float64) {
	nowNano := time.Now().UnixNano()
	tiers := []string{"lan", "edge", "fallback", ""}

	// Pass 0: Reply symmetry — if we received real WireGuard packets from this peer over a
	// still-healthy relay within the last 35s, reply via that exact relay immediately.
	// This prevents asymmetric blackholes even when control-plane ReachableRelays is empty or stale.
	if rc, ws, pt, desc, r := b.freshRxRelayLocked(ps, "", nowNano); rc != nil {
		return rc, ws, pt, desc, r
	}

	// Pass 1: pick the highest-priority relay reachable by BOTH local node and target peer.
	if ps != nil && len(ps.reachableRelays) > 0 {
		for _, tier := range tiers {
			if rc, ws, pt, desc, r := b.findHealthyRelayForPeerLocked(tier, ps, true); rc != nil {
				return rc, ws, pt, desc, r
			}
		}
	}
	// Pass 2: fallback to best locally healthy relay (e.g. legacy peer or initial startup before telemetry).
	for _, tier := range tiers {
		if rc, ws, pt, desc, r := b.findHealthyRelayForPeerLocked(tier, ps, false); rc != nil {
			return rc, ws, pt, desc, r
		}
	}
	return nil, false, protocol.PathNone, "", 0
}

func (rc *relayClient) healthState(now time.Time, disableUDP bool) (udpOK bool, wsOK bool, uRTT float64, wRTT float64) {
	rc.mu.RLock()
	defer rc.mu.RUnlock()
	if rc.closed {
		return false, false, 0, 0
	}
	udpOK = !disableUDP && rc.udpAuthed && rc.udpConn != nil && now.Sub(rc.udpSeen) < 35*time.Second
	wsOK = rc.wsAuthed && rc.wsSess != nil && !rc.wsSess.isStopped() && now.Sub(rc.wsSeen) < 45*time.Second
	return udpOK, wsOK, rc.udpRTTMs, rc.wsRTTMs
}

func (b *Bind) findHealthyRelayByIDLocked(relayID string) (*relayClient, bool, string, string, float64) {
	rc, ok := b.relays[relayID]
	if !ok {
		return nil, false, protocol.PathNone, "", 0
	}
	tier := protocol.NormalizeRegion(rc.info.Region)
	udpOK, wsOK, uRTT, wRTT := rc.healthState(time.Now(), b.opts.DisableUDP)

	if udpOK {
		pt := protocol.PathRelayUDP
		if tier == "lan" {
			pt = protocol.PathLANRelay
		} else if tier == "fallback" {
			pt = protocol.PathFallbackWSS
		}
		return rc, false, pt, rc.info.UDPAddr, uRTT
	}
	if wsOK {
		pt := protocol.PathRelayWSS
		if tier == "lan" {
			pt = protocol.PathLANRelay
		} else if tier == "fallback" {
			pt = protocol.PathFallbackWSS
		}
		return rc, true, pt, rc.info.WSSURL, wRTT
	}
	return nil, false, protocol.PathNone, "", 0
}

func (ps *peerState) peerReachesRelayStrict(relayID string, nowNano int64) bool {
	if ps == nil {
		return false
	}
	if obs := ps.rxRelay.Load(); obs != nil && obs.relayID == relayID && nowNano-obs.seenNano < int64(35*time.Second) {
		return true
	}
	if len(ps.reachableRelays) == 0 {
		return false
	}
	_, ok := ps.reachableRelays[relayID]
	return ok
}

func (ps *peerState) peerReachesRelay(relayID string, nowNano int64) bool {
	if ps == nil {
		return true
	}
	obs := ps.rxRelay.Load()
	rxFresh := obs != nil && obs.relayID != "" && nowNano-obs.seenNano < int64(35*time.Second)
	if rxFresh && obs.relayID == relayID {
		return true
	}
	if len(ps.reachableRelays) == 0 {
		// If we recently observed packets arriving on a specific relay, do NOT treat unknown
		// ReachableRelays as "all relays reachable" (prevents replying into unreachable LAN jumps).
		return !rxFresh
	}
	_, ok := ps.reachableRelays[relayID]
	return ok
}

func (b *Bind) findHealthyRelayLocked(region string) (*relayClient, bool, string, string, float64) {
	return b.findHealthyRelayForPeerLocked(region, nil, false)
}

func (b *Bind) findHealthyRelayForPeerLocked(region string, ps *peerState, requireCommon bool) (*relayClient, bool, string, string, float64) {
	now := time.Now()
	nowNano := now.UnixNano()
	for _, id := range b.relayOrder {
		rc, ok := b.relays[id]
		if !ok {
			continue
		}
		if requireCommon && !ps.peerReachesRelay(id, nowNano) {
			continue
		}
		tier := protocol.NormalizeRegion(rc.info.Region)
		if region != "" && tier != region {
			continue
		}
		udpOK, wsOK, uRTT, wRTT := rc.healthState(now, b.opts.DisableUDP)

		if udpOK {
			pt := protocol.PathRelayUDP
			if tier == "lan" {
				pt = protocol.PathLANRelay
			} else if tier == "fallback" {
				pt = protocol.PathFallbackWSS
			}
			return rc, false, pt, rc.info.UDPAddr, uRTT
		}
		if wsOK {
			pt := protocol.PathRelayWSS
			if tier == "lan" {
				pt = protocol.PathLANRelay
			} else if tier == "fallback" {
				pt = protocol.PathFallbackWSS
			}
			return rc, true, pt, rc.info.WSSURL, wRTT
		}
	}
	return nil, false, protocol.PathNone, "", 0
}

func (b *Bind) receiveWithCtx(ctx context.Context, packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	if ctx == nil {
		return 0, net.ErrClosed
	}
	select {
	case <-ctx.Done():
		return 0, net.ErrClosed
	case pkt := <-b.incomingCh:
		sizes[0] = copy(packets[0], pkt.data)
		eps[0] = pkt.ep
		putPooledBuf(pkt.bufPtr)
		count := 1
		limit := len(packets)
		for count < limit {
			select {
			case pkt = <-b.incomingCh:
				sizes[count] = copy(packets[count], pkt.data)
				eps[count] = pkt.ep
				putPooledBuf(pkt.bufPtr)
				count++
			default:
				return count, nil
			}
		}
		return count, nil
	}
}

func (b *Bind) directReadLoop(ctx context.Context, udpConn *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, addrPort, err := udpConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// Transient UDP error (e.g. ICMP port unreachable on Windows/macOS) — back off briefly and keep reading.
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Millisecond):
			}
			continue
		}
		if b.opts.DisableDirect {
			continue
		}
		addrPort = netip.AddrPortFrom(addrPort.Addr().Unmap(), addrPort.Port())
		if n == protocol.ProbePacketSize && protocol.IsPeerGateFrame(buf[:n]) {
			b.handleProbePacket(udpConn, addrPort, buf[:n])
			continue
		}
		// Standard raw WireGuard packet received directly!
		bp, cp := getPooledBuf(n)
		copy(cp, buf[:n])
		b.rxTotal.Add(uint64(n))

		nowNano := time.Now().UnixNano()
		b.mu.RLock()
		ps := b.addrToPeer[addrPort]
		mode := b.mode
		var ep conn.Endpoint
		needUpdate := false
		if ps != nil {
			ep = ps.selfEndpoint
			ps.rxBytes.Add(uint64(n))
			ps.lastRxUnix.Store(nowNano)
			// Only refresh bidirectional directSeenUnix when addrPort has already been verified
			// as bidirectional direct via TypeProbePong (prevents one-way UDP packets from
			// promoting an asymmetric path to direct).
			if ps.directAddr == addrPort {
				ps.directSeenUnix.Store(nowNano)
				if (mode == protocol.ModeAuto || mode == protocol.ModeDirectOnly) && ps.activePath != protocol.PathDirect {
					needUpdate = true
				}
			}
		}
		b.mu.RUnlock()

		if ps != nil && needUpdate {
			b.mu.Lock()
			if cur := b.addrToPeer[addrPort]; cur == ps && ps.directAddr == addrPort {
				if b.mode == protocol.ModeAuto || b.mode == protocol.ModeDirectOnly {
					ps.setActivePathLocked(protocol.PathDirect)
					ps.activeEP = addrPort.String()
				}
			}
			b.mu.Unlock()
		} else if ps == nil {
			uaddr := net.UDPAddrFromAddrPort(addrPort)
			ep = &PeerEndpoint{fallbackAddr: uaddr}
		}

		select {
		case b.incomingCh <- incomingPacket{data: cp, bufPtr: bp, ep: ep}:
		default:
			putPooledBuf(bp)
		}
	}
}

func (b *Bind) handleProbePacket(udpConn *net.UDPConn, addrPort netip.AddrPort, pkt []byte) {
	pktType, nonce, senderPub, tsNano, ok := protocol.ParseProbePacket(pkt)
	if !ok {
		return
	}
	now := time.Now()
	nowNano := now.UnixNano()
	switch pktType {
	case protocol.TypeProbePing:
		// Only reply to known allowed peers (defense-in-depth!).
		// Receiving a Ping proves one-way peer->local reachability only; record addrPort as a
		// probe candidate and reply with Pong, without marking bidirectional direct yet.
		b.mu.Lock()
		ps, known := b.peers[senderPub]
		if known {
			exists := false
			for _, c := range ps.probeCandidates {
				if c == addrPort {
					exists = true
					break
				}
			}
			if !exists {
				if len(ps.probeCandidates) >= 4 {
					ps.probeCandidates = ps.probeCandidates[1:]
				}
				ps.probeCandidates = append(ps.probeCandidates, addrPort)
			}
		}
		b.mu.Unlock()
		if known {
			pong := protocol.BuildProbePacket(protocol.TypeProbePong, nonce, b.localPub, tsNano)
			_, _ = udpConn.WriteToUDPAddrPort(pong, addrPort)
		}
	case protocol.TypeProbePong:
		// Only confirm bidirectional direct reachability when Pong matches an outstanding Ping
		// nonce sent to the same peer!
		b.mu.Lock()
		pending, ok := b.pendingPing[nonce]
		if ok && pending.pub == senderPub {
			delete(b.pendingPing, nonce)
			if ps, known := b.peers[senderPub]; known {
				ps.directAddr = addrPort
				ps.directSeenUnix.Store(nowNano)
				ps.directRTTMs = float64(now.Sub(pending.sentAt).Microseconds()) / 1000.0
				b.addrToPeer[addrPort] = ps
			}
		}
		b.mu.Unlock()
	}
}

func (b *Bind) probeLoop(ctx context.Context) {
	ticker := time.NewTicker(b.opts.ProbeInterval)
	defer ticker.Stop()
	b.TriggerProbe()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			b.TriggerProbe()
		}
	}
}

// TriggerProbe immediately sends direct UDP pings to every peer's reported LAN/campus endpoints.
func (b *Bind) TriggerProbe() {
	if b.opts.DisableDirect {
		return
	}
	b.mu.Lock()
	if !b.opened || b.directConn == nil {
		b.mu.Unlock()
		return
	}
	dconn := b.directConn
	type target struct {
		pub [32]byte
		eps []string
	}
	var targets []target
	for pub, ps := range b.peers {
		eps := append([]string(nil), ps.directEndpoints...)
		if ps.directAddr.IsValid() {
			eps = append(eps, ps.directAddr.String())
		}
		for _, cand := range ps.probeCandidates {
			if cand.IsValid() {
				eps = append(eps, cand.String())
			}
		}
		if len(eps) > 0 {
			targets = append(targets, target{pub: pub, eps: eps})
		}
	}
	// Prune old pending pings.
	cutoff := time.Now().Add(-10 * time.Second)
	for k, v := range b.pendingPing {
		if v.sentAt.Before(cutoff) {
			delete(b.pendingPing, k)
		}
	}
	b.mu.Unlock()

	now := time.Now()
	for _, t := range targets {
		seen := map[string]struct{}{}
		for _, epStr := range t.eps {
			if _, dup := seen[epStr]; dup {
				continue
			}
			seen[epStr] = struct{}{}
			var ap netip.AddrPort
			if parsed, err := netip.ParseAddrPort(epStr); err == nil {
				ap = netip.AddrPortFrom(parsed.Addr().Unmap(), parsed.Port())
			} else if addr, err := net.ResolveUDPAddr("udp4", epStr); err == nil {
				rawAP := addr.AddrPort()
				ap = netip.AddrPortFrom(rawAP.Addr().Unmap(), rawAP.Port())
			} else {
				continue
			}
			nonce := randUint64()
			b.mu.Lock()
			b.pendingPing[nonce] = pendingProbe{pub: t.pub, sentAt: now}
			if ps, ok := b.peers[t.pub]; ok {
				b.addrToPeer[ap] = ps
			}
			b.mu.Unlock()
			ping := protocol.BuildProbePacket(protocol.TypeProbePing, nonce, b.localPub, now.UnixNano())
			_, _ = dconn.WriteToUDPAddrPort(ping, ap)
		}
	}
}

// Relay client lifecycle (UDP + WSS with cert pinning & automatic reconnect)

func (rc *relayClient) run() {
	rc.mu.RLock()
	ctx := rc.ctx
	closed := rc.closed
	rc.mu.RUnlock()
	if closed || ctx == nil || ctx.Err() != nil {
		return
	}
	if rc.info.UDPAddr != "" && !rc.bind.opts.DisableUDP {
		go rc.udpLoop(ctx)
	}
	if rc.info.WSSURL != "" {
		go rc.wssLoop(ctx)
	}
}

func (rc *relayClient) stop() {
	rc.mu.Lock()
	rc.closed = true
	cancel := rc.cancel
	uconn := rc.udpConn
	wsSess := rc.wsSess
	rc.udpConn = nil
	rc.udpAuthed = false
	rc.wsSess = nil
	rc.wsAuthed = false
	rc.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if uconn != nil {
		_ = uconn.Close()
	}
	if wsSess != nil {
		wsSess.stop()
	}
}

func (rc *relayClient) udpLoop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		if err := rc.runUDPSession(ctx); err != nil {
			rc.mu.Lock()
			rc.udpAuthed = false
			rc.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

func (rc *relayClient) runUDPSession(ctx context.Context) error {
	raddr, err := net.ResolveUDPAddr("udp4", rc.info.UDPAddr)
	if err != nil {
		return err
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	if rc.bind.opts.Protector != nil {
		prot := rc.bind.opts.Protector
		d.Control = func(network, address string, c syscall.RawConn) error {
			_ = c.Control(func(fd uintptr) { prot.Protect(int(fd)) })
			return nil
		}
	}
	rawConn, err := d.DialContext(ctx, "udp4", raddr.String())
	if err != nil {
		return err
	}
	uconn := rawConn.(*net.UDPConn)
	_ = uconn.SetReadBuffer(4 * 1024 * 1024)
	_ = uconn.SetWriteBuffer(4 * 1024 * 1024)

	sessCtx, sessCancel := context.WithCancel(ctx)
	defer func() {
		sessCancel()
		_ = uconn.Close()
		rc.mu.Lock()
		if rc.udpConn == uconn {
			rc.udpConn = nil
			rc.udpAuthed = false
		}
		rc.mu.Unlock()
	}()

	rc.mu.Lock()
	if rc.closed {
		rc.mu.Unlock()
		return net.ErrClosed
	}
	rc.udpConn = uconn
	rc.udpAuthed = false
	rc.mu.Unlock()

	sendAuth := func() error {
		rc.bind.mu.RLock()
		tk := rc.bind.ticketForRelayLocked(rc.info.ID)
		rc.bind.mu.RUnlock()
		if tk.ExpiresAt > 0 && time.Now().Unix() >= tk.ExpiresAt-60 && rc.bind.opts.OnTicketExpired != nil {
			go rc.bind.opts.OnTicketExpired()
		}
		payload, _ := json.Marshal(tk)
		frame := make([]byte, protocol.FrameHeaderSize+len(payload))
		frame[0], frame[1], frame[2], frame[3] = protocol.FrameMagic0, protocol.FrameMagic1, protocol.TypeRelayAuth, 0
		copy(frame[4:], payload)
		_, werr := uconn.Write(frame)
		return werr
	}
	if err := sendAuth(); err != nil {
		return err
	}

	kaDone := make(chan struct{})
	go func() {
		defer close(kaDone)
		ticker := time.NewTicker(8 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-sessCtx.Done():
				_ = uconn.Close()
				return
			case <-ticker.C:
				rc.mu.RLock()
				authed := rc.udpAuthed
				stale := time.Since(rc.udpSeen) > 20*time.Second
				rc.mu.RUnlock()
				if !authed || stale {
					if err := sendAuth(); err != nil {
						sessCancel()
						_ = uconn.Close()
						return
					}
				}
				// Only send keepalives AFTER TypeRelayAuthOK proved bidirectional UDP.
				// Sending keepalives on unauthenticated one-way UDP would fool the relay into
				// thinking UDP is alive and blackholing return packets instead of using WSS.
				if authed {
					if _, err := uconn.Write(protocol.BuildRelayKeepalive(time.Now().UnixNano())); err != nil {
						sessCancel()
						_ = uconn.Close()
						return
					}
				}
			}
		}
	}()

	readTimeout := rc.bind.opts.UDPReadTimeout
	if readTimeout <= 0 {
		readTimeout = 30 * time.Second
	}
	buf := make([]byte, 65535)
	var lastReauth time.Time
	for {
		_ = uconn.SetReadDeadline(time.Now().Add(readTimeout))
		n, err := uconn.Read(buf)
		if err != nil {
			sessCancel()
			_ = uconn.Close()
			<-kaDone
			return err
		}
		if n < protocol.FrameHeaderSize || !protocol.IsPeerGateFrame(buf[:n]) {
			continue
		}
		switch buf[2] {
		case protocol.TypeRelayAuthOK:
			rc.mu.Lock()
			wasAuthed := rc.udpAuthed
			rc.udpAuthed = true
			rc.udpSeen = time.Now()
			rc.mu.Unlock()
			rc.bind.mu.Lock()
			if !wasAuthed {
				rc.bind.onRelayHealthyLocked(rc.info.ID)
			}
			rc.bind.refreshPeerPathsLocked()
			rc.bind.mu.Unlock()
			_, _ = uconn.Write(protocol.BuildRelayKeepalive(time.Now().UnixNano()))
		case protocol.TypeRelayReauth:
			rc.mu.Lock()
			rc.udpAuthed = false
			rc.mu.Unlock()
			if time.Since(lastReauth) >= time.Second {
				lastReauth = time.Now()
				_ = sendAuth()
			}
		case protocol.TypeRelayKeepalive:
			if n >= 12 {
				sentNs := int64(binary.BigEndian.Uint64(buf[4:12]))
				rtt := float64(time.Since(time.Unix(0, sentNs)).Microseconds()) / 1000.0
				rc.mu.Lock()
				rc.udpSeen = time.Now()
				if rtt > 0 && rtt < 10000 {
					rc.udpRTTMs = rtt
				}
				rc.mu.Unlock()
			}
		case protocol.TypeRelayData:
			if n > protocol.RelayDataHeader {
				rc.mu.Lock()
				rc.udpSeen = time.Now()
				rc.mu.Unlock()
				rc.deliverIncoming(buf[:n], false)
			}
		}
	}
}

// WakeRelays interrupts WSS reconnect backoff on all relays (and optionally closes active
// WSS connections so refreshed upstream proxy credentials take effect immediately).
func (b *Bind) WakeRelays(forceReconnect bool) {
	b.mu.RLock()
	relays := make([]*relayClient, 0, len(b.relays))
	for _, rc := range b.relays {
		relays = append(relays, rc)
	}
	b.mu.RUnlock()

	for _, rc := range relays {
		if rc.wakeCh != nil {
			select {
			case rc.wakeCh <- struct{}{}:
			default:
			}
		}
		if forceReconnect {
			rc.mu.RLock()
			sess := rc.wsSess
			rc.mu.RUnlock()
			if sess != nil {
				sess.stop()
			}
		}
	}
}

func (rc *relayClient) wssLoop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		_ = rc.runWSSSession(ctx)
		select {
		case <-ctx.Done():
			return
		case <-rc.wakeCh:
		case <-time.After(2 * time.Second):
		}
	}
}

func (rc *relayClient) runWSSSession(ctx context.Context) error {
	dialer := websocket.Dialer{
		HandshakeTimeout: 8 * time.Second,
	}
	netDialer := &net.Dialer{Timeout: 8 * time.Second}
	if rc.bind.opts.Protector != nil {
		prot := rc.bind.opts.Protector
		netDialer.Control = func(network, address string, c syscall.RawConn) error {
			_ = c.Control(func(fd uintptr) { prot.Protect(int(fd)) })
			return nil
		}
	}
	if rc.bind.opts.UpstreamProxy != nil {
		dialer.NetDialContext = rc.bind.opts.UpstreamProxy.WebsocketNetDialContext(rc.info.WSSURL, netDialer.DialContext)
	} else if rc.bind.opts.Protector != nil {
		dialer.NetDialContext = netDialer.DialContext
	}
	if rc.info.CertSHA256 != "" {
		dialer.TLSClientConfig = &tls.Config{
			InsecureSkipVerify:    true, // Verified strictly by VerifyPinnedCert below!
			VerifyPeerCertificate: relay.VerifyPinnedCert(rc.info.CertSHA256),
		}
	}

	ws, wsResp, err := dialer.DialContext(ctx, rc.info.WSSURL, nil)
	if err != nil {
		return err
	}
	if wsResp != nil {
		if ver := strings.TrimSpace(wsResp.Header.Get("X-PeerGate-Version")); ver != "" {
			rc.mu.Lock()
			rc.remoteVersion = ver
			rc.mu.Unlock()
		}
	}

	sess := newWSSession(ws)
	clearSession := func() {
		rc.mu.Lock()
		if rc.wsSess == sess {
			rc.wsSess = nil
			rc.wsAuthed = false
		}
		rc.mu.Unlock()
		sess.stop()
	}
	defer clearSession()

	// Send TypeRelayAuth frame immediately with write deadline.
	rc.bind.mu.RLock()
	tk := rc.bind.ticketForRelayLocked(rc.info.ID)
	rc.bind.mu.RUnlock()
	if tk.ExpiresAt > 0 && time.Now().Unix() >= tk.ExpiresAt-60 && rc.bind.opts.OnTicketExpired != nil {
		go rc.bind.opts.OnTicketExpired()
	}
	payload, _ := json.Marshal(tk)
	authFrame := make([]byte, protocol.FrameHeaderSize+len(payload))
	authFrame[0], authFrame[1], authFrame[2], authFrame[3] = protocol.FrameMagic0, protocol.FrameMagic1, protocol.TypeRelayAuth, 0
	copy(authFrame[4:], payload)
	_ = ws.SetWriteDeadline(time.Now().Add(8 * time.Second))
	if err := ws.WriteMessage(websocket.BinaryMessage, authFrame); err != nil {
		return err
	}

	rc.mu.Lock()
	if rc.closed {
		rc.mu.Unlock()
		return net.ErrClosed
	}
	rc.wsSess = sess
	rc.wsAuthed = false
	rc.mu.Unlock()

	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				clearSession()
				return
			case <-sess.stopCh:
				return
			case pkt := <-sess.sendCh:
				_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if err := ws.WriteMessage(websocket.BinaryMessage, pkt); err != nil {
					clearSession()
					return
				}
			case <-ticker.C:
				_ = ws.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if err := ws.WriteMessage(websocket.BinaryMessage, protocol.BuildRelayKeepalive(time.Now().UnixNano())); err != nil {
					clearSession()
					return
				}
			}
		}
	}()

	for {
		_ = ws.SetReadDeadline(time.Now().Add(35 * time.Second))
		mt, msg, err := ws.ReadMessage()
		if err != nil {
			clearSession()
			<-writeDone
			return err
		}
		if mt != websocket.BinaryMessage || len(msg) < protocol.FrameHeaderSize || !protocol.IsPeerGateFrame(msg) {
			continue
		}
		switch msg[2] {
		case protocol.TypeRelayAuthOK:
			rc.mu.Lock()
			wasAuthed := rc.wsAuthed
			if rc.wsSess == sess {
				rc.wsAuthed = true
				rc.wsSeen = time.Now()
			}
			rc.mu.Unlock()
			rc.bind.mu.Lock()
			if !wasAuthed {
				rc.bind.onRelayHealthyLocked(rc.info.ID)
			}
			rc.bind.refreshPeerPathsLocked()
			rc.bind.mu.Unlock()
			_ = sess.trySend(protocol.BuildRelayKeepalive(time.Now().UnixNano()))
		case protocol.TypeRelayKeepalive:
			if len(msg) >= 12 {
				sentNs := int64(binary.BigEndian.Uint64(msg[4:12]))
				rtt := float64(time.Since(time.Unix(0, sentNs)).Microseconds()) / 1000.0
				rc.mu.Lock()
				if rc.wsSess == sess {
					rc.wsSeen = time.Now()
					if rtt > 0 && rtt < 10000 {
						rc.wsRTTMs = rtt
					}
				}
				rc.mu.Unlock()
			}
		case protocol.TypeRelayData:
			if len(msg) > protocol.RelayDataHeader {
				rc.mu.Lock()
				if rc.wsSess == sess {
					rc.wsSeen = time.Now()
				}
				rc.mu.Unlock()
				rc.deliverIncoming(msg, true)
			}
		}
	}
}

func (rc *relayClient) sendUDP(frame []byte) error {
	rc.mu.RLock()
	uconn := rc.udpConn
	authed := rc.udpAuthed && !rc.closed
	rc.mu.RUnlock()
	if uconn == nil || !authed {
		return errors.New("relay UDP not ready")
	}
	_, err := uconn.Write(frame)
	return err
}

func (rc *relayClient) sendWS(frame []byte) error {
	rc.mu.RLock()
	sess := rc.wsSess
	authed := rc.wsAuthed && !rc.closed
	rc.mu.RUnlock()
	if !authed || sess == nil {
		return errors.New("relay WSS not ready")
	}
	return sess.trySend(frame)
}

func (rc *relayClient) deliverIncoming(frame []byte, viaWS bool) {
	var srcPub [32]byte
	copy(srcPub[:], frame[4:36])
	payloadLen := len(frame) - protocol.RelayDataHeader
	bp, wgPayload := getPooledBuf(payloadLen)
	copy(wgPayload, frame[protocol.RelayDataHeader:])

	rc.bind.rxTotal.Add(uint64(payloadLen))
	nowNano := time.Now().UnixNano()

	rc.bind.mu.RLock()
	ps := rc.bind.peers[srcPub]
	var ep conn.Endpoint
	needUpdate := false
	if ps != nil {
		ep = ps.selfEndpoint
		ps.rxBytes.Add(uint64(payloadLen))
		// During an active WAN->LAN upgrade grace window, deliver in-flight lower-ranked WAN
		// packets without letting them re-pin rxRelay back to the lower-ranked relay.
		suppressRxPin := false
		if grace := ps.upgradeGraceUntil.Load(); grace > nowNano {
			if targetID := ps.upgradeTargetID; targetID != "" && targetID != rc.info.ID {
				if targetRC, ok := rc.bind.relays[targetID]; ok && relayOutranks(targetRC.info, rc.info) {
					suppressRxPin = true
				}
			}
		}
		if !suppressRxPin {
			ps.rxRelay.Store(&rxRelayObs{relayID: rc.info.ID, seenNano: nowNano})
		}
		ps.lastRxUnix.Store(nowNano)
		if ps.activePath == "" || ps.activePath == protocol.PathNone {
			needUpdate = true
		}
	}
	rc.bind.mu.RUnlock()

	if ps != nil && needUpdate {
		tier := protocol.NormalizeRegion(rc.info.Region)
		pt := protocol.PathRelayUDP
		if tier == "lan" {
			pt = protocol.PathLANRelay
		} else if tier == "fallback" {
			pt = protocol.PathFallbackWSS
		} else if viaWS {
			pt = protocol.PathRelayWSS
		}
		rc.bind.mu.Lock()
		if cur := rc.bind.peers[srcPub]; cur == ps {
			if ps.activePath == "" || ps.activePath == protocol.PathNone {
				ps.setActivePathLocked(pt)
				ps.activeRelayID = rc.info.ID
			}
		}
		rc.bind.mu.Unlock()
	}
	if ep == nil {
		ep = &PeerEndpoint{pubKey: srcPub, hasPub: true}
	}

	select {
	case rc.bind.incomingCh <- incomingPacket{data: wgPayload, bufPtr: bp, ep: ep}:
	default:
		putPooledBuf(bp)
	}
}

func randUint64() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint64(b[:])
}
