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

type incomingPacket struct {
	data []byte
	ep   conn.Endpoint
}

type peerState struct {
	nodeID          string
	overlayIP       string
	pubKey          [32]byte
	pubB64          string
	directEndpoints []string
	directAddr      *net.UDPAddr
	directSeen      time.Time
	directRTTMs     float64
	routeMode       string              // optional pairwise policy: direct | relay | relay-fallback
	routeRelayID    string              // optional pinned relay ID for this peer
	reachableRelays map[string]struct{} // relay IDs this peer is currently authenticated on (from control plane)
	rxRelayID       string              // most recent relay ID we observed packets arriving from this peer on
	rxRelaySeen     time.Time

	activePath    string
	activeRelayID string
	activeEP      string
	activeRTTMs   float64
	txBytes       uint64
	rxBytes       uint64
	lastHandshake int64
}

type relayClient struct {
	info   protocol.RelayInfo
	bind   *Bind
	cancel context.CancelFunc

	mu         sync.RWMutex
	udpConn    *net.UDPConn
	udpAuthed  bool
	udpSeen    time.Time
	udpRTTMs   float64
	wsConn     *websocket.Conn
	wsSendCh   chan []byte
	wsAuthed      bool
	wsSeen        time.Time
	wsRTTMs       float64
	remoteVersion string
	closed        bool
}

// Options tunes PeerGateBind behavior (including test toggles for simulating network restrictions).
type Options struct {
	DirectPort    uint16
	Protector     SocketProtector
	DisableDirect bool
	DisableUDP    bool
	ProbeInterval time.Duration
}

// Bind implements wireguard-go's conn.Bind with strict 4-tier routing:
// P0 Direct LAN/Campus UDP -> P1 Campus Relay -> P2 Beijing UDP -> P3 Beijing WSS -> P4 Hong Kong WSS.
type Bind struct {
	localPub [32]byte
	opts     Options

	mu          sync.RWMutex
	opened      bool
	closed      bool
	ctx         context.Context
	cancel      context.CancelFunc
	mode             string // auto | direct | relay | fallback
	preferredRelayID string // optional pinned relay ID when mode == relay
	ticket           protocol.RelayTicket
	relayTickets     map[string]protocol.RelayTicket // per-relay tickets (e.g. node jump-relays)
	directConn       *net.UDPConn
	actualPort  uint16
	peers       map[[32]byte]*peerState
	ipToPub     map[string][32]byte
	addrToPub   map[string][32]byte
	relays      map[string]*relayClient
	relayOrder  []string
	pendingPing map[uint64]time.Time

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
		localPub:    localPub,
		opts:        opts,
		mode:        protocol.ModeAuto,
		peers:       make(map[[32]byte]*peerState),
		ipToPub:     make(map[string][32]byte),
		addrToPub:   make(map[string][32]byte),
		relays:      make(map[string]*relayClient),
		pendingPing: make(map[uint64]time.Time),
		incomingCh:  make(chan incomingPacket, 4096),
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

	go b.directReadLoop(udpConn)
	go b.probeLoop(b.ctx)

	// Start any relays that were configured prior to Open().
	for _, rc := range b.relays {
		go rc.run(b.ctx)
	}

	return []conn.ReceiveFunc{b.receive}, b.actualPort, nil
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
func (b *Bind) BatchSize() int            { return 1 }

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
		ps.activePath = pt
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
	nextAddr := make(map[string][32]byte)
	for _, p := range peers {
		pub, err := protocol.DecodePubKey(p.PubKey)
		if err != nil {
			continue
		}
		ps, exists := b.peers[pub]
		if !exists {
			ps = &peerState{
				pubKey:     pub,
				pubB64:     p.PubKey,
				activePath: protocol.PathNone,
			}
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
			ps.reachableRelays = rr
		} else {
			ps.reachableRelays = nil
		}
		nextPeers[pub] = ps
		if p.OverlayIP != "" {
			nextIP[p.OverlayIP] = pub
		}
		for _, ep := range p.DirectEndpoints {
			if addr, err := net.ResolveUDPAddr("udp4", ep); err == nil {
				nextAddr[addr.String()] = pub
			}
		}
		if ps.directAddr != nil {
			nextAddr[ps.directAddr.String()] = pub
		}
	}
	b.peers = nextPeers
	b.ipToPub = nextIP
	b.addrToPub = nextAddr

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

	var toStop []*relayClient
	for id, rc := range b.relays {
		want, keep := wanted[id]
		if !keep || want.UDPAddr != rc.info.UDPAddr || want.WSSURL != rc.info.WSSURL || want.CertSHA256 != rc.info.CertSHA256 {
			toStop = append(toStop, rc)
			delete(b.relays, id)
		}
	}

	var toStart []*relayClient
	for _, id := range order {
		if _, exists := b.relays[id]; !exists {
			rc := &relayClient{
				info:     wanted[id],
				bind:     b,
				wsSendCh: make(chan []byte, 512),
			}
			b.relays[id] = rc
			if b.opened {
				toStart = append(toStart, rc)
			}
		}
	}
	b.relayOrder = order
	b.refreshPeerPathsLocked()
	ctx := b.ctx
	b.mu.Unlock()

	for _, rc := range toStop {
		rc.stop()
	}
	for _, rc := range toStart {
		go rc.run(ctx)
	}
	b.TriggerProbe()
}

// PathForIP returns the current active path type for an overlay IP (used by AuditingTUN).
func (b *Bind) PathForIP(overlayIP string) string {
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

	now := time.Now()
	for _, ps := range b.peers {
		directOK := ps.directAddr != nil && now.Sub(ps.directSeen) < 15*time.Second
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
			TxBytes:         ps.txBytes,
			RxBytes:         ps.rxBytes,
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
		udpOK := rc.udpAuthed && now.Sub(rc.udpSeen) < 45*time.Second
		wsOK := rc.wsAuthed && now.Sub(rc.wsSeen) < 45*time.Second
		rtt := 0.0
		if udpOK && rc.udpRTTMs > 0 {
			rtt = rc.udpRTTMs
		} else if wsOK && rc.wsRTTMs > 0 {
			rtt = rc.wsRTTMs
		}
		rc.mu.RUnlock()
		if ver != "" {
			versions[rc.info.ID] = ver
		}
		if rtt > 0 {
			rtts[rc.info.ID] = rtt
		} else if udpOK || wsOK {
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
	mode := b.mode
	var ps *peerState
	if pe.hasPub {
		ps = b.peers[pe.pubKey]
	}
	b.mu.RUnlock()

	if !pe.hasPub && pe.fallbackAddr != nil && dconn != nil && !b.opts.DisableDirect {
		for _, pkt := range bufs {
			_, _ = dconn.WriteToUDP(pkt, pe.fallbackAddr)
			b.txTotal.Add(uint64(len(pkt)))
		}
		return nil
	}

	// Pick optimal transport path respecting strict mode & campus-direct priority.
	pathType, directAddr, rc, useWS, epDesc, rtt := b.pickTransport(pe.pubKey, ps, mode)

	if ps != nil {
		b.mu.Lock()
		ps.activePath = pathType
		if rc != nil {
			ps.activeRelayID = rc.info.ID
		} else {
			ps.activeRelayID = ""
		}
		ps.activeEP = epDesc
		if rtt > 0 {
			ps.activeRTTMs = rtt
		}
		for _, pkt := range bufs {
			ps.txBytes += uint64(len(pkt))
		}
		b.mu.Unlock()
	}

	switch {
	case pathType == protocol.PathDirect && directAddr != nil && dconn != nil:
		for _, pkt := range bufs {
			if _, err := dconn.WriteToUDP(pkt, directAddr); err != nil {
				return err
			}
			b.txTotal.Add(uint64(len(pkt)))
		}
		return nil

	case rc != nil:
		for _, pkt := range bufs {
			frame := protocol.BuildRelayDataFrame(pe.pubKey, pkt)
			if useWS {
				if err := rc.sendWS(frame); err != nil {
					return err
				}
			} else {
				if err := rc.sendUDP(frame); err != nil {
					return err
				}
			}
			b.txTotal.Add(uint64(len(pkt)))
		}
		return nil
	}

	return errors.New("no reachable direct or relay path")
}

func (b *Bind) pickTransport(pub [32]byte, ps *peerState, mode string) (pathType string, directAddr *net.UDPAddr, rc *relayClient, useWS bool, epDesc string, rtt float64) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.pickTransportLocked(pub, ps, mode)
}

func (b *Bind) pickTransportLocked(pub [32]byte, ps *peerState, mode string) (pathType string, directAddr *net.UDPAddr, rc *relayClient, useWS bool, epDesc string, rtt float64) {
	now := time.Now()

	// Check control-plane pairwise route policy for this specific peer (A <-> B) first.
	if ps != nil && ps.routeMode != "" && ps.routeMode != protocol.RouteModeAuto {
		switch ps.routeMode {
		case protocol.RouteModeDirect:
			if !b.opts.DisableDirect {
				if ps.directAddr != nil && now.Sub(ps.directSeen) < 15*time.Second {
					cp := *ps.directAddr
					return protocol.PathDirect, &cp, nil, false, cp.String(), ps.directRTTMs
				}
				if len(ps.directEndpoints) > 0 {
					if addr, err := net.ResolveUDPAddr("udp4", ps.directEndpoints[0]); err == nil {
						return protocol.PathDirect, addr, nil, false, addr.String(), 0
					}
				}
			}
			return protocol.PathNone, nil, nil, false, "", 0

		case protocol.RouteModeRelay:
			if ps.routeRelayID != "" {
				if rc, ws, pt, desc, r := b.findHealthyRelayByIDLocked(ps.routeRelayID); rc != nil {
					return pt, nil, rc, ws, desc, r
				}
			}
			// Graceful fallback if pinned relay is temporarily unreachable: prefer common healthy relay first.
			if rc, ws, pt, desc, r := b.pickBestRelayForPeerLocked(ps); rc != nil {
				return pt, nil, rc, ws, desc, r
			}
			return protocol.PathNone, nil, nil, false, "", 0

		case protocol.RouteModeRelayFallback:
			if !b.opts.DisableDirect && ps.directAddr != nil && now.Sub(ps.directSeen) < 15*time.Second {
				cp := *ps.directAddr
				return protocol.PathDirect, &cp, nil, false, cp.String(), ps.directRTTMs
			}
			if ps.routeRelayID != "" {
				if rc, ws, pt, desc, r := b.findHealthyRelayByIDLocked(ps.routeRelayID); rc != nil {
					return pt, nil, rc, ws, desc, r
				}
			}
			if rc, ws, pt, desc, r := b.pickBestRelayForPeerLocked(ps); rc != nil {
				return pt, nil, rc, ws, desc, r
			}
			return protocol.PathNone, nil, nil, false, "", 0
		}
	}

	// P0: Direct LAN/Campus UDP (allowed in ModeAuto and ModeDirectOnly)
	if !b.opts.DisableDirect && (mode == protocol.ModeAuto || mode == protocol.ModeDirectOnly) && ps != nil {
		if ps.directAddr != nil && now.Sub(ps.directSeen) < 15*time.Second {
			cp := *ps.directAddr
			return protocol.PathDirect, &cp, nil, false, cp.String(), ps.directRTTMs
		}
		if mode == protocol.ModeDirectOnly && len(ps.directEndpoints) > 0 {
			if addr, err := net.ResolveUDPAddr("udp4", ps.directEndpoints[0]); err == nil {
				return protocol.PathDirect, addr, nil, false, addr.String(), 0
			}
		}
	}

	if mode == protocol.ModeDirectOnly {
		// In strict direct-only mode, allow LAN relay only (prefer common LAN relay), never public relays.
		if rc, ws, pt, desc, r := b.findHealthyRelayForPeerLocked("lan", ps, true); rc != nil {
			return pt, nil, rc, ws, desc, r
		}
		if rc, ws, pt, desc, r := b.findHealthyRelayForPeerLocked("lan", ps, false); rc != nil {
			return pt, nil, rc, ws, desc, r
		}
		return protocol.PathNone, nil, nil, false, "", 0
	}

	// Explicit relay pinning (supports any number of configured relays, including built-in control relay)
	if mode == protocol.ModeRelay && b.preferredRelayID != "" {
		if rc, ws, pt, desc, r := b.findHealthyRelayByIDLocked(b.preferredRelayID); rc != nil {
			return pt, nil, rc, ws, desc, r
		}
	}

	// Mode-specific relay pinning (prefer common relay in that tier first)
	if mode == protocol.ModeRelay {
		if rc, ws, pt, desc, r := b.findHealthyRelayForPeerLocked("edge", ps, true); rc != nil {
			return pt, nil, rc, ws, desc, r
		}
		if rc, ws, pt, desc, r := b.findHealthyRelayForPeerLocked("edge", ps, false); rc != nil {
			return pt, nil, rc, ws, desc, r
		}
	}
	if mode == protocol.ModeFallback {
		if rc, ws, pt, desc, r := b.findHealthyRelayForPeerLocked("fallback", ps, true); rc != nil {
			return pt, nil, rc, ws, desc, r
		}
		if rc, ws, pt, desc, r := b.findHealthyRelayForPeerLocked("fallback", ps, false); rc != nil {
			return pt, nil, rc, ws, desc, r
		}
	}

	// Auto tier order: P1 lan -> P2/P3 edge -> P4 fallback -> any, strictly preferring
	// relays where BOTH local node AND target peer are authenticated (prevents relay split-brain).
	if rc, ws, pt, desc, r := b.pickBestRelayForPeerLocked(ps); rc != nil {
		return pt, nil, rc, ws, desc, r
	}
	return protocol.PathNone, nil, nil, false, "", 0
}

func (b *Bind) pickBestRelayForPeerLocked(ps *peerState) (*relayClient, bool, string, string, float64) {
	tiers := []string{"lan", "edge", "fallback", ""}
	// Pass 1: pick the highest-priority relay reachable by BOTH local node and target peer.
	if ps != nil && (len(ps.reachableRelays) > 0 || (ps.rxRelayID != "" && time.Since(ps.rxRelaySeen) < 35*time.Second)) {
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

func (b *Bind) findHealthyRelayByIDLocked(relayID string) (*relayClient, bool, string, string, float64) {
	rc, ok := b.relays[relayID]
	if !ok {
		return nil, false, protocol.PathNone, "", 0
	}
	tier := protocol.NormalizeRegion(rc.info.Region)
	rc.mu.RLock()
	udpOK := !b.opts.DisableUDP && rc.udpAuthed && rc.udpConn != nil && time.Since(rc.udpSeen) < 35*time.Second
	wsOK := rc.wsAuthed && rc.wsConn != nil && !rc.closed
	uRTT, wRTT := rc.udpRTTMs, rc.wsRTTMs
	rc.mu.RUnlock()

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

func (ps *peerState) peerReachesRelay(relayID string, now time.Time) bool {
	if ps == nil {
		return true
	}
	if ps.rxRelayID == relayID && now.Sub(ps.rxRelaySeen) < 35*time.Second {
		return true
	}
	if len(ps.reachableRelays) == 0 {
		return true
	}
	_, ok := ps.reachableRelays[relayID]
	return ok
}

func (b *Bind) findHealthyRelayLocked(region string) (*relayClient, bool, string, string, float64) {
	return b.findHealthyRelayForPeerLocked(region, nil, false)
}

func (b *Bind) findHealthyRelayForPeerLocked(region string, ps *peerState, requireCommon bool) (*relayClient, bool, string, string, float64) {
	now := time.Now()
	for _, id := range b.relayOrder {
		rc, ok := b.relays[id]
		if !ok {
			continue
		}
		if requireCommon && !ps.peerReachesRelay(id, now) {
			continue
		}
		tier := protocol.NormalizeRegion(rc.info.Region)
		if region != "" && tier != region {
			continue
		}
		rc.mu.RLock()
		udpOK := !b.opts.DisableUDP && rc.udpAuthed && rc.udpConn != nil && time.Since(rc.udpSeen) < 35*time.Second
		wsOK := rc.wsAuthed && rc.wsConn != nil && !rc.closed
		uRTT, wRTT := rc.udpRTTMs, rc.wsRTTMs
		rc.mu.RUnlock()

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

func (b *Bind) receive(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	b.mu.RLock()
	ctx := b.ctx
	b.mu.RUnlock()
	if ctx == nil {
		return 0, net.ErrClosed
	}
	select {
	case <-ctx.Done():
		return 0, net.ErrClosed
	case pkt := <-b.incomingCh:
		n := copy(packets[0], pkt.data)
		sizes[0] = n
		eps[0] = pkt.ep
		return 1, nil
	}
}

func (b *Bind) directReadLoop(udpConn *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if b.opts.DisableDirect {
			continue
		}
		if n == protocol.ProbePacketSize && protocol.IsPeerGateFrame(buf[:n]) {
			b.handleProbePacket(udpConn, addr, buf[:n])
			continue
		}
		// Standard raw WireGuard packet received directly!
		cp := make([]byte, n)
		copy(cp, buf[:n])
		b.rxTotal.Add(uint64(n))

		b.mu.Lock()
		var ep conn.Endpoint
		if pub, ok := b.addrToPub[addr.String()]; ok {
			ep = &PeerEndpoint{pubKey: pub, hasPub: true}
			if ps, exists := b.peers[pub]; exists {
				ps.rxBytes += uint64(n)
				addrCopy := *addr
				ps.directAddr = &addrCopy
				ps.directSeen = time.Now()
				if b.mode == protocol.ModeAuto || b.mode == protocol.ModeDirectOnly {
					ps.activePath = protocol.PathDirect
					ps.activeEP = addr.String()
				}
			}
		} else {
			addrCopy := *addr
			ep = &PeerEndpoint{fallbackAddr: &addrCopy}
		}
		b.mu.Unlock()

		select {
		case b.incomingCh <- incomingPacket{data: cp, ep: ep}:
		default:
		}
	}
}

func (b *Bind) handleProbePacket(udpConn *net.UDPConn, addr *net.UDPAddr, pkt []byte) {
	pktType, nonce, senderPub, tsNano, ok := protocol.ParseProbePacket(pkt)
	if !ok {
		return
	}
	now := time.Now()
	switch pktType {
	case protocol.TypeProbePing:
		// Only reply to known allowed peers (defense-in-depth!).
		b.mu.Lock()
		ps, known := b.peers[senderPub]
		if known {
			addrCopy := *addr
			ps.directAddr = &addrCopy
			ps.directSeen = now
			b.addrToPub[addr.String()] = senderPub
		}
		b.mu.Unlock()
		if known {
			pong := protocol.BuildProbePacket(protocol.TypeProbePong, nonce, b.localPub, tsNano)
			_, _ = udpConn.WriteToUDP(pong, addr)
		}
	case protocol.TypeProbePong:
		b.mu.Lock()
		sentAt, ok := b.pendingPing[nonce]
		delete(b.pendingPing, nonce)
		if ps, known := b.peers[senderPub]; known {
			addrCopy := *addr
			ps.directAddr = &addrCopy
			ps.directSeen = now
			if ok {
				ps.directRTTMs = float64(now.Sub(sentAt).Microseconds()) / 1000.0
			}
			b.addrToPub[addr.String()] = senderPub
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
		if ps.directAddr != nil {
			eps = append(eps, ps.directAddr.String())
		}
		if len(eps) > 0 {
			targets = append(targets, target{pub: pub, eps: eps})
		}
	}
	// Prune old pending pings.
	cutoff := time.Now().Add(-10 * time.Second)
	for k, v := range b.pendingPing {
		if v.Before(cutoff) {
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
			addr, err := net.ResolveUDPAddr("udp4", epStr)
			if err != nil {
				continue
			}
			nonce := randUint64()
			b.mu.Lock()
			b.pendingPing[nonce] = now
			b.addrToPub[addr.String()] = t.pub
			b.mu.Unlock()
			ping := protocol.BuildProbePacket(protocol.TypeProbePing, nonce, b.localPub, now.UnixNano())
			_, _ = dconn.WriteToUDP(ping, addr)
		}
	}
}

// Relay client lifecycle (UDP + WSS with cert pinning & automatic reconnect)

func (rc *relayClient) run(parentCtx context.Context) {
	ctx, cancel := context.WithCancel(parentCtx)
	rc.mu.Lock()
	rc.cancel = cancel
	rc.mu.Unlock()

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
	wconn := rc.wsConn
	rc.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if uconn != nil {
		_ = uconn.Close()
	}
	if wconn != nil {
		_ = wconn.Close()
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
	defer uconn.Close()

	rc.mu.Lock()
	rc.udpConn = uconn
	rc.udpAuthed = false
	rc.mu.Unlock()

	sendAuth := func() {
		rc.bind.mu.RLock()
		tk := rc.bind.ticketForRelayLocked(rc.info.ID)
		rc.bind.mu.RUnlock()
		payload, _ := json.Marshal(tk)
		frame := make([]byte, protocol.FrameHeaderSize+len(payload))
		frame[0], frame[1], frame[2], frame[3] = protocol.FrameMagic0, protocol.FrameMagic1, protocol.TypeRelayAuth, 0
		copy(frame[4:], payload)
		_, _ = uconn.Write(frame)
	}
	sendAuth()

	kaDone := make(chan struct{})
	go func() {
		defer close(kaDone)
		ticker := time.NewTicker(8 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = uconn.Close()
				return
			case <-ticker.C:
				rc.mu.RLock()
				authed := rc.udpAuthed
				stale := time.Since(rc.udpSeen) > 20*time.Second
				rc.mu.RUnlock()
				if !authed || stale {
					sendAuth()
				}
				// Only send keepalives AFTER TypeRelayAuthOK proved bidirectional UDP.
				// Sending keepalives on unauthenticated one-way UDP would fool the relay into
				// thinking UDP is alive and blackholing return packets instead of using WSS.
				if authed {
					_, _ = uconn.Write(protocol.BuildRelayKeepalive(time.Now().UnixNano()))
				}
			}
		}
	}()

	buf := make([]byte, 65535)
	for {
		_ = uconn.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, err := uconn.Read(buf)
		if err != nil {
			<-kaDone
			return err
		}
		if n < protocol.FrameHeaderSize || !protocol.IsPeerGateFrame(buf[:n]) {
			continue
		}
		switch buf[2] {
		case protocol.TypeRelayAuthOK:
			rc.mu.Lock()
			rc.udpAuthed = true
			rc.udpSeen = time.Now()
			rc.mu.Unlock()
			rc.bind.mu.Lock()
			rc.bind.refreshPeerPathsLocked()
			rc.bind.mu.Unlock()
			_, _ = uconn.Write(protocol.BuildRelayKeepalive(time.Now().UnixNano()))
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
				rc.deliverIncoming(buf[:n], false)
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
		rc.mu.Lock()
		rc.wsAuthed = false
		rc.wsConn = nil
		rc.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

func (rc *relayClient) runWSSSession(ctx context.Context) error {
	dialer := websocket.Dialer{
		HandshakeTimeout: 8 * time.Second,
	}
	if rc.bind.opts.Protector != nil {
		prot := rc.bind.opts.Protector
		netDialer := &net.Dialer{
			Timeout: 8 * time.Second,
			Control: func(network, address string, c syscall.RawConn) error {
				_ = c.Control(func(fd uintptr) { prot.Protect(int(fd)) })
				return nil
			},
		}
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
	defer ws.Close()

	// Send TypeRelayAuth frame immediately.
	rc.bind.mu.RLock()
	tk := rc.bind.ticketForRelayLocked(rc.info.ID)
	rc.bind.mu.RUnlock()
	payload, _ := json.Marshal(tk)
	authFrame := make([]byte, protocol.FrameHeaderSize+len(payload))
	authFrame[0], authFrame[1], authFrame[2], authFrame[3] = protocol.FrameMagic0, protocol.FrameMagic1, protocol.TypeRelayAuth, 0
	copy(authFrame[4:], payload)
	if err := ws.WriteMessage(websocket.BinaryMessage, authFrame); err != nil {
		return err
	}

	sendCh := make(chan []byte, 512)
	rc.mu.Lock()
	rc.wsConn = ws
	rc.wsSendCh = sendCh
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
				_ = ws.Close()
				return
			case pkt, ok := <-sendCh:
				if !ok {
					return
				}
				_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if err := ws.WriteMessage(websocket.BinaryMessage, pkt); err != nil {
					return
				}
			case <-ticker.C:
				_ = ws.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if err := ws.WriteMessage(websocket.BinaryMessage, protocol.BuildRelayKeepalive(time.Now().UnixNano())); err != nil {
					return
				}
			}
		}
	}()

	for {
		_ = ws.SetReadDeadline(time.Now().Add(35 * time.Second))
		mt, msg, err := ws.ReadMessage()
		if err != nil {
			close(sendCh)
			<-writeDone
			return err
		}
		if mt != websocket.BinaryMessage || len(msg) < protocol.FrameHeaderSize || !protocol.IsPeerGateFrame(msg) {
			continue
		}
		switch msg[2] {
		case protocol.TypeRelayAuthOK:
			rc.mu.Lock()
			rc.wsAuthed = true
			rc.wsSeen = time.Now()
			rc.mu.Unlock()
			rc.bind.mu.Lock()
			rc.bind.refreshPeerPathsLocked()
			rc.bind.mu.Unlock()
			select {
			case sendCh <- protocol.BuildRelayKeepalive(time.Now().UnixNano()):
			default:
			}
		case protocol.TypeRelayKeepalive:
			if len(msg) >= 12 {
				sentNs := int64(binary.BigEndian.Uint64(msg[4:12]))
				rtt := float64(time.Since(time.Unix(0, sentNs)).Microseconds()) / 1000.0
				rc.mu.Lock()
				rc.wsSeen = time.Now()
				if rtt > 0 && rtt < 10000 {
					rc.wsRTTMs = rtt
				}
				rc.mu.Unlock()
			}
		case protocol.TypeRelayData:
			if len(msg) > protocol.RelayDataHeader {
				rc.deliverIncoming(msg, true)
			}
		}
	}
}

func (rc *relayClient) sendUDP(frame []byte) error {
	rc.mu.RLock()
	uconn := rc.udpConn
	authed := rc.udpAuthed
	rc.mu.RUnlock()
	if uconn == nil || !authed {
		return errors.New("relay UDP not ready")
	}
	_, err := uconn.Write(frame)
	return err
}

func (rc *relayClient) sendWS(frame []byte) error {
	rc.mu.RLock()
	ch := rc.wsSendCh
	authed := rc.wsAuthed
	closed := rc.closed
	rc.mu.RUnlock()
	if !authed || closed || ch == nil {
		return errors.New("relay WSS not ready")
	}
	select {
	case ch <- frame:
		return nil
	default:
		return errors.New("relay WSS send buffer full")
	}
}

func (rc *relayClient) deliverIncoming(frame []byte, viaWS bool) {
	var srcPub [32]byte
	copy(srcPub[:], frame[4:36])
	wgPayload := make([]byte, len(frame)-protocol.RelayDataHeader)
	copy(wgPayload, frame[protocol.RelayDataHeader:])

	rc.bind.rxTotal.Add(uint64(len(wgPayload)))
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
	if ps, ok := rc.bind.peers[srcPub]; ok {
		ps.rxBytes += uint64(len(wgPayload))
		ps.rxRelayID = rc.info.ID
		ps.rxRelaySeen = time.Now()
		if ps.activePath == "" || ps.activePath == protocol.PathNone {
			ps.activePath = pt
			ps.activeRelayID = rc.info.ID
		}
	}
	rc.bind.mu.Unlock()

	ep := &PeerEndpoint{pubKey: srcPub, hasPub: true}
	select {
	case rc.bind.incomingCh <- incomingPacket{data: wgPayload, ep: ep}:
	default:
	}
}

func randUint64() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint64(b[:])
}
