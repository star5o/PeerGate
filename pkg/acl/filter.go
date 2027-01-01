package acl

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/star5o/peergate/pkg/protocol"
)

// PacketMeta holds parsed IPv4 L3/L4 header fields.
type PacketMeta struct {
	SrcIP    netip.Addr
	DstIP    netip.Addr
	Protocol string // tcp | udp | icmp | other
	SrcPort  uint16
	DstPort  uint16
	TCPFlags byte
	Length   int
}

const (
	tcpFlagFIN = 0x01
	tcpFlagSYN = 0x02
	tcpFlagRST = 0x04
	tcpFlagACK = 0x10
)

// ParseIPv4 parses a raw IPv4 packet. Non-IPv4 packets return ok=false.
func ParseIPv4(pkt []byte) (PacketMeta, bool) {
	if len(pkt) < 20 {
		return PacketMeta{}, false
	}
	version := pkt[0] >> 4
	if version != 4 {
		return PacketMeta{}, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return PacketMeta{}, false
	}
	var srcB, dstB [4]byte
	copy(srcB[:], pkt[12:16])
	copy(dstB[:], pkt[16:20])

	meta := PacketMeta{
		SrcIP:  netip.AddrFrom4(srcB),
		DstIP:  netip.AddrFrom4(dstB),
		Length: len(pkt),
	}

	protoNum := pkt[9]
	l4 := pkt[ihl:]
	switch protoNum {
	case 6: // TCP
		meta.Protocol = "tcp"
		if len(l4) >= 14 {
			meta.SrcPort = binary.BigEndian.Uint16(l4[0:2])
			meta.DstPort = binary.BigEndian.Uint16(l4[2:4])
			meta.TCPFlags = l4[13]
		}
	case 17: // UDP
		meta.Protocol = "udp"
		if len(l4) >= 4 {
			meta.SrcPort = binary.BigEndian.Uint16(l4[0:2])
			meta.DstPort = binary.BigEndian.Uint16(l4[2:4])
		}
	case 1: // ICMP
		meta.Protocol = "icmp"
	default:
		meta.Protocol = fmt.Sprintf("ip-%d", protoNum)
	}
	return meta, true
}

// PeerMeta maps an overlay IP to human identity for audit events.
type PeerMeta struct {
	NodeID string
	Name   string
}

type connKey struct {
	srcIP   netip.Addr
	dstIP   netip.Addr
	proto   string
	srcPort uint16
	dstPort uint16
}

type trackedFlow struct {
	key          connKey
	srcNodeID    string
	srcName      string
	dstNodeID    string
	dstName      string
	action       string // allowed | blocked
	ruleName     string
	pathTypeAtom atomic.Value  // stores string
	bytesTx      atomic.Uint64 // initiator -> target
	bytesRx      atomic.Uint64 // target -> initiator
	packets      atomic.Uint64
	startedAt    time.Time
	lastSeenUnix atomic.Int64 // UnixNano
	established  atomic.Bool  // for TCP: true once ACK/response observed (unestablished SYNs expire fast)
	closing      atomic.Bool  // true once a TCP FIN has been observed
	active       bool
	outbound     bool // initiated by local node
}

const (
	maxOutboundFlows = 4096
	maxInboundFlows  = 8192
)

func newTrackedFlow(key connKey, srcNodeID, srcName, dstNodeID, dstName, action, ruleName, pathType string, bytesTx uint64, now time.Time, active, outbound bool) *trackedFlow {
	fl := &trackedFlow{
		key:       key,
		srcNodeID: srcNodeID,
		srcName:   srcName,
		dstNodeID: dstNodeID,
		dstName:   dstName,
		action:    action,
		ruleName:  ruleName,
		startedAt: now,
		active:    active,
		outbound:  outbound,
	}
	fl.pathTypeAtom.Store(pathType)
	fl.bytesTx.Store(bytesTx)
	fl.packets.Store(1)
	fl.lastSeenUnix.Store(now.UnixNano())
	return fl
}

func (fl *trackedFlow) getPath() string {
	if v := fl.pathTypeAtom.Load(); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func (fl *trackedFlow) setPath(pt string) {
	if pt != "" && pt != fl.getPath() {
		fl.pathTypeAtom.Store(pt)
	}
}

type compiledEntry struct {
	rule         protocol.CompiledRule
	srcIP        netip.Addr
	anyIP        bool
	dstPrefix    netip.Prefix
	hasDstPrefix bool
}

// Engine implements an in-process, zero-firewall-mutation stateful ACL filter and flow auditor.
type Engine struct {
	mu             sync.RWMutex
	localNodeID    string
	localName      string
	localIP        netip.Addr
	approvedRoutes []netip.Prefix
	defaultAction  string // "deny" | "allow"
	rules          []compiledEntry
	peers          map[netip.Addr]PeerMeta

	inboundFlows  map[connKey]*trackedFlow
	outboundFlows map[connKey]*trackedFlow
	blockedEvents map[connKey]*trackedFlow
	closedFlows   []protocol.FlowEvent
	nowFn         func() time.Time
}

// NewEngine creates a new stateful ACL & flow audit engine.
func NewEngine() *Engine {
	return &Engine{
		defaultAction: "deny",
		peers:         make(map[netip.Addr]PeerMeta),
		inboundFlows:  make(map[connKey]*trackedFlow),
		outboundFlows: make(map[connKey]*trackedFlow),
		blockedEvents: make(map[connKey]*trackedFlow),
		nowFn:         time.Now,
	}
}

// SetApprovedRoutes registers the LAN subnets this node is approved to forward as a Subnet Router.
func (e *Engine) SetApprovedRoutes(routes []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	prefixes := make([]netip.Prefix, 0, len(routes))
	for _, r := range routes {
		if p, err := netip.ParsePrefix(strings.TrimSpace(r)); err == nil && p.Addr().Is4() {
			prefixes = append(prefixes, p.Masked())
		}
	}
	e.approvedRoutes = prefixes
}

// UpdatePolicy atomically hot-reloads ACL rules and immediately evicts any existing inbound flows
// that are no longer permitted.
func (e *Engine) UpdatePolicy(localNodeID, localName, localIPStr, defaultAction string, rules []protocol.CompiledRule, peers []protocol.PeerInfo) int {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.localNodeID = localNodeID
	e.localName = localName
	if ip, err := netip.ParseAddr(strings.TrimSpace(localIPStr)); err == nil {
		e.localIP = ip
	}
	if defaultAction == "allow" || defaultAction == "deny" {
		e.defaultAction = defaultAction
	}

	peerMap := make(map[netip.Addr]PeerMeta, len(peers))
	for _, p := range peers {
		if ip, err := netip.ParseAddr(strings.TrimSpace(p.OverlayIP)); err == nil {
			peerMap[ip] = PeerMeta{NodeID: p.NodeID, Name: p.Name}
		}
	}
	e.peers = peerMap

	compiled := make([]compiledEntry, 0, len(rules))
	for _, r := range rules {
		entry := compiledEntry{rule: r}
		if r.SrcIP == "" || r.SrcIP == "*" {
			entry.anyIP = true
		} else if ip, err := netip.ParseAddr(strings.TrimSpace(r.SrcIP)); err == nil {
			entry.srcIP = ip
		} else {
			continue
		}
		if strings.TrimSpace(r.DstCIDR) != "" {
			if p, err := netip.ParsePrefix(strings.TrimSpace(r.DstCIDR)); err == nil && p.Addr().Is4() {
				entry.dstPrefix = p.Masked()
				entry.hasDstPrefix = true
			} else {
				continue
			}
		}
		compiled = append(compiled, entry)
	}
	e.rules = compiled

	// Immediately terminate active inbound flows that violate the updated policy!
	killed := 0
	now := e.nowFn()
	for k, fl := range e.inboundFlows {
		allowed, ruleName := e.evalLocked(k.srcIP, k.dstIP, k.proto, k.dstPort)
		if !allowed {
			fl.active = false
			fl.lastSeenUnix.Store(now.UnixNano())
			e.appendClosedLocked(e.toEventLocked(fl))
			delete(e.inboundFlows, k)
			killed++
		} else {
			fl.ruleName = ruleName
		}
	}
	return killed
}

// CheckInbound validates a packet arriving from WireGuard destined for the local TUN interface.
func (e *Engine) CheckInbound(pkt []byte, pathType string) (bool, string) {
	meta, ok := ParseIPv4(pkt)
	if !ok {
		return false, "non-ipv4"
	}
	return e.CheckInboundMeta(meta, pathType)
}

// CheckInboundMeta validates a pre-parsed IPv4 packet arriving from WireGuard.
// Steady-state packets on established flows execute under RLock with atomic counters (zero write lock).
func (e *Engine) CheckInboundMeta(meta PacketMeta, pathType string) (bool, string) {
	revKey := connKey{
		srcIP:   meta.DstIP,
		dstIP:   meta.SrcIP,
		proto:   meta.Protocol,
		srcPort: meta.DstPort,
		dstPort: meta.SrcPort,
	}
	key := connKey{
		srcIP:   meta.SrcIP,
		dstIP:   meta.DstIP,
		proto:   meta.Protocol,
		srcPort: meta.SrcPort,
		dstPort: meta.DstPort,
	}
	isRST := meta.Protocol == "tcp" && (meta.TCPFlags&tcpFlagRST != 0)
	isFIN := meta.Protocol == "tcp" && (meta.TCPFlags&tcpFlagFIN != 0)

	// Fast path: established flow under RLock only.
	if !isRST {
		e.mu.RLock()
		if outFl, exists := e.outboundFlows[revKey]; exists {
			outFl.bytesRx.Add(uint64(meta.Length))
			outFl.packets.Add(1)
			outFl.lastSeenUnix.Store(e.nowFn().UnixNano())
			outFl.setPath(pathType)
			if meta.Protocol == "tcp" && !outFl.established.Load() {
				outFl.established.Store(true)
			}
			if isFIN {
				outFl.closing.Store(true)
			}
			e.mu.RUnlock()
			return true, "established-outbound"
		}
		if inFl, exists := e.inboundFlows[key]; exists {
			inFl.bytesTx.Add(uint64(meta.Length))
			inFl.packets.Add(1)
			inFl.lastSeenUnix.Store(e.nowFn().UnixNano())
			inFl.setPath(pathType)
			if meta.Protocol == "tcp" && (meta.TCPFlags&tcpFlagACK != 0) && !inFl.established.Load() {
				inFl.established.Store(true)
			}
			if isFIN {
				inFl.closing.Store(true)
			}
			ruleName := inFl.ruleName
			e.mu.RUnlock()
			return true, ruleName
		}
		e.mu.RUnlock()
	}

	// Slow path: new flow, TCP RST eviction, or blocked attempt.
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.nowFn()
	nowNano := now.UnixNano()

	// 1. Check if this packet is a stateful return packet for an outbound connection initiated locally.
	if outFl, exists := e.outboundFlows[revKey]; exists {
		outFl.bytesRx.Add(uint64(meta.Length))
		outFl.packets.Add(1)
		outFl.lastSeenUnix.Store(nowNano)
		outFl.setPath(pathType)
		if meta.Protocol == "tcp" {
			outFl.established.Store(true)
		}
		if isFIN {
			outFl.closing.Store(true)
		}
		if isRST {
			outFl.active = false
			e.appendClosedLocked(e.toEventLocked(outFl))
			delete(e.outboundFlows, revKey)
		}
		return true, "established-outbound"
	}

	// 2. Check existing permitted inbound stateful connection.
	if inFl, exists := e.inboundFlows[key]; exists {
		inFl.bytesTx.Add(uint64(meta.Length))
		inFl.packets.Add(1)
		inFl.lastSeenUnix.Store(nowNano)
		inFl.setPath(pathType)
		if meta.Protocol == "tcp" && (meta.TCPFlags&tcpFlagACK != 0) {
			inFl.established.Store(true)
		}
		if isFIN {
			inFl.closing.Store(true)
		}
		if isRST {
			inFl.active = false
			e.appendClosedLocked(e.toEventLocked(inFl))
			delete(e.inboundFlows, key)
		}
		return true, inFl.ruleName
	}

	// 3. Evaluate inbound ACL policy (supports local overlay IP and approved Subnet Router CIDRs).
	allowed, ruleName := e.evalLocked(meta.SrcIP, meta.DstIP, meta.Protocol, meta.DstPort)
	srcMeta := e.lookupPeerLocked(meta.SrcIP)
	dstName := e.localName
	if e.localIP.IsValid() && meta.DstIP != e.localIP {
		dstName = fmt.Sprintf("%s -> %s", e.localName, meta.DstIP.String())
	}
	if allowed {
		if len(e.inboundFlows) >= maxInboundFlows {
			e.evictFlowTableLocked(e.inboundFlows, now)
		}
		fl := newTrackedFlow(key, srcMeta.NodeID, srcMeta.Name, e.localNodeID, dstName, "allowed", ruleName, pathType, uint64(meta.Length), now, true, false)
		if meta.Protocol != "tcp" || (meta.TCPFlags&tcpFlagACK != 0 && meta.TCPFlags&tcpFlagSYN == 0) {
			fl.established.Store(true)
		}
		e.inboundFlows[key] = fl
		return true, ruleName
	}

	// 4. Record blocked attempt (aggregated per 5-tuple so scans don't flood memory).
	blkKey := connKey{
		srcIP:   meta.SrcIP,
		dstIP:   meta.DstIP,
		proto:   meta.Protocol,
		srcPort: 0, // aggregate by dstPort for clean audit display
		dstPort: meta.DstPort,
	}
	if bFl, exists := e.blockedEvents[blkKey]; exists {
		bFl.bytesTx.Add(uint64(meta.Length))
		bFl.packets.Add(1)
		bFl.lastSeenUnix.Store(nowNano)
		bFl.ruleName = ruleName
		bFl.setPath(pathType)
	} else {
		if len(e.blockedEvents) < 1024 {
			e.blockedEvents[blkKey] = newTrackedFlow(blkKey, srcMeta.NodeID, srcMeta.Name, e.localNodeID, dstName, "blocked", ruleName, pathType, uint64(meta.Length), now, false, false)
		}
	}
	return false, ruleName
}

// TrackOutbound records a packet leaving the local TUN interface toward WireGuard.
func (e *Engine) TrackOutbound(pkt []byte, pathType string) {
	meta, ok := ParseIPv4(pkt)
	if !ok {
		return
	}
	e.TrackOutboundMeta(meta, pathType)
}

// TrackOutboundMeta records a pre-parsed IPv4 packet leaving the local TUN interface toward WireGuard.
// Steady-state packets on established flows execute under RLock with atomic counters (zero write lock).
func (e *Engine) TrackOutboundMeta(meta PacketMeta, pathType string) {
	revKey := connKey{
		srcIP:   meta.DstIP,
		dstIP:   meta.SrcIP,
		proto:   meta.Protocol,
		srcPort: meta.DstPort,
		dstPort: meta.SrcPort,
	}
	key := connKey{
		srcIP:   meta.SrcIP,
		dstIP:   meta.DstIP,
		proto:   meta.Protocol,
		srcPort: meta.SrcPort,
		dstPort: meta.DstPort,
	}

	isRST := meta.Protocol == "tcp" && (meta.TCPFlags&tcpFlagRST != 0)
	isFIN := meta.Protocol == "tcp" && (meta.TCPFlags&tcpFlagFIN != 0)

	// Fast path: established flow under RLock only.
	if !isRST {
		e.mu.RLock()
		if inFl, exists := e.inboundFlows[revKey]; exists {
			inFl.bytesRx.Add(uint64(meta.Length))
			inFl.packets.Add(1)
			inFl.lastSeenUnix.Store(e.nowFn().UnixNano())
			inFl.setPath(pathType)
			if meta.Protocol == "tcp" && !inFl.established.Load() {
				inFl.established.Store(true)
			}
			if isFIN {
				inFl.closing.Store(true)
			}
			e.mu.RUnlock()
			return
		}
		if outFl, exists := e.outboundFlows[key]; exists {
			outFl.bytesTx.Add(uint64(meta.Length))
			outFl.packets.Add(1)
			outFl.lastSeenUnix.Store(e.nowFn().UnixNano())
			outFl.setPath(pathType)
			if meta.Protocol == "tcp" && (meta.TCPFlags&tcpFlagACK != 0) && !outFl.established.Load() {
				outFl.established.Store(true)
			}
			if isFIN {
				outFl.closing.Store(true)
			}
			e.mu.RUnlock()
			return
		}
		e.mu.RUnlock()
	}

	// Slow path: new outbound flow or TCP RST eviction.
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.nowFn()
	nowNano := now.UnixNano()

	if inFl, exists := e.inboundFlows[revKey]; exists {
		inFl.bytesRx.Add(uint64(meta.Length))
		inFl.packets.Add(1)
		inFl.lastSeenUnix.Store(nowNano)
		inFl.setPath(pathType)
		if meta.Protocol == "tcp" {
			inFl.established.Store(true)
		}
		if isFIN {
			inFl.closing.Store(true)
		}
		if isRST {
			inFl.active = false
			e.appendClosedLocked(e.toEventLocked(inFl))
			delete(e.inboundFlows, revKey)
		}
		return
	}
	if outFl, exists := e.outboundFlows[key]; exists {
		outFl.bytesTx.Add(uint64(meta.Length))
		outFl.packets.Add(1)
		outFl.lastSeenUnix.Store(nowNano)
		outFl.setPath(pathType)
		if meta.Protocol == "tcp" && (meta.TCPFlags&tcpFlagACK != 0) {
			outFl.established.Store(true)
		}
		if isFIN {
			outFl.closing.Store(true)
		}
		if isRST {
			outFl.active = false
			e.appendClosedLocked(e.toEventLocked(outFl))
			delete(e.outboundFlows, key)
		}
		return
	}
	if isRST {
		return
	}
	if len(e.outboundFlows) >= maxOutboundFlows {
		e.evictFlowTableLocked(e.outboundFlows, now)
	}
	dstMeta := e.lookupPeerLocked(meta.DstIP)
	fl := newTrackedFlow(key, e.localNodeID, e.localName, dstMeta.NodeID, dstMeta.Name, "allowed", "outbound", pathType, uint64(meta.Length), now, true, true)
	if meta.Protocol != "tcp" || (meta.TCPFlags&tcpFlagACK != 0 && meta.TCPFlags&tcpFlagSYN == 0) {
		fl.established.Store(true)
	}
	e.outboundFlows[key] = fl
}

// evictFlowTableLocked reclaims expired/closing/unestablished entries first (never evicting
// established long-lived TCP while unestablished/closing/UDP entries exist), or the oldest entry
// if all entries are established, so new legitimate connections never silently lose return packets.
func (e *Engine) evictFlowTableLocked(tbl map[connKey]*trackedFlow, now time.Time) {
	shortCutoff := now.Add(-60 * time.Second).UnixNano()
	evicted := 0
	var oldestShortKey connKey
	var oldestShortFl *trackedFlow
	var oldestShortSeen int64
	var oldestAnyKey connKey
	var oldestAnyFl *trackedFlow
	var oldestAnySeen int64

	for k, fl := range tbl {
		seen := fl.lastSeenUnix.Load()
		isShortLived := fl.key.proto != "tcp" || fl.closing.Load() || !fl.established.Load()
		if isShortLived {
			if seen < shortCutoff {
				fl.active = false
				e.appendClosedLocked(e.toEventLocked(fl))
				delete(tbl, k)
				evicted++
				continue
			}
			if oldestShortFl == nil || seen < oldestShortSeen {
				oldestShortKey = k
				oldestShortFl = fl
				oldestShortSeen = seen
			}
		}
		if oldestAnyFl == nil || seen < oldestAnySeen {
			oldestAnyKey = k
			oldestAnyFl = fl
			oldestAnySeen = seen
		}
	}
	if evicted > 0 {
		return
	}
	if oldestShortFl != nil {
		oldestShortFl.active = false
		e.appendClosedLocked(e.toEventLocked(oldestShortFl))
		delete(tbl, oldestShortKey)
		return
	}
	if oldestAnyFl != nil {
		oldestAnyFl.active = false
		e.appendClosedLocked(e.toEventLocked(oldestAnyFl))
		delete(tbl, oldestAnyKey)
	}
}

// GC expires idle flows older than idleTimeout and moves them to closedFlows.
func (e *Engine) GC(idleTimeout time.Duration) {
	e.GCByProtocol(idleTimeout, idleTimeout)
}

// GCByProtocol expires idle flows using a longer idle window for established TCP
// connections (so idle SSH/TCP keepalives are not dropped as unsolicited inbound)
// while expiring closing (FIN-seen), unestablished (SYN-only) TCP, UDP, and ICMP flows after otherIdleTimeout.
func (e *Engine) GCByProtocol(tcpIdleTimeout, otherIdleTimeout time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.nowFn()
	tcpCutoffNano := now.Add(-tcpIdleTimeout).UnixNano()
	otherCutoffNano := now.Add(-otherIdleTimeout).UnixNano()
	for k, fl := range e.inboundFlows {
		cutoff := otherCutoffNano
		if fl.key.proto == "tcp" && fl.established.Load() && !fl.closing.Load() {
			cutoff = tcpCutoffNano
		}
		if fl.lastSeenUnix.Load() < cutoff {
			fl.active = false
			e.appendClosedLocked(e.toEventLocked(fl))
			delete(e.inboundFlows, k)
		}
	}
	for k, fl := range e.outboundFlows {
		cutoff := otherCutoffNano
		if fl.key.proto == "tcp" && fl.established.Load() && !fl.closing.Load() {
			cutoff = tcpCutoffNano
		}
		if fl.lastSeenUnix.Load() < cutoff {
			fl.active = false
			e.appendClosedLocked(e.toEventLocked(fl))
			delete(e.outboundFlows, k)
		}
	}
}

// SnapshotFlows returns active inbound/outbound flows plus blocked & recently closed events.
// When drainReported is true, closed and blocked event buffers are cleared after capture.
func (e *Engine) SnapshotFlows(drainReported bool) []protocol.FlowEvent {
	type flowCopy struct {
		key       connKey
		srcNodeID string
		srcName   string
		dstNodeID string
		dstName   string
		action    string
		ruleName  string
		pathType  string
		bytesTx   uint64
		bytesRx   uint64
		packets   uint64
		startedAt int64
		lastSeen  int64
		active    bool
	}
	copyFlow := func(fl *trackedFlow) flowCopy {
		return flowCopy{
			key:       fl.key,
			srcNodeID: fl.srcNodeID,
			srcName:   fl.srcName,
			dstNodeID: fl.dstNodeID,
			dstName:   fl.dstName,
			action:    fl.action,
			ruleName:  fl.ruleName,
			pathType:  fl.getPath(),
			bytesTx:   fl.bytesTx.Load(),
			bytesRx:   fl.bytesRx.Load(),
			packets:   fl.packets.Load(),
			startedAt: fl.startedAt.Unix(),
			lastSeen:  fl.lastSeenUnix.Load() / int64(time.Second),
			active:    fl.active,
		}
	}

	var copies []flowCopy
	var closed []protocol.FlowEvent
	if drainReported {
		e.mu.Lock()
		copies = make([]flowCopy, 0, len(e.inboundFlows)+len(e.outboundFlows)+len(e.blockedEvents))
		for _, fl := range e.inboundFlows {
			copies = append(copies, copyFlow(fl))
		}
		for _, fl := range e.outboundFlows {
			copies = append(copies, copyFlow(fl))
		}
		for _, fl := range e.blockedEvents {
			copies = append(copies, copyFlow(fl))
		}
		closed = append([]protocol.FlowEvent(nil), e.closedFlows...)
		clear(e.blockedEvents)
		e.closedFlows = e.closedFlows[:0]
		e.mu.Unlock()
	} else {
		e.mu.RLock()
		copies = make([]flowCopy, 0, len(e.inboundFlows)+len(e.outboundFlows)+len(e.blockedEvents))
		for _, fl := range e.inboundFlows {
			copies = append(copies, copyFlow(fl))
		}
		for _, fl := range e.outboundFlows {
			copies = append(copies, copyFlow(fl))
		}
		for _, fl := range e.blockedEvents {
			copies = append(copies, copyFlow(fl))
		}
		closed = append([]protocol.FlowEvent(nil), e.closedFlows...)
		e.mu.RUnlock()
	}

	// Format FlowKey strings outside the lock so packet-path RLock is not blocked.
	events := make([]protocol.FlowEvent, 0, len(copies)+len(closed))
	for _, c := range copies {
		events = append(events, protocol.FlowEvent{
			FlowKey: fmt.Sprintf("%s:%d->%s:%d/%s/%s/%d",
				c.key.srcIP, c.key.srcPort, c.key.dstIP, c.key.dstPort, c.key.proto, c.action, c.startedAt),
			SrcNodeID: c.srcNodeID,
			SrcName:   c.srcName,
			SrcIP:     c.key.srcIP.String(),
			DstNodeID: c.dstNodeID,
			DstName:   c.dstName,
			DstIP:     c.key.dstIP.String(),
			Protocol:  c.key.proto,
			DstPort:   c.key.dstPort,
			Action:    c.action,
			RuleName:  c.ruleName,
			PathType:  c.pathType,
			BytesTx:   c.bytesTx,
			BytesRx:   c.bytesRx,
			Packets:   c.packets,
			StartedAt: c.startedAt,
			LastSeen:  c.lastSeen,
			Active:    c.active,
		})
	}
	events = append(events, closed...)
	return events
}

func (e *Engine) isApprovedSubnetLocked(dstIP netip.Addr) bool {
	for _, p := range e.approvedRoutes {
		if p.Contains(dstIP) {
			return true
		}
	}
	return false
}

func (e *Engine) evalLocked(srcIP, dstIP netip.Addr, proto string, dstPort uint16) (bool, string) {
	isSubnetDst := e.localIP.IsValid() && dstIP != e.localIP
	if isSubnetDst && !e.isApprovedSubnetLocked(dstIP) {
		return false, "unapproved-subnet"
	}
	for _, entry := range e.rules {
		if !entry.anyIP && entry.srcIP != srcIP {
			continue
		}
		if entry.hasDstPrefix {
			if !entry.dstPrefix.Contains(dstIP) {
				continue
			}
		} else if isSubnetDst {
			// Node-targeted rule applies to approved subnets behind this router only when rule has no narrower DstCIDR.
		}
		if !matchProtocol(entry.rule.Protocols, proto) {
			continue
		}
		if proto == "tcp" || proto == "udp" {
			if !matchPort(entry.rule.PortRanges, dstPort) {
				continue
			}
		}
		return entry.rule.Action == "allow", entry.rule.RuleName
	}
	if e.defaultAction == "allow" {
		return true, "default-allow"
	}
	return false, "default-deny"
}

func matchProtocol(allowed []string, proto string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, p := range allowed {
		lp := strings.ToLower(strings.TrimSpace(p))
		if lp == "" || lp == "*" || lp == "all" || lp == proto {
			return true
		}
	}
	return false
}

func matchPort(ranges []protocol.PortRange, port uint16) bool {
	if len(ranges) == 0 {
		return true
	}
	for _, r := range ranges {
		if port >= r.Start && port <= r.End {
			return true
		}
	}
	return false
}

func (e *Engine) lookupPeerLocked(ip netip.Addr) PeerMeta {
	if pm, ok := e.peers[ip]; ok {
		return pm
	}
	return PeerMeta{Name: ip.String()}
}

func (e *Engine) appendClosedLocked(ev protocol.FlowEvent) {
	if len(e.closedFlows) >= 512 {
		e.closedFlows = e.closedFlows[1:]
	}
	e.closedFlows = append(e.closedFlows, ev)
}

func (e *Engine) toEventLocked(fl *trackedFlow) protocol.FlowEvent {
	flowKey := fmt.Sprintf("%s:%d->%s:%d/%s/%s/%d",
		fl.key.srcIP, fl.key.srcPort, fl.key.dstIP, fl.key.dstPort, fl.key.proto, fl.action, fl.startedAt.Unix())
	return protocol.FlowEvent{
		FlowKey:   flowKey,
		SrcNodeID: fl.srcNodeID,
		SrcName:   fl.srcName,
		SrcIP:     fl.key.srcIP.String(),
		DstNodeID: fl.dstNodeID,
		DstName:   fl.dstName,
		DstIP:     fl.key.dstIP.String(),
		Protocol:  fl.key.proto,
		DstPort:   fl.key.dstPort,
		Action:    fl.action,
		RuleName:  fl.ruleName,
		PathType:  fl.getPath(),
		BytesTx:   fl.bytesTx.Load(),
		BytesRx:   fl.bytesRx.Load(),
		Packets:   fl.packets.Load(),
		StartedAt: fl.startedAt.Unix(),
		LastSeen:  fl.lastSeenUnix.Load() / int64(time.Second),
		Active:    fl.active,
	}
}
