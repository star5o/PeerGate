package acl

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"sync"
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
	key       connKey
	srcNodeID string
	srcName   string
	dstNodeID string
	dstName   string
	action    string // allowed | blocked
	ruleName  string
	pathType  string
	bytesTx   uint64 // initiator -> target
	bytesRx   uint64 // target -> initiator
	packets   uint64
	startedAt time.Time
	lastSeen  time.Time
	active    bool
	outbound  bool // initiated by local node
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
			fl.lastSeen = now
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

	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.nowFn()

	// 1. Check if this packet is a stateful return packet for an outbound connection initiated locally.
	revKey := connKey{
		srcIP:   meta.DstIP,
		dstIP:   meta.SrcIP,
		proto:   meta.Protocol,
		srcPort: meta.DstPort,
		dstPort: meta.SrcPort,
	}
	if outFl, exists := e.outboundFlows[revKey]; exists {
		outFl.bytesRx += uint64(meta.Length)
		outFl.packets++
		outFl.lastSeen = now
		if pathType != "" {
			outFl.pathType = pathType
		}
		if meta.Protocol == "tcp" && (meta.TCPFlags&tcpFlagRST != 0) {
			outFl.active = false
			e.appendClosedLocked(e.toEventLocked(outFl))
			delete(e.outboundFlows, revKey)
		}
		return true, "established-outbound"
	}

	// 2. Check existing permitted inbound stateful connection.
	key := connKey{
		srcIP:   meta.SrcIP,
		dstIP:   meta.DstIP,
		proto:   meta.Protocol,
		srcPort: meta.SrcPort,
		dstPort: meta.DstPort,
	}
	if inFl, exists := e.inboundFlows[key]; exists {
		inFl.bytesTx += uint64(meta.Length)
		inFl.packets++
		inFl.lastSeen = now
		if pathType != "" {
			inFl.pathType = pathType
		}
		if meta.Protocol == "tcp" && (meta.TCPFlags&tcpFlagRST != 0) {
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
		fl := &trackedFlow{
			key:       key,
			srcNodeID: srcMeta.NodeID,
			srcName:   srcMeta.Name,
			dstNodeID: e.localNodeID,
			dstName:   dstName,
			action:    "allowed",
			ruleName:  ruleName,
			pathType:  pathType,
			bytesTx:   uint64(meta.Length),
			packets:   1,
			startedAt: now,
			lastSeen:  now,
			active:    true,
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
		bFl.bytesTx += uint64(meta.Length)
		bFl.packets++
		bFl.lastSeen = now
		bFl.ruleName = ruleName
		if pathType != "" {
			bFl.pathType = pathType
		}
	} else {
		if len(e.blockedEvents) < 1024 {
			e.blockedEvents[blkKey] = &trackedFlow{
				key:       blkKey,
				srcNodeID: srcMeta.NodeID,
				srcName:   srcMeta.Name,
				dstNodeID: e.localNodeID,
				dstName:   dstName,
				action:    "blocked",
				ruleName:  ruleName,
				pathType:  pathType,
				bytesTx:   uint64(meta.Length),
				packets:   1,
				startedAt: now,
				lastSeen:  now,
				active:    false,
			}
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
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.nowFn()

	// Check if this is a reply to an allowed inbound connection.
	revKey := connKey{
		srcIP:   meta.DstIP,
		dstIP:   meta.SrcIP,
		proto:   meta.Protocol,
		srcPort: meta.DstPort,
		dstPort: meta.SrcPort,
	}
	if inFl, exists := e.inboundFlows[revKey]; exists {
		inFl.bytesRx += uint64(meta.Length)
		inFl.packets++
		inFl.lastSeen = now
		if pathType != "" {
			inFl.pathType = pathType
		}
		return
	}

	// Otherwise track as a locally-initiated outbound flow so return packets are permitted.
	key := connKey{
		srcIP:   meta.SrcIP,
		dstIP:   meta.DstIP,
		proto:   meta.Protocol,
		srcPort: meta.SrcPort,
		dstPort: meta.DstPort,
	}
	if outFl, exists := e.outboundFlows[key]; exists {
		outFl.bytesTx += uint64(meta.Length)
		outFl.packets++
		outFl.lastSeen = now
		if pathType != "" {
			outFl.pathType = pathType
		}
		return
	}
	if len(e.outboundFlows) < 4096 {
		dstMeta := e.lookupPeerLocked(meta.DstIP)
		e.outboundFlows[key] = &trackedFlow{
			key:       key,
			srcNodeID: e.localNodeID,
			srcName:   e.localName,
			dstNodeID: dstMeta.NodeID,
			dstName:   dstMeta.Name,
			action:    "allowed",
			ruleName:  "outbound",
			pathType:  pathType,
			bytesTx:   uint64(meta.Length),
			packets:   1,
			startedAt: now,
			lastSeen:  now,
			active:    true,
			outbound:  true,
		}
	}
}

// GC expires idle flows older than idleTimeout and moves them to closedFlows.
func (e *Engine) GC(idleTimeout time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	cutoff := e.nowFn().Add(-idleTimeout)
	for k, fl := range e.inboundFlows {
		if fl.lastSeen.Before(cutoff) {
			fl.active = false
			e.appendClosedLocked(e.toEventLocked(fl))
			delete(e.inboundFlows, k)
		}
	}
	for k, fl := range e.outboundFlows {
		if fl.lastSeen.Before(cutoff) {
			fl.active = false
			e.appendClosedLocked(e.toEventLocked(fl))
			delete(e.outboundFlows, k)
		}
	}
}

// SnapshotFlows returns active inbound/outbound flows plus blocked & recently closed events.
// When drainReported is true, closed and blocked event buffers are cleared after capture.
func (e *Engine) SnapshotFlows(drainReported bool) []protocol.FlowEvent {
	e.mu.Lock()
	defer e.mu.Unlock()

	events := make([]protocol.FlowEvent, 0, len(e.inboundFlows)+len(e.outboundFlows)+len(e.blockedEvents)+len(e.closedFlows))
	for _, fl := range e.inboundFlows {
		events = append(events, e.toEventLocked(fl))
	}
	for _, fl := range e.outboundFlows {
		events = append(events, e.toEventLocked(fl))
	}
	for _, fl := range e.blockedEvents {
		events = append(events, e.toEventLocked(fl))
	}
	events = append(events, e.closedFlows...)

	if drainReported {
		clear(e.blockedEvents)
		e.closedFlows = e.closedFlows[:0]
	}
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
		PathType:  fl.pathType,
		BytesTx:   fl.bytesTx,
		BytesRx:   fl.bytesRx,
		Packets:   fl.packets,
		StartedAt: fl.startedAt.Unix(),
		LastSeen:  fl.lastSeen.Unix(),
		Active:    fl.active,
	}
}
