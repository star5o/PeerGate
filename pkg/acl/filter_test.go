package acl

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/star5o/peergate/pkg/protocol"
)

func makeIPv4TCP(srcIP, dstIP string, srcPort, dstPort uint16, flags byte) []byte {
	pkt := make([]byte, 40)
	pkt[0] = 0x45 // IPv4, IHL=5 (20 bytes)
	binary.BigEndian.PutUint16(pkt[2:4], 40)
	pkt[8] = 64 // TTL
	pkt[9] = 6  // TCP
	s := netip.MustParseAddr(srcIP).As4()
	d := netip.MustParseAddr(dstIP).As4()
	copy(pkt[12:16], s[:])
	copy(pkt[16:20], d[:])
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	pkt[32] = 0x50 // TCP header len = 20 bytes
	pkt[33] = flags
	return pkt
}

func TestStatefulACLAndHotRevocation(t *testing.T) {
	eng := NewEngine()
	peers := []protocol.PeerInfo{
		{NodeID: "n-shidi", Name: "shidi", OverlayIP: "10.8.0.21"},
		{NodeID: "n-admin", Name: "mac", OverlayIP: "10.8.0.10"},
	}
	rules := []protocol.CompiledRule{
		{
			RuleID:     "r1",
			RuleName:   "shidi-a100-ssh",
			Action:     "allow",
			SrcNodeID:  "n-shidi",
			SrcName:    "shidi",
			SrcIP:      "10.8.0.21",
			Protocols:  []string{"tcp"},
			PortRanges: []protocol.PortRange{{Start: 22, End: 22}},
		},
	}
	eng.UpdatePolicy("n-a100", "a100", "10.8.0.13", "deny", rules, peers)

	// 1. Permitted port 22 -> allowed
	syn22 := makeIPv4TCP("10.8.0.21", "10.8.0.13", 50001, 22, tcpFlagSYN)
	if ok, rule := eng.CheckInbound(syn22, protocol.PathDirect); !ok || rule != "shidi-a100-ssh" {
		t.Fatalf("expected port 22 allowed, got ok=%v rule=%q", ok, rule)
	}

	// 2. Unauthorized port 8080 -> blocked & audited
	syn8080 := makeIPv4TCP("10.8.0.21", "10.8.0.13", 50002, 8080, tcpFlagSYN)
	if ok, _ := eng.CheckInbound(syn8080, protocol.PathRelayUDP); ok {
		t.Fatal("expected port 8080 blocked")
	}

	// 3. Hot-reload revokes rule -> active flow immediately evicted!
	killed := eng.UpdatePolicy("n-a100", "a100", "10.8.0.13", "deny", nil, peers)
	if killed != 1 {
		t.Fatalf("expected 1 active flow evicted on revoke, got %d", killed)
	}

	// Subsequent packet on the exact same 5-tuple must now be dropped.
	ack22 := makeIPv4TCP("10.8.0.21", "10.8.0.13", 50001, 22, tcpFlagACK)
	if ok, _ := eng.CheckInbound(ack22, protocol.PathDirect); ok {
		t.Fatal("expected revoked active flow packet to be dropped")
	}

	// 4. Verify audit snapshot contains both allowed (closed) and blocked flows.
	flows := eng.SnapshotFlows(false)
	var sawBlocked, sawAllowed bool
	for _, f := range flows {
		if f.Action == "blocked" && f.DstPort == 8080 && f.SrcName == "shidi" {
			sawBlocked = true
		}
		if f.Action == "allowed" && f.DstPort == 22 && f.SrcName == "shidi" {
			sawAllowed = true
		}
	}
	if !sawAllowed || !sawBlocked {
		t.Fatalf("expected both allowed & blocked flow records, got %+v", flows)
	}
}

func makeIPv4UDP(srcIP, dstIP string, srcPort, dstPort uint16) []byte {
	pkt := make([]byte, 28)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 28)
	pkt[8] = 64
	pkt[9] = 17 // UDP
	s := netip.MustParseAddr(srcIP).As4()
	d := netip.MustParseAddr(dstIP).As4()
	copy(pkt[12:16], s[:])
	copy(pkt[16:20], d[:])
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], 8)
	return pkt
}

func TestGCByProtocolLongLivedTCPAndClosingFIN(t *testing.T) {
	eng := NewEngine()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	eng.nowFn = func() time.Time { return now }

	peers := []protocol.PeerInfo{
		{NodeID: "n-srv", Name: "srv", OverlayIP: "10.8.0.14"},
	}
	// Visitor node denies all unsolicited inbound by default.
	eng.UpdatePolicy("n-visitor", "visitor", "10.8.0.18", "deny", nil, peers)

	// 1. Visitor initiates outbound TCP (ephemeral 41463 -> srv:22) and completes handshake (SYN-ACK),
	// plus an unestablished SYN-only TCP flow (41464 -> srv:22) and UDP (55000 -> srv:53).
	eng.TrackOutbound(makeIPv4TCP("10.8.0.18", "10.8.0.14", 41463, 22, tcpFlagSYN), protocol.PathLANRelay)
	if ok, _ := eng.CheckInbound(makeIPv4TCP("10.8.0.14", "10.8.0.18", 22, 41463, tcpFlagSYN|tcpFlagACK), protocol.PathLANRelay); !ok {
		t.Fatal("expected SYN-ACK for outbound TCP flow to be allowed")
	}
	eng.TrackOutbound(makeIPv4TCP("10.8.0.18", "10.8.0.14", 41464, 22, tcpFlagSYN), protocol.PathLANRelay)
	eng.TrackOutbound(makeIPv4UDP("10.8.0.18", "10.8.0.14", 55000, 53), protocol.PathLANRelay)

	// 2. Advance 2 hours (Linux default tcp_keepalive_time) and run GC.
	now = now.Add(2 * time.Hour)
	eng.GCByProtocol(3*time.Hour, 90*time.Second)

	// UDP flow and unestablished SYN-only flow must have expired.
	if ok, rule := eng.CheckInbound(makeIPv4UDP("10.8.0.14", "10.8.0.18", 53, 55000), protocol.PathLANRelay); ok || rule != "default-deny" {
		t.Fatalf("expected expired UDP flow to be blocked, got ok=%v rule=%q", ok, rule)
	}
	if ok, rule := eng.CheckInbound(makeIPv4TCP("10.8.0.14", "10.8.0.18", 22, 41464, tcpFlagACK), protocol.PathLANRelay); ok || rule != "default-deny" {
		t.Fatalf("expected unestablished SYN-only TCP flow to expire after 90s, got ok=%v rule=%q", ok, rule)
	}

	// Established TCP flow must still accept server-side TCP keepalive/ACK return packet!
	if ok, rule := eng.CheckInbound(makeIPv4TCP("10.8.0.14", "10.8.0.18", 22, 41463, tcpFlagACK), protocol.PathLANRelay); !ok || rule != "established-outbound" {
		t.Fatalf("expected long-lived TCP keepalive return packet allowed, got ok=%v rule=%q", ok, rule)
	}

	// 3. Once a TCP FIN is seen, flow should expire after the short 90s timeout.
	if ok, _ := eng.CheckInbound(makeIPv4TCP("10.8.0.14", "10.8.0.18", 22, 41463, tcpFlagFIN|tcpFlagACK), protocol.PathLANRelay); !ok {
		t.Fatal("expected FIN|ACK on established flow to be allowed")
	}
	now = now.Add(2 * time.Minute)
	eng.GCByProtocol(3*time.Hour, 90*time.Second)
	if ok, rule := eng.CheckInbound(makeIPv4TCP("10.8.0.14", "10.8.0.18", 22, 41463, tcpFlagACK), protocol.PathLANRelay); ok || rule != "default-deny" {
		t.Fatalf("expected FIN-closed TCP flow to expire after 90s, got ok=%v rule=%q", ok, rule)
	}

	// 4. Fresh established TCP flow idle past 3h should expire cleanly.
	eng.TrackOutbound(makeIPv4TCP("10.8.0.18", "10.8.0.14", 43686, 22, tcpFlagSYN), protocol.PathLANRelay)
	_, _ = eng.CheckInbound(makeIPv4TCP("10.8.0.14", "10.8.0.18", 22, 43686, tcpFlagSYN|tcpFlagACK), protocol.PathLANRelay)
	now = now.Add(3*time.Hour + time.Minute)
	eng.GCByProtocol(3*time.Hour, 90*time.Second)
	if ok, rule := eng.CheckInbound(makeIPv4TCP("10.8.0.14", "10.8.0.18", 22, 43686, tcpFlagACK), protocol.PathLANRelay); ok || rule != "default-deny" {
		t.Fatalf("expected TCP flow idle >3h to expire, got ok=%v rule=%q", ok, rule)
	}
}

func TestOutboundFlowTableCapEvictsOldFlowsSoNewSYNACKPasses(t *testing.T) {
	eng := NewEngine()
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	eng.nowFn = func() time.Time { return now }

	peers := []protocol.PeerInfo{{NodeID: "n-srv", Name: "srv", OverlayIP: "10.8.0.14"}}
	eng.UpdatePolicy("n-visitor", "visitor", "10.8.0.18", "deny", nil, peers)

	// Fill beyond maxOutboundFlows (4096).
	for i := 0; i < maxOutboundFlows+100; i++ {
		now = now.Add(time.Millisecond)
		eng.TrackOutbound(makeIPv4TCP("10.8.0.18", "10.8.0.14", uint16(10000+i), 443, tcpFlagSYN), protocol.PathRelayUDP)
	}

	// Flow #4195's return SYN-ACK MUST be allowed (not silently dropped due to full table).
	newestPort := uint16(10000 + maxOutboundFlows + 99)
	if ok, rule := eng.CheckInbound(makeIPv4TCP("10.8.0.14", "10.8.0.18", 443, newestPort, tcpFlagSYN|tcpFlagACK), protocol.PathRelayUDP); !ok || rule != "established-outbound" {
		t.Fatalf("expected newest flow past 4096 cap to accept SYN-ACK, got ok=%v rule=%q", ok, rule)
	}

	// Outbound RST must immediately evict the tracked flow.
	eng.TrackOutbound(makeIPv4TCP("10.8.0.18", "10.8.0.14", newestPort, 443, tcpFlagRST), protocol.PathRelayUDP)
	if ok, rule := eng.CheckInbound(makeIPv4TCP("10.8.0.14", "10.8.0.18", 443, newestPort, tcpFlagACK), protocol.PathRelayUDP); ok || rule != "default-deny" {
		t.Fatalf("expected flow evicted after outbound RST, got ok=%v rule=%q", ok, rule)
	}
}

func BenchmarkACLCheckInboundSteady(b *testing.B) {
	eng := NewEngine()
	peers := []protocol.PeerInfo{{NodeID: "n-cli", Name: "client-01", OverlayIP: "10.8.0.10"}}
	rules := []protocol.CompiledRule{{
		RuleID: "r1", RuleName: "allow-all", Action: "allow",
		SrcNodeID: "n-cli", SrcName: "client-01", SrcIP: "10.8.0.10",
		Protocols: []string{"all"}, PortRanges: []protocol.PortRange{{Start: 0, End: 65535}},
	}}
	eng.UpdatePolicy("n-srv", "srv-01", "10.8.0.14", "deny", rules, peers)
	pkt := makeIPv4TCP("10.8.0.10", "10.8.0.14", 54321, 8899, tcpFlagACK)
	meta, _ := ParseIPv4(pkt)
	if ok, _ := eng.CheckInboundMeta(meta, protocol.PathLANRelay); !ok {
		b.Fatal("expected allowed")
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ok, _ := eng.CheckInboundMeta(meta, protocol.PathLANRelay)
		if !ok {
			b.Fatal("unexpected deny")
		}
	}
}
