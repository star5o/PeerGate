package acl

import (
	"encoding/binary"
	"net/netip"
	"testing"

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
