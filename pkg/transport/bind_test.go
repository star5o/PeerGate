package transport

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/star5o/peergate/pkg/protocol"
)

func mustLoopbackUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen loopback udp: %v", err)
	}
	return conn
}

func TestCommonRelayIntersectionPreventsSplitBrain(t *testing.T) {
	kpLocal, _ := protocol.GenerateKeyPair()
	kpOffCampus, _ := protocol.GenerateKeyPair()
	kpJumpPeer, _ := protocol.GenerateKeyPair()
	kpLegacy, _ := protocol.GenerateKeyPair()

	localPub, _ := protocol.DecodePubKey(kpLocal.PublicKey)
	offCampusPub, _ := protocol.DecodePubKey(kpOffCampus.PublicKey)
	jumpPeerPub, _ := protocol.DecodePubKey(kpJumpPeer.PublicKey)
	legacyPub, _ := protocol.DecodePubKey(kpLegacy.PublicKey)

	b := NewBind(localPub, Options{DisableDirect: true})
	relays := []protocol.RelayInfo{
		{ID: "node-jump-a", Name: "Jump A", Region: "lan", Priority: 20, UDPAddr: "192.168.10.1:31821", Enabled: true},
		{ID: "node-jump-b", Name: "Jump B", Region: "lan", Priority: 25, UDPAddr: "192.168.10.2:31821", Enabled: true},
		{ID: "relay-edge", Name: "Edge", Region: "edge", Priority: 50, UDPAddr: "203.0.113.10:31820", Enabled: true},
		{ID: "relay-fallback", Name: "Fallback", Region: "fallback", Priority: 90, WSSURL: "wss://pg.test/ws/relay", Enabled: true},
	}
	peers := []protocol.PeerInfo{
		{
			NodeID:          "n-offcampus",
			Name:            "offcampus",
			OverlayIP:       "10.8.0.20",
			PubKey:          kpOffCampus.PublicKey,
			ReachableRelays: []string{"relay-edge", "relay-fallback"}, // cannot reach LAN jumps
		},
		{
			NodeID:          "n-jump-a-host",
			Name:            "jump-a-host",
			OverlayIP:       "10.8.0.21",
			PubKey:          kpJumpPeer.PublicKey,
			ReachableRelays: []string{"node-jump-b", "relay-edge", "relay-fallback"}, // excludes its own node-jump-a
		},
		{
			NodeID:    "n-legacy",
			Name:      "legacy",
			OverlayIP: "10.8.0.22",
			PubKey:    kpLegacy.PublicKey,
			// No ReachableRelays reported yet -> fallback to local best (node-jump-a).
		},
	}

	b.ApplyConfig(peers, relays, protocol.RelayTicket{})

	// Simulate all 4 relays authenticated & healthy on the local node.
	now := time.Now()
	b.mu.Lock()
	for id, rc := range b.relays {
		rc.mu.Lock()
		if id == "relay-fallback" {
			rc.wsAuthed = true
			rc.wsSeen = now
			rc.wsRTTMs = 45
			rc.closed = false
			// Give a non-nil wsConn check bypass? Wait: findHealthyRelayForPeerLocked checks rc.wsConn != nil.
		} else {
			rc.udpAuthed = true
			rc.udpSeen = now
			rc.udpRTTMs = 2
		}
		rc.mu.Unlock()
	}
	// Fake non-nil udpConn via actual loopback UDP listener for testing.
	b.mu.Unlock()

	// Actually attach real unconnected/loopback sockets so udpConn != nil.
	lnA := mustLoopbackUDP(t)
	defer lnA.Close()
	lnB := mustLoopbackUDP(t)
	defer lnB.Close()
	lnE := mustLoopbackUDP(t)
	defer lnE.Close()

	b.mu.Lock()
	b.relays["node-jump-a"].udpConn = lnA
	b.relays["node-jump-b"].udpConn = lnB
	b.relays["relay-edge"].udpConn = lnE

	// 1. Off-campus peer MUST skip LAN jumps and select common relay-edge!
	pt, _, rc, _, _, _ := b.pickTransportLocked(offCampusPub, b.peers[offCampusPub], protocol.ModeAuto)
	if rc == nil || rc.info.ID != "relay-edge" || pt != protocol.PathRelayUDP {
		t.Fatalf("off-campus peer expected common relay-edge (relay-udp), got rc=%v pt=%s", rc, pt)
	}

	// 2. Peer hosting node-jump-a MUST skip node-jump-a and converge on common LAN relay node-jump-b!
	pt, _, rc, _, _, _ = b.pickTransportLocked(jumpPeerPub, b.peers[jumpPeerPub], protocol.ModeAuto)
	if rc == nil || rc.info.ID != "node-jump-b" || pt != protocol.PathLANRelay {
		t.Fatalf("jump-a-host peer expected common node-jump-b (lan-relay), got rc=%v pt=%s", rc, pt)
	}

	// 3. Peer with no telemetry yet falls back to highest-priority local relay (node-jump-a).
	pt, _, rc, _, _, _ = b.pickTransportLocked(legacyPub, b.peers[legacyPub], protocol.ModeAuto)
	if rc == nil || rc.info.ID != "node-jump-a" || pt != protocol.PathLANRelay {
		t.Fatalf("legacy peer expected local best node-jump-a, got rc=%v pt=%s", rc, pt)
	}
	b.mu.Unlock()
}

func BenchmarkBindSendUDPRelay(b *testing.B) {
	kpLocal, _ := protocol.GenerateKeyPair()
	kpPeer, _ := protocol.GenerateKeyPair()
	localPub, _ := protocol.DecodePubKey(kpLocal.PublicKey)
	peerPub, _ := protocol.DecodePubKey(kpPeer.PublicKey)

	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		b.Fatal(err)
	}
	defer sink.Close()
	go func() {
		drain := make([]byte, 4096)
		for {
			if _, err := sink.Read(drain); err != nil {
				return
			}
		}
	}()

	dialed, err := net.DialUDP("udp4", nil, sink.LocalAddr().(*net.UDPAddr))
	if err != nil {
		b.Fatal(err)
	}
	defer dialed.Close()

	bind := NewBind(localPub, Options{DisableDirect: true})
	if _, _, err := bind.Open(0); err != nil {
		b.Fatal(err)
	}
	defer bind.Close()

	bind.ApplyConfig(
		[]protocol.PeerInfo{{NodeID: "p1", Name: "peer1", OverlayIP: "10.8.0.14", PubKey: kpPeer.PublicKey}},
		[]protocol.RelayInfo{{ID: "r1", Name: "lan", Region: "lan", Priority: 20, Enabled: true}},
		protocol.RelayTicket{},
	)
	bind.mu.Lock()
	rc := bind.relays["r1"]
	rc.mu.Lock()
	rc.udpConn = dialed
	rc.udpAuthed = true
	rc.udpSeen = time.Now()
	rc.mu.Unlock()
	bind.mu.Unlock()

	ep := &PeerEndpoint{pubKey: peerPub, hasPub: true}
	pkt := make([]byte, 1360)
	bufs := [][]byte{pkt}
	// Warm up initial activePath update.
	if err := bind.Send(bufs, ep); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := bind.Send(bufs, ep); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBindPathForAddr(b *testing.B) {
	kpLocal, _ := protocol.GenerateKeyPair()
	kpPeer, _ := protocol.GenerateKeyPair()
	localPub, _ := protocol.DecodePubKey(kpLocal.PublicKey)
	bind := NewBind(localPub, Options{DisableDirect: true})
	bind.ApplyConfig(
		[]protocol.PeerInfo{{NodeID: "p1", Name: "peer1", OverlayIP: "10.8.0.14", PubKey: kpPeer.PublicKey}},
		nil,
		protocol.RelayTicket{},
	)
	ip := netip.MustParseAddr("10.8.0.14")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = bind.PathForAddr(ip)
	}
}
