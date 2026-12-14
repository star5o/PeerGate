package transport

import (
	"net"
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
