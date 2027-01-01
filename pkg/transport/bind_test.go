package transport

import (
	"context"
	"net"
	"net/netip"
	"sync"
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

func TestReplySymmetryUsesFreshRxRelayWhenReachableRelaysEmptyOrStale(t *testing.T) {
	kpLocal, _ := protocol.GenerateKeyPair()
	kpPeer, _ := protocol.GenerateKeyPair()
	localPub, _ := protocol.DecodePubKey(kpLocal.PublicKey)
	peerPub, _ := protocol.DecodePubKey(kpPeer.PublicKey)

	b := NewBind(localPub, Options{DisableDirect: true})
	relays := []protocol.RelayInfo{
		{ID: "node-jump-a", Name: "Jump A", Region: "lan", Priority: 20, UDPAddr: "192.168.10.1:31821", Enabled: true},
		{ID: "relay-edge", Name: "Edge", Region: "edge", Priority: 50, UDPAddr: "203.0.113.10:31820", Enabled: true},
	}
	// Peer has EMPTY ReachableRelays (e.g. after sleep/wake or missed push).
	peers := []protocol.PeerInfo{
		{NodeID: "n-away", Name: "away-laptop", OverlayIP: "10.8.0.10", PubKey: kpPeer.PublicKey},
	}
	b.ApplyConfig(peers, relays, protocol.RelayTicket{})

	lnA := mustLoopbackUDP(t)
	defer lnA.Close()
	lnE := mustLoopbackUDP(t)
	defer lnE.Close()
	now := time.Now()
	b.mu.Lock()
	for id, ln := range map[string]*net.UDPConn{"node-jump-a": lnA, "relay-edge": lnE} {
		rc := b.relays[id]
		rc.mu.Lock()
		rc.udpConn = ln
		rc.udpAuthed = true
		rc.udpSeen = now
		rc.mu.Unlock()
	}
	rcEdge := b.relays["relay-edge"]
	b.mu.Unlock()

	// Peer initiates handshake over public relay-edge -> deliverIncoming records rxRelay = relay-edge.
	frame := protocol.BuildRelayDataFrame(peerPub, []byte("wg-handshake-init"))
	rcEdge.deliverIncoming(frame, false)

	// Local office node MUST reply via relay-edge (NOT node-jump-a), even though ReachableRelays is empty!
	b.mu.RLock()
	pt, _, rc, _, _, _ := b.pickTransportLocked(peerPub, b.peers[peerPub], protocol.ModeAuto)
	b.mu.RUnlock()
	if rc == nil || rc.info.ID != "relay-edge" || pt != protocol.PathRelayUDP {
		t.Fatalf("expected reply symmetry via relay-edge when ReachableRelays empty, got rc=%v pt=%s", rc, pt)
	}

	// 2. When peer RETURNS to office LAN and ReachableRelays newly gains node-jump-a while local
	// node already has healthy node-jump-a, rxRelay stickiness MUST clear AND survive in-flight
	// continuous WAN packets on relay-edge so traffic cleanly upgrades back to LAN!
	peers[0].ReachableRelays = []string{"node-jump-a", "relay-edge"}
	b.ApplyConfig(peers, relays, protocol.RelayTicket{})
	// Simulate continuous in-flight WAN packets still arriving on relay-edge right after upgrade.
	rcEdge.deliverIncoming(frame, false)
	rcEdge.deliverIncoming(frame, false)
	b.mu.RLock()
	pt, _, rc, _, _, _ = b.pickTransportLocked(peerPub, b.peers[peerPub], protocol.ModeAuto)
	b.mu.RUnlock()
	if rc == nil || rc.info.ID != "node-jump-a" || pt != protocol.PathLANRelay {
		t.Fatalf("expected WAN->LAN upgrade to survive in-flight WAN packets and pick node-jump-a, got rc=%v pt=%s", rc, pt)
	}
	// Even after the first LAN reply arrives, a late in-flight WAN packet during the grace window
	// MUST NOT downgrade rxRelay back to relay-edge!
	b.mu.RLock()
	rcJump := b.relays["node-jump-a"]
	b.mu.RUnlock()
	rcJump.deliverIncoming(frame, false)
	rcEdge.deliverIncoming(frame, false)
	b.mu.RLock()
	pt, _, rc, _, _, _ = b.pickTransportLocked(peerPub, b.peers[peerPub], protocol.ModeAuto)
	b.mu.RUnlock()
	if rc == nil || rc.info.ID != "node-jump-a" || pt != protocol.PathLANRelay {
		t.Fatalf("expected late in-flight WAN packet after first LAN reply to stay on node-jump-a, got rc=%v pt=%s", rc, pt)
	}

	// Simulate grace window expiry before peer leaves LAN.
	b.mu.Lock()
	b.peers[peerPub].upgradeGraceUntil.Store(0)
	b.mu.Unlock()

	// 3. When peer LEAVES office LAN while ReachableRelays is still STALE (already had node-jump-a)
	// and initiates packets over relay-edge, fresh rxRelay on relay-edge MUST win even across repeat config pushes!
	rcEdge.deliverIncoming(frame, false)
	b.ApplyConfig(peers, relays, protocol.RelayTicket{}) // same stale ReachableRelays (not newly gained)
	b.mu.RLock()
	pt, _, rc, _, _, _ = b.pickTransportLocked(peerPub, b.peers[peerPub], protocol.ModeAuto)
	b.mu.RUnlock()
	if rc == nil || rc.info.ID != "relay-edge" || pt != protocol.PathRelayUDP {
		t.Fatalf("expected reply symmetry via relay-edge with unchanged stale LAN ReachableRelays, got rc=%v pt=%s", rc, pt)
	}

	// 4. Even in ModeRelay with preferredRelayID pinned to node-jump-a, a peer with empty ReachableRelays
	// arriving over relay-edge MUST still receive replies over relay-edge (no blackhole!).
	peers[0].ReachableRelays = nil
	b.ApplyConfig(peers, relays, protocol.RelayTicket{})
	b.SetPreferredRelay("node-jump-a")
	b.SetMode(protocol.ModeRelay)
	rcEdge.deliverIncoming(frame, false)
	b.mu.RLock()
	pt, _, rc, _, _, _ = b.pickTransportLocked(peerPub, b.peers[peerPub], protocol.ModeRelay)
	b.mu.RUnlock()
	if rc == nil || rc.info.ID != "relay-edge" || pt != protocol.PathRelayUDP {
		t.Fatalf("expected pinned-LAN ModeRelay to still reply via fresh rxRelay relay-edge, got rc=%v pt=%s", rc, pt)
	}
}

func TestRunUDPSessionTimeoutDoesNotDeadlock(t *testing.T) {
	kpLocal, _ := protocol.GenerateKeyPair()
	localPub, _ := protocol.DecodePubKey(kpLocal.PublicKey)

	// Blackhole UDP listener that never replies.
	sink := mustLoopbackUDP(t)
	defer sink.Close()

	b := NewBind(localPub, Options{
		DisableDirect:  true,
		UDPReadTimeout: 120 * time.Millisecond,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	rc := &relayClient{
		info: protocol.RelayInfo{
			ID:      "r-blackhole",
			UDPAddr: sink.LocalAddr().String(),
			Enabled: true,
		},
		bind:   b,
		ctx:    ctx,
		cancel: cancel,
		wakeCh: make(chan struct{}, 1),
	}

	done := make(chan error, 1)
	go func() {
		done <- rc.runUDPSession(ctx)
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected timeout error from runUDPSession")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runUDPSession deadlocked waiting for kaDone on UDP read timeout")
	}
}

func TestBindCloseAndReopenRecreatesLiveRelays(t *testing.T) {
	kpLocal, _ := protocol.GenerateKeyPair()
	localPub, _ := protocol.DecodePubKey(kpLocal.PublicKey)

	b := NewBind(localPub, Options{DisableDirect: true, DisableUDP: true})
	b.ApplyConfig(nil, []protocol.RelayInfo{
		{ID: "r1", Name: "R1", Region: "edge", Priority: 50, WSSURL: "wss://127.0.0.1:1/ws/relay", Enabled: true},
	}, protocol.RelayTicket{})

	if _, _, err := b.Open(0); err != nil {
		t.Fatalf("first Open: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, _, err := b.Open(0); err != nil {
		t.Fatalf("second Open: %v", err)
	}
	defer b.Close()

	b.mu.RLock()
	rc := b.relays["r1"]
	b.mu.RUnlock()
	if rc == nil {
		t.Fatal("expected relay r1 after reopen")
	}
	rc.mu.RLock()
	closed := rc.closed
	rc.mu.RUnlock()
	if closed {
		t.Fatal("expected fresh non-closed relayClient after Bind Close/Open")
	}
}

func TestWSSSessionConcurrentSendAndStopNoPanic(t *testing.T) {
	s := newWSSession(nil)
	// Avoid nil conn deref in stop() by testing trySend + stopCh close directly.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_ = s.trySend([]byte("frame"))
			}
		}()
	}
	time.Sleep(1 * time.Millisecond)
	s.stopOnce.Do(func() { close(s.stopCh) })
	wg.Wait()
	if err := s.trySend([]byte("after-stop")); err == nil {
		t.Fatal("expected error sending to stopped wsSession")
	}
}

func TestDirectProbePingDoesNotFalseConfirmOneWayDirect(t *testing.T) {
	kpLocal, _ := protocol.GenerateKeyPair()
	kpPeer, _ := protocol.GenerateKeyPair()
	localPub, _ := protocol.DecodePubKey(kpLocal.PublicKey)
	peerPub, _ := protocol.DecodePubKey(kpPeer.PublicKey)

	b := NewBind(localPub, Options{})
	b.ApplyConfig([]protocol.PeerInfo{
		{NodeID: "p1", Name: "peer1", OverlayIP: "10.8.0.14", PubKey: kpPeer.PublicKey},
	}, nil, protocol.RelayTicket{})

	ln := mustLoopbackUDP(t)
	defer ln.Close()
	peerAddr := netip.MustParseAddrPort("127.0.0.1:45678")

	// Receiving an unsolicited Ping from peer proves only peer->local reachability, NOT bidirectional direct.
	ping := protocol.BuildProbePacket(protocol.TypeProbePing, 12345, peerPub, time.Now().UnixNano())
	b.handleProbePacket(ln, peerAddr, ping)

	b.mu.RLock()
	ps := b.peers[peerPub]
	isDirect := ps.isDirectFresh(time.Now().UnixNano())
	cands := len(ps.probeCandidates)
	b.mu.RUnlock()
	if isDirect {
		t.Fatal("unsolicited TypeProbePing must NOT mark peer as bidirectionally direct")
	}
	if cands != 1 {
		t.Fatalf("expected 1 probe candidate recorded from Ping, got %d", cands)
	}

	// Only a matching Pong for an outstanding Ping nonce confirms bidirectional direct.
	const nonce uint64 = 99999
	b.mu.Lock()
	b.pendingPing[nonce] = pendingProbe{pub: peerPub, sentAt: time.Now()}
	b.mu.Unlock()
	pong := protocol.BuildProbePacket(protocol.TypeProbePong, nonce, peerPub, time.Now().UnixNano())
	b.handleProbePacket(ln, peerAddr, pong)

	b.mu.RLock()
	isDirectAfterPong := ps.isDirectFresh(time.Now().UnixNano())
	b.mu.RUnlock()
	if !isDirectAfterPong {
		t.Fatal("matching TypeProbePong should confirm bidirectional direct")
	}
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
