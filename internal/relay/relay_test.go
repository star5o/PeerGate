package relay

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/star5o/peergate/pkg/protocol"
)

func TestAsymmetricOneWayUDPFallsBackToWSS(t *testing.T) {
	const secret = "test-relay-secret-asymmetric"
	hub := NewHub(secret)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	udpAddrStr, err := hub.ServeUDP(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ServeUDP: %v", err)
	}
	wsSrv := httptest.NewServer(http.HandlerFunc(hub.ServeWS))
	defer wsSrv.Close()

	kpA, _ := protocol.GenerateKeyPair()
	kpB, _ := protocol.GenerateKeyPair()
	pubA, _ := protocol.DecodePubKey(kpA.PublicKey)
	pubB, _ := protocol.DecodePubKey(kpB.PublicKey)

	makeAuthFrame := func(nodeID, pubKey string) []byte {
		tk := protocol.RelayTicket{
			NodeID:    nodeID,
			PubKey:    pubKey,
			NetworkID: "net-default",
			ExpiresAt: time.Now().Add(time.Hour).Unix(),
		}
		tk.Sign(secret)
		payload, _ := json.Marshal(tk)
		frame := make([]byte, protocol.FrameHeaderSize+len(payload))
		frame[0], frame[1], frame[2], frame[3] = protocol.FrameMagic0, protocol.FrameMagic1, protocol.TypeRelayAuth, 0
		copy(frame[4:], payload)
		return frame
	}

	// 1. Peer A sends one-way UDP Auth (simulating multi-homed reply dropped by client OS;
	// Peer A NEVER sends UDP Keepalive/Data because it never received AuthOK).
	udpConnA, err := net.Dial("udp4", udpAddrStr)
	if err != nil {
		t.Fatalf("dial udp A: %v", err)
	}
	defer udpConnA.Close()
	if _, err := udpConnA.Write(makeAuthFrame("node-a", kpA.PublicKey)); err != nil {
		t.Fatalf("write udp auth A: %v", err)
	}

	// Peer A falls back to WSS and authenticates cleanly.
	wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http")
	wsA, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws A: %v", err)
	}
	defer wsA.Close()
	if err := wsA.WriteMessage(websocket.BinaryMessage, makeAuthFrame("node-a", kpA.PublicKey)); err != nil {
		t.Fatalf("ws auth A: %v", err)
	}
	_, ack, err := wsA.ReadMessage()
	if err != nil || len(ack) < 4 || ack[2] != protocol.TypeRelayAuthOK {
		t.Fatalf("expected WS AuthOK for A, got err=%v ack=%v", err, ack)
	}

	// 2. Peer B completes full bidirectional UDP auth (Auth -> AuthOK -> Keepalive).
	udpConnB, err := net.Dial("udp4", udpAddrStr)
	if err != nil {
		t.Fatalf("dial udp B: %v", err)
	}
	defer udpConnB.Close()
	if _, err := udpConnB.Write(makeAuthFrame("node-b", kpB.PublicKey)); err != nil {
		t.Fatalf("udp auth B: %v", err)
	}
	buf := make([]byte, 2048)
	_ = udpConnB.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := udpConnB.Read(buf)
	if err != nil || n < 4 || buf[2] != protocol.TypeRelayAuthOK {
		t.Fatalf("expected UDP AuthOK for B, got err=%v n=%d", err, n)
	}
	if _, err := udpConnB.Write(protocol.BuildRelayKeepalive(time.Now().UnixNano())); err != nil {
		t.Fatalf("udp keepalive B: %v", err)
	}
	n, err = udpConnB.Read(buf)
	if err != nil || n < 4 || buf[2] != protocol.TypeRelayKeepalive {
		t.Fatalf("expected UDP Keepalive echo for B, got err=%v n=%d", err, n)
	}

	// 3. Peer B sends data to Peer A via UDP: Hub MUST forward over Peer A's WSS
	// (NOT blackhole to Peer A's unconfirmed one-way UDP address!).
	wantPayload := []byte("hello-over-wss-bridge")
	if _, err := udpConnB.Write(protocol.BuildRelayDataFrame(pubA, wantPayload)); err != nil {
		t.Fatalf("send B->A: %v", err)
	}
	_ = wsA.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, gotFrame, err := wsA.ReadMessage()
	if err != nil {
		t.Fatalf("expected Peer A to receive B's packet over WSS, got err=%v", err)
	}
	if len(gotFrame) <= protocol.RelayDataHeader || gotFrame[2] != protocol.TypeRelayData {
		t.Fatalf("unexpected WSS frame: %v", gotFrame)
	}
	if string(gotFrame[protocol.RelayDataHeader:]) != string(wantPayload) {
		t.Fatalf("payload mismatch: got %q want %q", string(gotFrame[protocol.RelayDataHeader:]), string(wantPayload))
	}

	// 4. Verify Peer A -> Peer B over WSS bridges cleanly to Peer B's confirmed UDP.
	replyPayload := []byte("reply-from-wss-to-udp")
	if err := wsA.WriteMessage(websocket.BinaryMessage, protocol.BuildRelayDataFrame(pubB, replyPayload)); err != nil {
		t.Fatalf("send A->B: %v", err)
	}
	_ = udpConnB.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = udpConnB.Read(buf)
	if err != nil {
		t.Fatalf("expected Peer B to receive A's reply over UDP, got err=%v", err)
	}
	if string(buf[protocol.RelayDataHeader:n]) != string(replyPayload) {
		t.Fatalf("reply mismatch: got %q want %q", string(buf[protocol.RelayDataHeader:n]), string(replyPayload))
	}
}

func TestUDPToUDPInPlaceForwarding(t *testing.T) {
	const secret = "test-relay-secret-udp2udp"
	hub := NewHub(secret)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	udpAddrStr, err := hub.ServeUDP(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ServeUDP: %v", err)
	}

	kpA, _ := protocol.GenerateKeyPair()
	kpB, _ := protocol.GenerateKeyPair()
	pubA, _ := protocol.DecodePubKey(kpA.PublicKey)
	pubB, _ := protocol.DecodePubKey(kpB.PublicKey)

	authPeer := func(nodeID, pubKey string) net.Conn {
		t.Helper()
		c, err := net.Dial("udp4", udpAddrStr)
		if err != nil {
			t.Fatalf("dial %s: %v", nodeID, err)
		}
		tk := protocol.RelayTicket{
			NodeID:    nodeID,
			PubKey:    pubKey,
			NetworkID: "net-default",
			ExpiresAt: time.Now().Add(time.Hour).Unix(),
		}
		tk.Sign(secret)
		payload, _ := json.Marshal(tk)
		frame := make([]byte, protocol.FrameHeaderSize+len(payload))
		frame[0], frame[1], frame[2], frame[3] = protocol.FrameMagic0, protocol.FrameMagic1, protocol.TypeRelayAuth, 0
		copy(frame[4:], payload)
		if _, err := c.Write(frame); err != nil {
			t.Fatalf("write auth %s: %v", nodeID, err)
		}
		buf := make([]byte, 2048)
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := c.Read(buf)
		if err != nil || n < 4 || buf[2] != protocol.TypeRelayAuthOK {
			t.Fatalf("%s expected AuthOK, got err=%v", nodeID, err)
		}
		if _, err := c.Write(protocol.BuildRelayKeepalive(time.Now().UnixNano())); err != nil {
			t.Fatalf("write keepalive %s: %v", nodeID, err)
		}
		n, err = c.Read(buf)
		if err != nil || n < 4 || buf[2] != protocol.TypeRelayKeepalive {
			t.Fatalf("%s expected Keepalive echo, got err=%v", nodeID, err)
		}
		return c
	}

	cA := authPeer("node-a", kpA.PublicKey)
	defer cA.Close()
	cB := authPeer("node-b", kpB.PublicKey)
	defer cB.Close()

	// Send 1360-byte payload A -> B and verify srcPub is stamped cleanly in header[4:36].
	payload := make([]byte, 1360)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	if _, err := cA.Write(protocol.BuildRelayDataFrame(pubB, payload)); err != nil {
		t.Fatalf("send A->B: %v", err)
	}
	buf := make([]byte, 2048)
	_ = cB.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := cB.Read(buf)
	if err != nil {
		t.Fatalf("recv B: %v", err)
	}
	if n != protocol.RelayDataHeader+len(payload) || buf[2] != protocol.TypeRelayData {
		t.Fatalf("unexpected frame len=%d type=%x", n, buf[2])
	}
	var gotSrc [32]byte
	copy(gotSrc[:], buf[4:36])
	if gotSrc != pubA {
		t.Fatalf("header srcPub mismatch")
	}
	for i := range payload {
		if buf[protocol.RelayDataHeader+i] != payload[i] {
			t.Fatalf("payload byte %d mismatch", i)
		}
	}
}

func TestUnauthenticatedUDPKeepaliveAndDataTriggerReauth(t *testing.T) {
	const secret = "test-relay-secret-reauth"
	hub := NewHub(secret)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	udpAddrStr, err := hub.ServeUDP(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ServeUDP: %v", err)
	}

	c, err := net.Dial("udp4", udpAddrStr)
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer c.Close()

	// 1. Unauthenticated keepalive (simulating a client still running after a relay restart)
	// MUST receive TypeRelayReauth instead of a keepalive echo.
	if _, err := c.Write(protocol.BuildRelayKeepalive(time.Now().UnixNano())); err != nil {
		t.Fatalf("write keepalive: %v", err)
	}
	buf := make([]byte, 256)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("expected TypeRelayReauth reply, got err=%v", err)
	}
	if n != protocol.FrameHeaderSize || !protocol.IsPeerGateFrame(buf[:n]) || buf[2] != protocol.TypeRelayReauth {
		t.Fatalf("expected 4-byte TypeRelayReauth, got len=%d frame=%x", n, buf[:n])
	}

	// 2. Unauthenticated data frame MUST also trigger TypeRelayReauth (and be counted as dropped).
	var dstPub [32]byte
	if _, err := c.Write(protocol.BuildRelayDataFrame(dstPub, []byte("wg-handshake"))); err != nil {
		t.Fatalf("write data: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = c.Read(buf)
	if err != nil || n != protocol.FrameHeaderSize || buf[2] != protocol.TypeRelayReauth {
		t.Fatalf("expected TypeRelayReauth on unauthenticated data, got len=%d err=%v", n, err)
	}
}

func signTestTicket(secret, nodeID, pubKey string) protocol.RelayTicket {
	tk := protocol.RelayTicket{
		NodeID:    nodeID,
		PubKey:    pubKey,
		NetworkID: "net-default",
		ExpiresAt: time.Now().Add(10 * time.Minute).Unix(),
	}
	tk.Sign(secret)
	return tk
}

func TestUDPKeepaliveDoesNotOverridePreferWS(t *testing.T) {
	const secret = "test-keepalive-preferws"
	hub := NewHub(secret)
	defer hub.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	udpAddrStr, err := hub.ServeUDP(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ServeUDP: %v", err)
	}
	ts := httptest.NewServer(http.HandlerFunc(hub.ServeWS))
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")

	kpA, _ := protocol.GenerateKeyPair()
	kpB, _ := protocol.GenerateKeyPair()
	pubA, _ := protocol.DecodePubKey(kpA.PublicKey)
	pubB, _ := protocol.DecodePubKey(kpB.PublicKey)

	// Peer A authenticates on BOTH UDP (confirming 2-way) and WSS.
	cUDP, err := net.Dial("udp4", udpAddrStr)
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer cUDP.Close()
	tkA := signTestTicket(secret, "node-a", kpA.PublicKey)
	authPayload, _ := json.Marshal(tkA)
	authFrame := append([]byte{protocol.FrameMagic0, protocol.FrameMagic1, protocol.TypeRelayAuth, 0}, authPayload...)
	_, _ = cUDP.Write(authFrame)
	buf := make([]byte, 256)
	_ = cUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := cUDP.Read(buf); err != nil {
		t.Fatalf("udp authok: %v", err)
	}
	_, _ = cUDP.Write(protocol.BuildRelayKeepalive(time.Now().UnixNano()))
	if _, err := cUDP.Read(buf); err != nil {
		t.Fatalf("udp keepalive: %v", err)
	}

	wsA, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial wsA: %v", err)
	}
	defer wsA.Close()
	_ = wsA.WriteMessage(websocket.BinaryMessage, authFrame)
	_, _, _ = wsA.ReadMessage()

	wsB, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial wsB: %v", err)
	}
	defer wsB.Close()
	tkB := signTestTicket(secret, "node-b", kpB.PublicKey)
	bPay, _ := json.Marshal(tkB)
	_ = wsB.WriteMessage(websocket.BinaryMessage, append([]byte{protocol.FrameMagic0, protocol.FrameMagic1, protocol.TypeRelayAuth, 0}, bPay...))
	_, _, _ = wsB.ReadMessage()

	// Peer A switches to sending data over WSS -> sets preferWS=true.
	_ = wsA.WriteMessage(websocket.BinaryMessage, protocol.BuildRelayDataFrame(pubB, []byte("via-wss")))
	_, _, err = wsB.ReadMessage()
	if err != nil {
		t.Fatalf("wsB recv: %v", err)
	}

	// Peer A's stale UDP keepalive arrives at relay -> MUST NOT clear preferWS!
	_, _ = cUDP.Write(protocol.BuildRelayKeepalive(time.Now().UnixNano()))
	_ = cUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = cUDP.Read(buf)

	// Peer B replies to Peer A -> MUST still arrive on wsA (NOT blackholed UDP)!
	_ = wsB.WriteMessage(websocket.BinaryMessage, protocol.BuildRelayDataFrame(pubA, []byte("reply-must-use-wss")))
	_ = wsA.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, got, err := wsA.ReadMessage()
	if err != nil {
		t.Fatalf("expected reply on wsA after UDP keepalive, got err=%v", err)
	}
	if string(got[protocol.RelayDataHeader:]) != "reply-must-use-wss" {
		t.Fatalf("unexpected payload %q", string(got[protocol.RelayDataHeader:]))
	}
}

func TestHubCloseTerminatesHijackedWSSAndConcurrentForwardNoPanic(t *testing.T) {
	const secret = "test-hub-close"
	hub := NewHub(secret)

	ts := httptest.NewServer(http.HandlerFunc(hub.ServeWS))
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")

	kpA, _ := protocol.GenerateKeyPair()
	kpB, _ := protocol.GenerateKeyPair()
	pubA, _ := protocol.DecodePubKey(kpA.PublicKey)
	pubB, _ := protocol.DecodePubKey(kpB.PublicKey)

	wsA, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial wsA: %v", err)
	}
	defer wsA.Close()
	tkA := signTestTicket(secret, "node-a", kpA.PublicKey)
	pA, _ := json.Marshal(tkA)
	_ = wsA.WriteMessage(websocket.BinaryMessage, append([]byte{protocol.FrameMagic0, protocol.FrameMagic1, protocol.TypeRelayAuth, 0}, pA...))
	_, _, _ = wsA.ReadMessage()

	// Hammer forwardFrame concurrently while calling hub.Close() -> zero panic, zero race, wsA terminates.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				hub.forwardFrame(pubB, pubA, protocol.BuildRelayDataFrame(pubA, []byte("burst")))
			}
		}()
	}
	time.Sleep(1 * time.Millisecond)
	hub.Close()
	wg.Wait()

	_ = wsA.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		if _, _, err := wsA.ReadMessage(); err != nil {
			break // closed cleanly!
		}
	}
}

func TestUDPAddrReuseKeepsReverseMapConsistent(t *testing.T) {
	const secret = "test-addr-reuse"
	hub := NewHub(secret)
	defer hub.Close()

	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	kpA, _ := protocol.GenerateKeyPair()
	kpB, _ := protocol.GenerateKeyPair()
	pubA, _ := protocol.DecodePubKey(kpA.PublicKey)
	pubB, _ := protocol.DecodePubKey(kpB.PublicKey)
	payA, _ := json.Marshal(signTestTicket(secret, "a", kpA.PublicKey))
	payB, _ := json.Marshal(signTestTicket(secret, "b", kpB.PublicKey))

	addrX := netip.MustParseAddrPort("198.51.100.1:40001")
	addrY := netip.MustParseAddrPort("198.51.100.1:40002")

	// A authenticates from X, NAT reassigns X to B, then A re-authenticates from Y.
	hub.handleUDPAuth(ln, addrX, netip.Addr{}, payA)
	hub.handleUDPAuth(ln, addrX, netip.Addr{}, payB)
	hub.handleUDPAuth(ln, addrY, netip.Addr{}, payA)

	hub.mu.RLock()
	ownerX := hub.udpToPeer[addrX]
	ownerY := hub.udpToPeer[addrY]
	hub.mu.RUnlock()
	if ownerX == nil || ownerX.pubKey != pubB {
		t.Fatalf("expected addrX to stay mapped to peer B, got %v", ownerX)
	}
	if ownerY == nil || ownerY.pubKey != pubA {
		t.Fatalf("expected addrY mapped to peer A, got %v", ownerY)
	}
}

func TestHubCloseRejectsSubsequentServeUDP(t *testing.T) {
	hub := NewHub("test-close-udp")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := hub.ServeUDP(ctx, "127.0.0.1:0"); err != nil {
		t.Fatalf("ServeUDP: %v", err)
	}
	// Closing hub independently of ctx must cleanly stop UDP and reject new ServeUDP calls.
	hub.Close()
	if _, err := hub.ServeUDP(ctx, "127.0.0.1:0"); err == nil {
		t.Fatal("expected ServeUDP after hub.Close() to fail")
	}
}
