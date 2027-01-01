package relay

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/star5o/peergate/pkg/protocol"
)

// Stats snapshots live relay operational counters.
type Stats struct {
	Version         string `json:"version"`
	ActivePeers     int    `json:"active_peers"`
	UDPPeers        int    `json:"udp_peers"`
	WSSPeers        int    `json:"wss_peers"`
	RelayedPackets  uint64 `json:"relayed_packets"`
	RelayedBytes    uint64 `json:"relayed_bytes"`
	DroppedPackets  uint64 `json:"dropped_packets"`
	CertFingerprint string `json:"cert_fingerprint,omitempty"`
}

type wsClient struct {
	pubKey   [32]byte
	conn     *websocket.Conn
	sendCh   chan []byte
	stopCh   chan struct{}
	stopOnce sync.Once
	closed   atomic.Bool
}

func newWSClient(pub [32]byte, conn *websocket.Conn) *wsClient {
	return &wsClient{
		pubKey: pub,
		conn:   conn,
		sendCh: make(chan []byte, 2048),
		stopCh: make(chan struct{}),
	}
}

func (c *wsClient) trySend(pkt []byte) bool {
	if c == nil || c.closed.Load() {
		return false
	}
	select {
	case <-c.stopCh:
		return false
	default:
	}
	select {
	case <-c.stopCh:
		return false
	case c.sendCh <- pkt:
		return true
	default:
		return false
	}
}

func (c *wsClient) close() {
	c.stopOnce.Do(func() {
		c.closed.Store(true)
		close(c.stopCh)
		_ = c.conn.Close()
	})
}

type peerBinding struct {
	pubKey       [32]byte
	nodeID       string
	udpAddrPort  netip.AddrPort
	udpOOB       []byte       // precomputed IP_PKTINFO cmsg for sticky reply source IP on multi-homed Linux hosts
	udpSeenUnix  atomic.Int64 // UnixNano
	udpConfirmed atomic.Bool  // true ONLY after 2-way UDP is proven (client sent keepalive/data after receiving AuthOK)
	preferWS     atomic.Bool  // true when peer actively sends data over WSS (prevents asymmetric UDP blackhole)
	wsClient     *wsClient
	wsSeenUnix   atomic.Int64 // UnixNano
}

// Hub is a stateless L4 WireGuard packet relay supporting both UDP and WebSocket (WSS)
// with transparent cross-transport bridging (e.g. off-campus UDP <-> campus/dorm WSS).
type Hub struct {
	secret string

	mu         sync.RWMutex
	closed     bool
	closeCh    chan struct{}
	closeOnce  sync.Once
	peers      map[[32]byte]*peerBinding
	udpToPeer  map[netip.AddrPort]*peerBinding
	udpConn    *net.UDPConn
	certSHA256 string

	relayedPackets atomic.Uint64
	relayedBytes   atomic.Uint64
	droppedPackets atomic.Uint64

	upgrader websocket.Upgrader
}

// NewHub creates a new stateless PeerGate relay hub validated by shared secret.
func NewHub(secret string) *Hub {
	return &Hub{
		secret:    secret,
		closeCh:   make(chan struct{}),
		peers:     make(map[[32]byte]*peerBinding),
		udpToPeer: make(map[netip.AddrPort]*peerBinding),
		upgrader: websocket.Upgrader{
			ReadBufferSize:  65536,
			WriteBufferSize: 65536,
			CheckOrigin:     func(r *http.Request) bool { return true },
		},
	}
}

// SetCertFingerprint records the TLS certificate SHA-256 fingerprint for stats reporting.
func (h *Hub) SetCertFingerprint(fp string) {
	h.mu.Lock()
	h.certSHA256 = fp
	h.mu.Unlock()
}

// Stats returns live relay metrics.
func (h *Hub) Stats() Stats {
	h.mu.RLock()
	defer h.mu.RUnlock()
	cutoff := time.Now().Add(-2 * time.Minute).UnixNano()
	var active, udpCnt, wsCnt int
	for _, b := range h.peers {
		hasUDP := b.udpAddrPort.IsValid() && b.udpConfirmed.Load() && b.udpSeenUnix.Load() > cutoff
		hasWS := b.wsClient != nil && !b.wsClient.closed.Load()
		if hasUDP {
			udpCnt++
		}
		if hasWS {
			wsCnt++
		}
		if hasUDP || hasWS {
			active++
		}
	}
	return Stats{
		Version:         protocol.Version,
		ActivePeers:     active,
		UDPPeers:        udpCnt,
		WSSPeers:        wsCnt,
		RelayedPackets:  h.relayedPackets.Load(),
		RelayedBytes:    h.relayedBytes.Load(),
		DroppedPackets:  h.droppedPackets.Load(),
		CertFingerprint: h.certSHA256,
	}
}

// Close closes the hub, terminates all active hijacked WebSocket sessions, and closes any UDP socket.
func (h *Hub) Close() {
	h.closeOnce.Do(func() {
		close(h.closeCh)
	})
	h.mu.Lock()
	h.closed = true
	uconn := h.udpConn
	h.udpConn = nil
	wsClients := make([]*wsClient, 0, len(h.peers))
	for _, b := range h.peers {
		if b.wsClient != nil {
			wsClients = append(wsClients, b.wsClient)
			b.wsClient = nil
		}
	}
	clear(h.peers)
	clear(h.udpToPeer)
	h.mu.Unlock()

	if uconn != nil {
		_ = uconn.Close()
	}
	for _, c := range wsClients {
		c.close()
	}
}

// PruneStalePeers removes disconnected peers that have no live WSS session and have been idle on UDP.
func (h *Hub) PruneStalePeers(maxIdle time.Duration) int {
	if maxIdle <= 0 {
		maxIdle = 5 * time.Minute
	}
	cutoff := time.Now().Add(-maxIdle).UnixNano()
	removed := 0
	h.mu.Lock()
	for pub, b := range h.peers {
		hasWS := b.wsClient != nil && !b.wsClient.closed.Load()
		if hasWS {
			continue
		}
		if b.udpSeenUnix.Load() < cutoff && b.wsSeenUnix.Load() < cutoff {
			if b.udpAddrPort.IsValid() && h.udpToPeer[b.udpAddrPort] == b {
				delete(h.udpToPeer, b.udpAddrPort)
			}
			delete(h.peers, pub)
			removed++
		}
	}
	h.mu.Unlock()
	return removed
}

// ServeUDP binds and serves the UDP relay loop until ctx is canceled.
func (h *Hub) ServeUDP(ctx context.Context, listenAddr string) (string, error) {
	network := "udp4"
	if host, _, err := net.SplitHostPort(listenAddr); err == nil && host != "" {
		if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
			network = "udp"
		}
	}
	udpAddr, err := net.ResolveUDPAddr(network, listenAddr)
	if err != nil {
		return "", err
	}
	conn, err := net.ListenUDP(network, udpAddr)
	if err != nil {
		return "", err
	}
	_ = conn.SetReadBuffer(4 * 1024 * 1024)
	_ = conn.SetWriteBuffer(4 * 1024 * 1024)
	enableUDPPktInfo(conn)

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		_ = conn.Close()
		return "", net.ErrClosed
	}
	h.udpConn = conn
	h.mu.Unlock()

	go func() {
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = conn.Close()
				return
			case <-h.closeCh:
				_ = conn.Close()
				return
			case <-ticker.C:
				h.PruneStalePeers(5 * time.Minute)
			}
		}
	}()

	go h.udpLoop(ctx, conn)
	return conn.LocalAddr().String(), nil
}

func writeUDP(conn *net.UDPConn, payload []byte, dst netip.AddrPort, oob []byte) error {
	if len(oob) > 0 {
		_, _, err := conn.WriteMsgUDPAddrPort(payload, oob, dst)
		return err
	}
	_, err := conn.WriteToUDPAddrPort(payload, dst)
	return err
}

func (h *Hub) udpLoop(ctx context.Context, conn *net.UDPConn) {
	buf := make([]byte, 65535)
	oob := make([]byte, 128)
	for {
		n, oobn, _, addrPort, err := conn.ReadMsgUDPAddrPort(buf, oob)
		if err != nil {
			select {
			case <-h.closeCh:
				return
			default:
			}
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-h.closeCh:
				return
			case <-time.After(10 * time.Millisecond):
			}
			continue
		}
		if n < protocol.FrameHeaderSize || !protocol.IsPeerGateFrame(buf[:n]) {
			h.droppedPackets.Add(1)
			continue
		}
		addrPort = netip.AddrPortFrom(addrPort.Addr().Unmap(), addrPort.Port())
		pktType := buf[2]
		switch pktType {
		case protocol.TypeRelayAuth:
			localDst := parseUDPPktInfoDst(oob[:oobn])
			h.handleUDPAuth(conn, addrPort, localDst, buf[protocol.FrameHeaderSize:n])
		case protocol.TypeRelayKeepalive:
			localDst := parseUDPPktInfoDst(oob[:oobn])
			replyOOB, authed := h.touchUDP(addrPort, localDst)
			if authed {
				_ = writeUDP(conn, buf[:n], addrPort, replyOOB)
			} else {
				// Never echo keepalive to unauthenticated endpoints (e.g. after a relay restart),
				// otherwise clients think UDP is alive and never re-send TypeRelayAuth.
				// Send a 4-byte TypeRelayReauth hint (smaller than keepalive, zero amplification).
				reauth := [protocol.FrameHeaderSize]byte{
					protocol.FrameMagic0, protocol.FrameMagic1, protocol.TypeRelayReauth, 0,
				}
				_ = writeUDP(conn, reauth[:], addrPort, replyOOB)
			}
		case protocol.TypeRelayData:
			if n <= protocol.RelayDataHeader {
				h.droppedPackets.Add(1)
				continue
			}
			localDst := parseUDPPktInfoDst(oob[:oobn])
			h.handleUDPData(conn, addrPort, localDst, buf[:n])
		default:
			h.droppedPackets.Add(1)
		}
	}
}

func (h *Hub) handleUDPAuth(conn *net.UDPConn, addrPort netip.AddrPort, localDst netip.Addr, payload []byte) {
	var ticket protocol.RelayTicket
	if err := json.Unmarshal(payload, &ticket); err != nil {
		h.droppedPackets.Add(1)
		return
	}
	if err := ticket.Verify(h.secret, time.Now()); err != nil {
		h.droppedPackets.Add(1)
		return
	}
	pub, err := protocol.DecodePubKey(ticket.PubKey)
	if err != nil {
		return
	}

	replyOOB := buildUDPPktInfoOOB(localDst)
	nowNano := time.Now().UnixNano()

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	b, ok := h.peers[pub]
	if !ok {
		b = &peerBinding{pubKey: pub}
		h.peers[pub] = b
	}
	if b.udpAddrPort.IsValid() && b.udpAddrPort != addrPort {
		if h.udpToPeer[b.udpAddrPort] == b {
			delete(h.udpToPeer, b.udpAddrPort)
		}
		b.udpConfirmed.Store(false)
	}
	if prev, occupied := h.udpToPeer[addrPort]; occupied && prev != b {
		if prev.udpAddrPort == addrPort {
			prev.udpAddrPort = netip.AddrPort{}
			prev.udpOOB = nil
			prev.udpConfirmed.Store(false)
		}
	}
	b.nodeID = ticket.NodeID
	b.udpAddrPort = addrPort
	b.udpOOB = replyOOB
	b.udpSeenUnix.Store(nowNano)
	h.udpToPeer[addrPort] = b
	h.mu.Unlock()

	resp := [protocol.FrameHeaderSize + 2]byte{
		protocol.FrameMagic0, protocol.FrameMagic1, protocol.TypeRelayAuthOK, 0, 'o', 'k',
	}
	_ = writeUDP(conn, resp[:], addrPort, replyOOB)
}

func (h *Hub) touchUDP(addrPort netip.AddrPort, localDst netip.Addr) ([]byte, bool) {
	nowNano := time.Now().UnixNano()
	h.mu.RLock()
	b, ok := h.udpToPeer[addrPort]
	var replyOOB []byte
	authed := ok && b != nil
	if authed {
		b.udpSeenUnix.Store(nowNano)
		b.udpConfirmed.Store(true)
		// Do NOT reset preferWS on keepalive alone: if UDP degraded to one-way after
		// previously working, the client's keepalive packets would otherwise steal return
		// traffic away from working WSS back into the blackholed UDP return path.
		// Only real TypeRelayData over UDP switches preferWS back to false.
		replyOOB = b.udpOOB
	}
	h.mu.RUnlock()
	if len(replyOOB) == 0 && localDst.IsValid() {
		replyOOB = buildUDPPktInfoOOB(localDst)
	}
	return replyOOB, authed
}

// handleUDPData forwards an incoming UDP relay data frame under a single RLock.
// For UDP->UDP forwarding (the hot path), it rewrites the 32-byte pubkey header in-place
// with zero heap allocations and zero payload copies.
func (h *Hub) handleUDPData(conn *net.UDPConn, addrPort netip.AddrPort, localDst netip.Addr, frame []byte) {
	nowNano := time.Now().UnixNano()
	cutoff := nowNano - int64(35*time.Second)

	var dstPub [32]byte
	copy(dstPub[:], frame[4:36])

	h.mu.RLock()
	src := h.udpToPeer[addrPort]
	if src == nil {
		h.mu.RUnlock()
		h.droppedPackets.Add(1)
		reauth := [protocol.FrameHeaderSize]byte{
			protocol.FrameMagic0, protocol.FrameMagic1, protocol.TypeRelayReauth, 0,
		}
		var replyOOB []byte
		if localDst.IsValid() {
			replyOOB = buildUDPPktInfoOOB(localDst)
		}
		_ = writeUDP(conn, reauth[:], addrPort, replyOOB)
		return
	}
	src.udpSeenUnix.Store(nowNano)
	if !src.udpConfirmed.Load() {
		src.udpConfirmed.Store(true)
	}
	if src.preferWS.Load() {
		src.preferWS.Store(false)
	}
	srcPub := src.pubKey

	dst := h.peers[dstPub]
	var dstAddrPort netip.AddrPort
	var dstOOB []byte
	var dstWS *wsClient
	if dst != nil {
		wsAlive := dst.wsClient != nil && !dst.wsClient.closed.Load()
		udpAlive := dst.udpAddrPort.IsValid() && dst.udpConfirmed.Load() && dst.udpSeenUnix.Load() > cutoff && conn != nil
		if udpAlive && (!dst.preferWS.Load() || !wsAlive) {
			dstAddrPort = dst.udpAddrPort
			dstOOB = dst.udpOOB
		} else if wsAlive {
			dstWS = dst.wsClient
		}
	}
	h.mu.RUnlock()

	payloadLen := uint64(len(frame) - protocol.RelayDataHeader)
	if dstAddrPort.IsValid() {
		// In-place header stamp: replace dstPub with authenticated srcPub (zero alloc, zero copy!).
		copy(frame[4:36], srcPub[:])
		if err := writeUDP(conn, frame, dstAddrPort, dstOOB); err != nil {
			h.droppedPackets.Add(1)
			return
		}
		h.relayedPackets.Add(1)
		h.relayedBytes.Add(payloadLen)
		return
	}
	if dstWS != nil {
		out := protocol.BuildRelayDataFrame(srcPub, frame[protocol.RelayDataHeader:])
		if dstWS.trySend(out) {
			h.relayedPackets.Add(1)
			h.relayedBytes.Add(payloadLen)
		} else {
			h.droppedPackets.Add(1)
		}
		return
	}
	h.droppedPackets.Add(1)
}

// ServeWS handles a WebSocket relay connection (/ws/relay).
func (h *Hub) ServeWS(w http.ResponseWriter, r *http.Request) {
	h.mu.RLock()
	closed := h.closed
	h.mu.RUnlock()
	if closed {
		http.Error(w, "relay shutting down", http.StatusServiceUnavailable)
		return
	}

	hdr := http.Header{}
	hdr.Set("X-PeerGate-Version", protocol.Version)
	conn, err := h.upgrader.Upgrade(w, r, hdr)
	if err != nil {
		return
	}
	defer conn.Close()

	// Expect first binary frame to be TypeRelayAuth within 10s.
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	mt, msg, err := conn.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage || len(msg) <= protocol.FrameHeaderSize || !protocol.IsPeerGateFrame(msg) || msg[2] != protocol.TypeRelayAuth {
		return
	}
	var ticket protocol.RelayTicket
	if err := json.Unmarshal(msg[protocol.FrameHeaderSize:], &ticket); err != nil {
		return
	}
	if err := ticket.Verify(h.secret, time.Now()); err != nil {
		return
	}
	pub, err := protocol.DecodePubKey(ticket.PubKey)
	if err != nil {
		return
	}

	client := newWSClient(pub, conn)

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	b, ok := h.peers[pub]
	if !ok {
		b = &peerBinding{pubKey: pub}
		h.peers[pub] = b
	}
	oldWS := b.wsClient
	b.nodeID = ticket.NodeID
	b.wsClient = client
	b.wsSeenUnix.Store(time.Now().UnixNano())
	h.mu.Unlock()
	selfBinding := b

	if oldWS != nil && oldWS != client {
		oldWS.close()
	}

	// Send AuthOK frame with write deadline.
	ack := []byte{protocol.FrameMagic0, protocol.FrameMagic1, protocol.TypeRelayAuthOK, 0, 'o', 'k'}
	_ = conn.SetWriteDeadline(time.Now().Add(8 * time.Second))
	if err := conn.WriteMessage(websocket.BinaryMessage, ack); err != nil {
		client.close()
		h.mu.Lock()
		if cur, exists := h.peers[pub]; exists && cur.wsClient == client {
			cur.wsClient = nil
		}
		h.mu.Unlock()
		return
	}

	// Writer goroutine: exits cleanly on stopCh or write error (closing conn to unblock reader).
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-client.stopCh:
				return
			case pkt := <-client.sendCh:
				_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if err := conn.WriteMessage(websocket.BinaryMessage, pkt); err != nil {
					client.close()
					return
				}
			}
		}
	}()

	// Reader loop with 45s read deadline (clients send keepalives every 10s) to reap half-open sockets.
	const wsReadTimeout = 45 * time.Second
	for {
		_ = conn.SetReadDeadline(time.Now().Add(wsReadTimeout))
		mt, frame, err := conn.ReadMessage()
		if err != nil {
			break
		}
		if mt != websocket.BinaryMessage || len(frame) < protocol.FrameHeaderSize || !protocol.IsPeerGateFrame(frame) {
			continue
		}
		switch frame[2] {
		case protocol.TypeRelayKeepalive:
			selfBinding.wsSeenUnix.Store(time.Now().UnixNano())
			cp := append([]byte(nil), frame...)
			_ = client.trySend(cp)
		case protocol.TypeRelayData:
			if len(frame) <= protocol.RelayDataHeader {
				h.droppedPackets.Add(1)
				continue
			}
			selfBinding.wsSeenUnix.Store(time.Now().UnixNano())
			if !selfBinding.preferWS.Load() {
				selfBinding.preferWS.Store(true)
			}
			var dstPub [32]byte
			copy(dstPub[:], frame[4:36])
			h.forwardFrame(pub, dstPub, frame)
		}
	}

	client.close()
	<-done

	h.mu.Lock()
	if cur, exists := h.peers[pub]; exists && cur.wsClient == client {
		cur.wsClient = nil
	}
	h.mu.Unlock()
}

func (h *Hub) forwardFrame(srcPub, dstPub [32]byte, frame []byte) {
	cutoff := time.Now().Add(-35 * time.Second).UnixNano()

	h.mu.RLock()
	dst, ok := h.peers[dstPub]
	var udpConn *net.UDPConn
	var dstAddrPort netip.AddrPort
	var dstOOB []byte
	var dstWS *wsClient
	if ok {
		udpConn = h.udpConn
		wsAlive := dst.wsClient != nil && !dst.wsClient.closed.Load()
		udpAlive := dst.udpAddrPort.IsValid() && dst.udpConfirmed.Load() && dst.udpSeenUnix.Load() > cutoff && udpConn != nil
		// Prefer confirmed bidirectional UDP unless peer actively sent data over WSS (avoids asymmetric UDP blackhole).
		if udpAlive && (!dst.preferWS.Load() || !wsAlive) {
			dstAddrPort = dst.udpAddrPort
			dstOOB = dst.udpOOB
		} else if wsAlive {
			dstWS = dst.wsClient
		}
	}
	h.mu.RUnlock()

	if !dstAddrPort.IsValid() && dstWS == nil {
		h.droppedPackets.Add(1)
		return
	}

	// WS ReadMessage already owns frame; stamp authenticated srcPub in-place.
	copy(frame[4:36], srcPub[:])
	payloadLen := uint64(len(frame) - protocol.RelayDataHeader)
	if dstAddrPort.IsValid() {
		if err := writeUDP(udpConn, frame, dstAddrPort, dstOOB); err != nil {
			h.droppedPackets.Add(1)
			return
		}
	} else {
		if !dstWS.trySend(frame) {
			h.droppedPackets.Add(1)
			return
		}
	}
	h.relayedPackets.Add(1)
	h.relayedBytes.Add(payloadLen)
}

// LoadOrCreateSelfSignedCert loads an existing TLS keypair or generates a fresh ECDSA P-256
// self-signed certificate and returns the tls.Certificate plus its uppercase hex SHA-256 fingerprint.
func LoadOrCreateSelfSignedCert(certPath, keyPath string, extraHosts []string) (tls.Certificate, string, error) {
	if certPath != "" && keyPath != "" {
		if _, err1 := os.Stat(certPath); err1 == nil {
			if _, err2 := os.Stat(keyPath); err2 == nil {
				cert, err := tls.LoadX509KeyPair(certPath, keyPath)
				if err == nil {
					fp, fpErr := certSHA256(cert)
					return cert, fp, fpErr
				}
			}
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, "", err
	}

	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "PeerGate Relay",
			Organization: []string{"PeerGate"},
		},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "peergate-relay"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	for _, host := range extraHosts {
		h := strings.TrimSpace(host)
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if certPath != "" && keyPath != "" {
		_ = os.MkdirAll(filepath.Dir(certPath), 0o700)
		_ = os.WriteFile(certPath, certPEM, 0o644)
		_ = os.WriteFile(keyPath, keyPEM, 0o600)
	}

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	fp, err := certSHA256(cert)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return cert, fp, nil
}

func certSHA256(cert tls.Certificate) (string, error) {
	if len(cert.Certificate) == 0 {
		return "", errors.New("empty certificate")
	}
	sum := sha256.Sum256(cert.Certificate[0])
	return strings.ToUpper(hex.EncodeToString(sum[:])), nil
}

// VerifyPinnedCert returns a tls.Config VerifyPeerCertificate hook enforcing exact SHA-256 cert pinning.
func VerifyPinnedCert(expectedSHA256 string) func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	want := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(expectedSHA256), ":", ""))
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("no peer certificate presented")
		}
		sum := sha256.Sum256(rawCerts[0])
		got := strings.ToUpper(hex.EncodeToString(sum[:]))
		if got != want {
			return fmt.Errorf("relay TLS cert fingerprint mismatch: got %s, want %s", got, want)
		}
		return nil
	}
}
