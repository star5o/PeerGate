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
	pubKey [32]byte
	conn   *websocket.Conn
	sendCh chan []byte
	closed atomic.Bool
}

type peerBinding struct {
	pubKey       [32]byte
	nodeID       string
	udpAddr      *net.UDPAddr
	udpSeen      time.Time
	udpConfirmed bool // true ONLY after 2-way UDP is proven (client sent keepalive/data after receiving AuthOK)
	preferWS     bool // true when peer actively sends data over WSS (prevents asymmetric UDP blackhole)
	wsClient     *wsClient
	wsSeen       time.Time
}

// Hub is a stateless L4 WireGuard packet relay supporting both UDP and WebSocket (WSS)
// with transparent cross-transport bridging (e.g. off-campus UDP <-> campus/dorm WSS).
type Hub struct {
	secret string

	mu         sync.RWMutex
	peers      map[[32]byte]*peerBinding
	udpToPub   map[string][32]byte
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
		secret:   secret,
		peers:    make(map[[32]byte]*peerBinding),
		udpToPub: make(map[string][32]byte),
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
	now := time.Now()
	var active, udpCnt, wsCnt int
	for _, b := range h.peers {
		hasUDP := b.udpAddr != nil && b.udpConfirmed && now.Sub(b.udpSeen) < 2*time.Minute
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

// ServeUDP binds and serves the UDP relay loop until ctx is canceled.
func (h *Hub) ServeUDP(ctx context.Context, listenAddr string) (string, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return "", err
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return "", err
	}
	_ = conn.SetReadBuffer(4 * 1024 * 1024)
	_ = conn.SetWriteBuffer(4 * 1024 * 1024)

	h.mu.Lock()
	h.udpConn = conn
	h.mu.Unlock()

	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	go h.udpLoop(conn)
	return conn.LocalAddr().String(), nil
}

func (h *Hub) udpLoop(conn *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < protocol.FrameHeaderSize || !protocol.IsPeerGateFrame(buf[:n]) {
			h.droppedPackets.Add(1)
			continue
		}
		pktType := buf[2]
		switch pktType {
		case protocol.TypeRelayAuth:
			h.handleUDPAuth(conn, addr, buf[protocol.FrameHeaderSize:n])
		case protocol.TypeRelayKeepalive:
			h.touchUDP(addr)
			_, _ = conn.WriteToUDP(buf[:n], addr)
		case protocol.TypeRelayData:
			if n <= protocol.RelayDataHeader {
				h.droppedPackets.Add(1)
				continue
			}
			h.handleUDPData(addr, buf[:n])
		default:
			h.droppedPackets.Add(1)
		}
	}
}

func (h *Hub) handleUDPAuth(conn *net.UDPConn, addr *net.UDPAddr, payload []byte) {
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

	h.mu.Lock()
	b, ok := h.peers[pub]
	if !ok {
		b = &peerBinding{pubKey: pub}
		h.peers[pub] = b
	}
	if b.udpAddr != nil && b.udpAddr.String() != addr.String() {
		delete(h.udpToPub, b.udpAddr.String())
	}
	b.nodeID = ticket.NodeID
	addrCopy := *addr
	if b.udpAddr == nil || b.udpAddr.String() != addrCopy.String() {
		b.udpConfirmed = false
	}
	b.udpAddr = &addrCopy
	b.udpSeen = time.Now()
	h.udpToPub[addr.String()] = pub
	h.mu.Unlock()

	resp := make([]byte, protocol.FrameHeaderSize+2)
	resp[0], resp[1], resp[2], resp[3] = protocol.FrameMagic0, protocol.FrameMagic1, protocol.TypeRelayAuthOK, 0
	copy(resp[4:], []byte("ok"))
	_, _ = conn.WriteToUDP(resp, addr)
}

func (h *Hub) touchUDP(addr *net.UDPAddr) {
	h.mu.Lock()
	if pub, ok := h.udpToPub[addr.String()]; ok {
		if b, exists := h.peers[pub]; exists {
			b.udpSeen = time.Now()
			b.udpConfirmed = true
			b.preferWS = false
		}
	}
	h.mu.Unlock()
}

func (h *Hub) handleUDPData(addr *net.UDPAddr, frame []byte) {
	h.mu.Lock()
	srcPub, ok := h.udpToPub[addr.String()]
	if ok {
		if b, exists := h.peers[srcPub]; exists {
			b.udpSeen = time.Now()
			b.udpConfirmed = true
			b.preferWS = false
		}
	}
	h.mu.Unlock()
	if !ok {
		h.droppedPackets.Add(1)
		return
	}
	var dstPub [32]byte
	copy(dstPub[:], frame[4:36])
	h.forwardFrame(srcPub, dstPub, frame[36:])
}

// ServeWS handles a WebSocket relay connection (/ws/relay).
func (h *Hub) ServeWS(w http.ResponseWriter, r *http.Request) {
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
	_ = conn.SetReadDeadline(time.Time{})

	client := &wsClient{
		pubKey: pub,
		conn:   conn,
		sendCh: make(chan []byte, 512),
	}

	h.mu.Lock()
	b, ok := h.peers[pub]
	if !ok {
		b = &peerBinding{pubKey: pub}
		h.peers[pub] = b
	}
	oldWS := b.wsClient
	b.nodeID = ticket.NodeID
	b.wsClient = client
	b.wsSeen = time.Now()
	h.mu.Unlock()

	if oldWS != nil && oldWS != client {
		oldWS.close()
	}

	// Send AuthOK frame.
	ack := []byte{protocol.FrameMagic0, protocol.FrameMagic1, protocol.TypeRelayAuthOK, 0, 'o', 'k'}
	_ = conn.WriteMessage(websocket.BinaryMessage, ack)

	// Writer goroutine.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for pkt := range client.sendCh {
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := conn.WriteMessage(websocket.BinaryMessage, pkt); err != nil {
				return
			}
		}
	}()

	// Reader loop.
	for {
		mt, frame, err := conn.ReadMessage()
		if err != nil {
			break
		}
		if mt != websocket.BinaryMessage || len(frame) < protocol.FrameHeaderSize || !protocol.IsPeerGateFrame(frame) {
			continue
		}
		switch frame[2] {
		case protocol.TypeRelayKeepalive:
			cp := append([]byte(nil), frame...)
			select {
			case client.sendCh <- cp:
			default:
			}
		case protocol.TypeRelayData:
			if len(frame) <= protocol.RelayDataHeader {
				h.droppedPackets.Add(1)
				continue
			}
			h.mu.Lock()
			if b, exists := h.peers[pub]; exists {
				b.wsSeen = time.Now()
				b.preferWS = true
			}
			h.mu.Unlock()
			var dstPub [32]byte
			copy(dstPub[:], frame[4:36])
			h.forwardFrame(pub, dstPub, frame[36:])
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

func (c *wsClient) close() {
	if c.closed.CompareAndSwap(false, true) {
		close(c.sendCh)
		_ = c.conn.Close()
	}
}

func (h *Hub) forwardFrame(srcPub, dstPub [32]byte, wgPayload []byte) {
	h.mu.RLock()
	dst, ok := h.peers[dstPub]
	var udpConn *net.UDPConn
	var dstUDP *net.UDPAddr
	var dstWS *wsClient
	if ok {
		udpConn = h.udpConn
		wsAlive := dst.wsClient != nil && !dst.wsClient.closed.Load()
		udpAlive := dst.udpAddr != nil && dst.udpConfirmed && time.Since(dst.udpSeen) < 35*time.Second && udpConn != nil
		// Prefer confirmed bidirectional UDP unless peer actively sent data over WSS (avoids asymmetric UDP blackhole).
		if udpAlive && (!dst.preferWS || !wsAlive) {
			cp := *dst.udpAddr
			dstUDP = &cp
		} else if wsAlive {
			dstWS = dst.wsClient
		}
	}
	h.mu.RUnlock()

	if dstUDP == nil && dstWS == nil {
		h.droppedPackets.Add(1)
		return
	}

	// Build outgoing frame with authenticated srcPub stamped in header[4:36].
	out := protocol.BuildRelayDataFrame(srcPub, wgPayload)
	if dstUDP != nil {
		if _, err := udpConn.WriteToUDP(out, dstUDP); err != nil {
			h.droppedPackets.Add(1)
			return
		}
	} else {
		select {
		case dstWS.sendCh <- out:
		default:
			h.droppedPackets.Add(1)
			return
		}
	}
	h.relayedPackets.Add(1)
	h.relayedBytes.Add(uint64(len(wgPayload)))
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
