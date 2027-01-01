package engine

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/star5o/peergate/internal/relay"
	"github.com/star5o/peergate/pkg/protocol"
)

// jumpRelayRunner manages an optional embedded stateless L4 relay hub inside a regular client node.
// It uses a per-node HMAC secret issued by the Control Plane (never the global relay secret)
// and automatically picks non-conflicting UDP/WSS ports when defaults are occupied.
type jumpRelayRunner struct {
	mu         sync.Mutex
	enabled    bool
	active     bool
	secret     string
	wantUDP    int
	wantWSS    int
	udpPort    int
	wssPort    int
	certSHA256 string
	lastErr    string

	hub     *relay.Hub
	cancel  context.CancelFunc
	httpSrv *http.Server
	logf    func(string, ...any)
}

func newJumpRelayRunner(logf func(string, ...any)) *jumpRelayRunner {
	return &jumpRelayRunner{logf: logf}
}

func (j *jumpRelayRunner) reconcile(cfg *protocol.JumpRelayConfig, statePath, overlayCIDR string) {
	j.mu.Lock()
	defer j.mu.Unlock()

	if cfg == nil || !cfg.Enabled || strings.TrimSpace(cfg.Secret) == "" {
		j.stopLocked()
		j.enabled = false
		j.lastErr = ""
		return
	}

	wantUDP := cfg.UDPPort
	if wantUDP <= 0 {
		wantUDP = protocol.DefaultLANRelayPort
	}
	wantWSS := cfg.WSSPort
	if wantWSS <= 0 {
		wantWSS = protocol.DefaultRelayWSSPort + 1 // 31444
	}

	if j.active && j.secret == cfg.Secret && j.wantUDP == wantUDP && j.wantWSS == wantWSS {
		j.enabled = true
		return
	}

	j.stopLocked()
	j.enabled = true
	j.secret = cfg.Secret
	j.wantUDP = wantUDP
	j.wantWSS = wantWSS
	j.lastErr = ""

	certPath, keyPath := "", ""
	if statePath != "" && statePath != ":memory:" {
		dir := filepath.Dir(statePath)
		certPath = filepath.Join(dir, "jump-relay-cert.pem")
		keyPath = filepath.Join(dir, "jump-relay-key.pem")
	}

	// Collect current LAN IPs as certificate SANs for clean TLS metadata (still pinned by SHA-256).
	var extraHosts []string
	for _, ep := range discoverDirectEndpoints(1, overlayCIDR) {
		if h, _, err := net.SplitHostPort(ep); err == nil && h != "" {
			extraHosts = append(extraHosts, h)
		}
	}

	tlsCert, certFP, err := relay.LoadOrCreateSelfSignedCert(certPath, keyPath, extraHosts)
	if err != nil {
		j.lastErr = "tls cert: " + err.Error()
		return
	}

	hub := relay.NewHub(cfg.Secret)
	hub.SetCertFingerprint(certFP)

	ctx, cancel := context.WithCancel(context.Background())

	// Bind UDP relay port (try requested port, +1, then ephemeral :0 so standalone relays never clash).
	var boundUDP string
	for _, p := range []int{wantUDP, wantUDP + 1, 0} {
		addr, uerr := hub.ServeUDP(ctx, fmt.Sprintf(":%d", p))
		if uerr == nil {
			boundUDP = addr
			break
		}
		err = uerr
	}
	if boundUDP == "" {
		cancel()
		j.lastErr = "udp listen: " + err.Error()
		return
	}
	udpPort := 0
	if ua, uerr := net.ResolveUDPAddr("udp", boundUDP); uerr == nil {
		udpPort = ua.Port
	}

	// Bind WSS relay port (try requested port, +1, then ephemeral :0).
	var ln net.Listener
	for _, p := range []int{wantWSS, wantWSS + 1, 0} {
		l, lerr := net.Listen("tcp", fmt.Sprintf(":%d", p))
		if lerr == nil {
			ln = l
			break
		}
		err = lerr
	}
	if ln == nil {
		cancel()
		j.lastErr = "wss listen: " + err.Error()
		return
	}
	wssPort := 0
	if ta, ok := ln.Addr().(*net.TCPAddr); ok {
		wssPort = ta.Port
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/ws/relay", hub.ServeWS)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(hub.Stats())
	})

	tlsLn := tls.NewListener(ln, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{tlsCert},
	})
	httpSrv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		_ = httpSrv.Serve(tlsLn)
	}()

	j.hub = hub
	j.cancel = cancel
	j.httpSrv = httpSrv
	j.udpPort = udpPort
	j.wssPort = wssPort
	j.certSHA256 = certFP
	j.active = true
	if j.logf != nil {
		j.logf("PeerGate embedded jump-relay active (UDP :%d, WSS :%d, fp=%s...)", udpPort, wssPort, certFP[:12])
	}
}

func (j *jumpRelayRunner) stop() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.stopLocked()
}

func (j *jumpRelayRunner) stopLocked() {
	if j.cancel != nil {
		j.cancel()
		j.cancel = nil
	}
	// Explicitly close the relay hub to terminate all hijacked WSS client connections
	// (http.Server.Shutdown does not close upgraded WebSocket connections).
	if j.hub != nil {
		j.hub.Close()
		j.hub = nil
	}
	if j.httpSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = j.httpSrv.Shutdown(ctx)
		cancel()
		j.httpSrv = nil
	}
	j.active = false
	j.udpPort = 0
	j.wssPort = 0
	j.secret = ""
}

func (j *jumpRelayRunner) status() *protocol.JumpRelayStatus {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.enabled && !j.active && j.lastErr == "" {
		return nil
	}
	st := &protocol.JumpRelayStatus{
		Enabled:    j.enabled,
		Active:     j.active,
		UDPPort:    j.udpPort,
		WSSPort:    j.wssPort,
		CertSHA256: j.certSHA256,
		Error:      j.lastErr,
	}
	if j.hub != nil {
		hs := j.hub.Stats()
		st.ActivePeers = hs.ActivePeers
		st.RelayedBytes = hs.RelayedBytes
	}
	return st
}
