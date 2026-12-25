package transport

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/star5o/peergate/internal/relay"
	"github.com/star5o/peergate/pkg/protocol"
)

func TestUpstreamProxyDefaultOffIgnoresEnv(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:7890")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:7890")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:7890")

	up, err := NewUpstreamProxy("off", "")
	if err != nil {
		t.Fatalf("NewUpstreamProxy(off): %v", err)
	}
	if up.Configured() {
		t.Fatalf("expected off mode Configured()=false")
	}
	target, _ := url.Parse("wss://pg.example.com/ws/node")
	got, err := up.Resolve(target)
	if err != nil {
		t.Fatalf("Resolve(off): %v", err)
	}
	if got != nil {
		t.Fatalf("expected nil proxy in off mode (Clash zero-conflict), got %v", got)
	}
}

func TestUpstreamProxyEnvAndAllProxyAndNoProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("https_proxy", "")
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("http_proxy", "")
	t.Setenv("ALL_PROXY", "http://u1:p1@proxy.example.local:8080")
	t.Setenv("NO_PROXY", "192.168.0.0/16,internal.local")

	up, err := NewUpstreamProxy("env", "")
	if err != nil {
		t.Fatalf("NewUpstreamProxy(env): %v", err)
	}
	if !up.Configured() {
		t.Fatalf("expected env mode Configured()=true")
	}

	target, _ := url.Parse("wss://pg.example.com/ws/relay")
	got, err := up.Resolve(target)
	if err != nil || got == nil {
		t.Fatalf("Resolve(ALL_PROXY): got=%v err=%v", got, err)
	}
	if got.Host != "proxy.example.local:8080" {
		t.Fatalf("unexpected proxy host: %s", got.Host)
	}

	// Verify NO_PROXY is honored.
	lanTarget, _ := url.Parse("wss://192.168.10.20:31445/ws/relay")
	gotLAN, err := up.Resolve(lanTarget)
	if err != nil {
		t.Fatalf("Resolve(NO_PROXY): %v", err)
	}
	if gotLAN != nil {
		t.Fatalf("expected NO_PROXY to bypass LAN target, got %v", gotLAN)
	}

	// Verify HTTPS_PROXY overrides ALL_PROXY dynamically on next Resolve call.
	t.Setenv("HTTPS_PROXY", "http://u2:p2@https-proxy.example.local:3128")
	got2, err := up.Resolve(target)
	if err != nil || got2 == nil {
		t.Fatalf("Resolve(HTTPS_PROXY): got=%v err=%v", got2, err)
	}
	if got2.Host != "https-proxy.example.local:3128" {
		t.Fatalf("expected HTTPS_PROXY override, got %s", got2.Host)
	}

	// Verify credentials are always redacted in Summary().
	sum := up.Summary()
	if strings.Contains(sum, "p2") || strings.Contains(sum, "u2") {
		t.Fatalf("Summary leaked credentials: %q", sum)
	}
}

func TestParseProxyFileContentFormats(t *testing.T) {
	cases := []struct {
		name     string
		content  string
		wantHost string
	}{
		{
			name:     "raw url with comments",
			content:  "# rotated proxy\n\nhttp://user:pass@proxy1.local:8080\n",
			wantHost: "proxy1.local:8080",
		},
		{
			name:     "shell export env format",
			content:  "export HTTPS_PROXY=\"http://user:pass@proxy2.local:9000\"\nexport NO_PROXY=127.0.0.1\n",
			wantHost: "proxy2.local:9000",
		},
		{
			name:     "ALL_PROXY fallback in file",
			content:  "ALL_PROXY='http://user:pass@proxy3.local:9001'\n",
			wantHost: "proxy3.local:9001",
		},
		{
			name:     "explicit off",
			content:  "off\n",
			wantHost: "",
		},
	}

	target, _ := url.Parse("wss://pg.example.com/ws/node")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := parseProxyFileContent(tc.content)
			if err != nil {
				t.Fatalf("parseProxyFileContent: %v", err)
			}
			got, err := parsed.resolve(target)
			if err != nil {
				t.Fatalf("resolve: %v", err)
			}
			if tc.wantHost == "" {
				if got != nil {
					t.Fatalf("expected nil proxy, got %v", got)
				}
				return
			}
			if got == nil || got.Host != tc.wantHost {
				t.Fatalf("expected host %q, got %v", tc.wantHost, got)
			}
		})
	}
}

// startMockConnectProxy runs a minimal HTTP CONNECT proxy that enforces Basic Auth and
// allows rotating the required credential dynamically at runtime.
func startMockConnectProxy(t *testing.T, initialCred string) (proxyAddr string, setCred func(string), connectCount *atomic.Int32, closeFn func()) {
	t.Helper()
	var mu sync.RWMutex
	expectedCred := initialCred
	var count atomic.Int32

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock proxy: %v", err)
	}

	go func() {
		for {
			clientConn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Method != http.MethodConnect {
					_, _ = io.WriteString(c, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
					return
				}
				mu.RLock()
				want := expectedCred
				mu.RUnlock()
				wantHdr := "Basic " + base64.StdEncoding.EncodeToString([]byte(want))
				if req.Header.Get("Proxy-Authorization") != wantHdr {
					_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\n\r\n")
					return
				}
				upstream, err := net.DialTimeout("tcp", req.Host, 3*time.Second)
				if err != nil {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
					return
				}
				defer upstream.Close()
				count.Add(1)
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")

				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(upstream, br); done <- struct{}{} }()
				go func() { _, _ = io.Copy(c, upstream); done <- struct{}{} }()
				<-done
			}(clientConn)
		}
	}()

	setCred = func(c string) {
		mu.Lock()
		expectedCred = c
		mu.Unlock()
	}
	return ln.Addr().String(), setCred, &count, func() { _ = ln.Close() }
}

func TestUpstreamProxyConnectAuthRotationAndRelayWSS(t *testing.T) {
	proxyAddr, setCred, connects, closeProxy := startMockConnectProxy(t, "sess1:secret1")
	defer closeProxy()

	// Start a real PeerGate relay hub over HTTPS/WSS (with TLS cert pinning, matching production).
	relaySecret := "test-relay-secret-123"
	hub := relay.NewHub(relaySecret)
	mux := http.NewServeMux()
	mux.HandleFunc("/ws/relay", hub.ServeWS)
	ts := httptest.NewTLSServer(mux)
	defer ts.Close()
	wsURL := "wss" + strings.TrimPrefix(ts.URL, "https") + "/ws/relay"
	certSum := sha256.Sum256(ts.Certificate().Raw)
	certPin := hex.EncodeToString(certSum[:])

	proxyFile := filepath.Join(t.TempDir(), "proxy.txt")
	// Write WRONG (expired) credentials first -> should fail with 407.
	if err := os.WriteFile(proxyFile, []byte("http://olduser:oldpass@"+proxyAddr+"\n"), 0o600); err != nil {
		t.Fatalf("write proxy file: %v", err)
	}

	up, err := NewUpstreamProxy("", proxyFile)
	if err != nil {
		t.Fatalf("NewUpstreamProxy(file): %v", err)
	}

	// Direct websocket dial via UpstreamProxy must fail with 407 on stale credentials.
	dialer := websocket.Dialer{
		HandshakeTimeout: 3 * time.Second,
		NetDialContext:   up.WebsocketNetDialContext(wsURL, nil),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_, _, err = dialer.DialContext(ctx, wsURL, nil)
	cancel()
	if err == nil || !IsProxyAuthError(err) {
		t.Fatalf("expected 407 proxy auth error on stale credentials, got: %v", err)
	}

	// Rotate credentials in the file -> next dial must succeed through the CONNECT proxy + TLS handshake.
	if err := os.WriteFile(proxyFile, []byte("http://sess1:secret1@"+proxyAddr+"\n"), 0o600); err != nil {
		t.Fatalf("rotate proxy file: %v", err)
	}

	// Verify Bind's WSS relay client authenticates through the proxy even with UDP disabled.
	kp, err := protocol.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pub, _ := protocol.DecodePubKey(kp.PublicKey)
	bind := NewBind(pub, Options{
		DirectPort:    0,
		UpstreamProxy: up,
		DisableDirect: true,
		DisableUDP:    true,
	})
	if _, _, err := bind.Open(0); err != nil {
		t.Fatalf("bind.Open: %v", err)
	}
	defer bind.Close()

	tk := protocol.RelayTicket{
		NodeID:    "node-proxy-test",
		PubKey:    kp.PublicKey,
		NetworkID: "net-default",
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}
	tk.Sign(relaySecret)
	bind.ApplyConfig(nil, []protocol.RelayInfo{
		{ID: "relay-fallback", Name: "Fallback", Region: "fallback", Priority: 90, WSSURL: wsURL, CertSHA256: certPin, Enabled: true},
	}, tk)

	deadline := time.Now().Add(4 * time.Second)
	authed := false
	for time.Now().Before(deadline) {
		bind.mu.RLock()
		rc := bind.relays["relay-fallback"]
		if rc != nil {
			rc.mu.RLock()
			authed = rc.wsAuthed
			rc.mu.RUnlock()
		}
		bind.mu.RUnlock()
		if authed {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !authed {
		t.Fatalf("expected Bind WSS relay to authenticate through HTTP CONNECT proxy")
	}
	if connects.Load() == 0 {
		t.Fatalf("expected WSS relay connection to traverse mock CONNECT proxy")
	}

	// Now rotate proxy server creds + hot-update via Set() + WakeRelays(true) and confirm reconnect!
	beforeConnects := connects.Load()
	setCred("sess2:secret2")
	if err := up.Set("http://sess2:secret2@"+proxyAddr, ""); err != nil {
		t.Fatalf("up.Set: %v", err)
	}
	bind.WakeRelays(true)

	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if connects.Load() > beforeConnects {
			bind.mu.RLock()
			rc := bind.relays["relay-fallback"]
			ok := false
			if rc != nil {
				rc.mu.RLock()
				ok = rc.wsAuthed
				rc.mu.RUnlock()
			}
			bind.mu.RUnlock()
			if ok {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("expected Bind WSS relay to reconnect with rotated credentials via WakeRelays")
}
