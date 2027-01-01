package transport

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/star5o/peergate/pkg/protocol"
	"golang.org/x/net/http/httpproxy"
	"golang.org/x/net/proxy"
)

// ProxyError represents a non-200 HTTP CONNECT response from an upstream proxy (e.g. 407).
type ProxyError struct {
	StatusCode int
	Status     string
	Message    string
}

func (e *ProxyError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("upstream proxy error: HTTP %s", e.Status)
}

// IsProxyAuthError returns true when an error indicates HTTP 407 Proxy Authentication Required.
func IsProxyAuthError(err error) bool {
	if err == nil {
		return false
	}
	var pe *ProxyError
	if errors.As(err, &pe) && pe.StatusCode == http.StatusProxyAuthRequired {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "407") || strings.Contains(msg, "proxy authentication required")
}

// UpstreamProxy resolves an optional, dynamically refreshable upstream proxy for
// PeerGate control-plane and relay WSS connections.
//
// By default (spec == "" or "off" and filePath == ""), UpstreamProxy is disabled and
// NEVER reads HTTPS_PROXY/HTTP_PROXY/ALL_PROXY, preventing conflicts with local Clash
// or system proxy tools on normal hosts.
type UpstreamProxy struct {
	mu          sync.RWMutex
	mode        string // "off", "env", "url"
	staticURL   *url.URL
	filePath    string
	lastFileCfg *parsedProxyFile
}

type parsedProxyFile struct {
	mode      string // "off", "env", "url", "envmap"
	staticURL *url.URL
	envCfg    httpproxy.Config
	allProxy  string
}

// NewUpstreamProxy creates an UpstreamProxy from an explicit spec ("off", "env", or proxy URL)
// and/or a dynamic file path re-read on every connection attempt.
func NewUpstreamProxy(spec, filePath string) (*UpstreamProxy, error) {
	u := &UpstreamProxy{mode: "off"}
	if err := u.Set(spec, filePath); err != nil {
		return nil, err
	}
	return u, nil
}

// Set updates the upstream proxy specification and/or file path atomically at runtime.
func (u *UpstreamProxy) Set(spec, filePath string) error {
	spec = strings.TrimSpace(spec)
	filePath = strings.TrimSpace(filePath)

	mode := "off"
	var staticURL *url.URL
	if spec != "" {
		switch strings.ToLower(spec) {
		case "off", "none", "direct":
			mode = "off"
		case "env":
			mode = "env"
		default:
			parsed, err := parseProxyURL(spec)
			if err != nil {
				return fmt.Errorf("invalid upstream proxy %q: %w", RedactProxyURL(spec), err)
			}
			mode = "url"
			staticURL = parsed
		}
	}

	var initialFileCfg *parsedProxyFile
	if filePath != "" {
		if data, err := os.ReadFile(filePath); err == nil {
			if cfg, perr := parseProxyFileContent(string(data)); perr == nil {
				initialFileCfg = cfg
			}
		}
	}

	u.mu.Lock()
	u.mode = mode
	u.staticURL = staticURL
	if filePath != u.filePath {
		u.lastFileCfg = nil
	}
	u.filePath = filePath
	if filePath == "" {
		u.lastFileCfg = nil
	} else if initialFileCfg != nil {
		u.lastFileCfg = initialFileCfg
	}
	u.mu.Unlock()
	return nil
}

// Configured reports whether any upstream proxy source (env, explicit URL, or proxy file) is active.
func (u *UpstreamProxy) Configured() bool {
	if u == nil {
		return false
	}
	u.mu.RLock()
	defer u.mu.RUnlock()
	return u.mode != "off" || u.filePath != ""
}

// Summary returns a credential-redacted human-readable description for status output and logs.
func (u *UpstreamProxy) Summary() string {
	if u == nil {
		return ""
	}
	u.mu.RLock()
	mode := u.mode
	staticURL := u.staticURL
	filePath := u.filePath
	u.mu.RUnlock()

	if filePath != "" {
		sample, _ := u.Resolve(&url.URL{Scheme: "https", Host: "example.com"})
		if sample != nil {
			return fmt.Sprintf("file:%s (%s)", filePath, RedactProxyURL(sample.String()))
		}
		return fmt.Sprintf("file:%s (direct/pending)", filePath)
	}
	switch mode {
	case "env":
		sample, _ := resolveFromEnv(&url.URL{Scheme: "https", Host: "example.com"})
		if sample != nil {
			return fmt.Sprintf("env (%s)", RedactProxyURL(sample.String()))
		}
		return "env (none set)"
	case "url":
		if staticURL != nil {
			return RedactProxyURL(staticURL.String())
		}
	}
	return ""
}

// Resolve returns the upstream proxy URL to use for targetURL, or (nil, nil) for direct connection.
// For "env" and proxy-file modes, credentials are re-read fresh on every call so rotated tokens
// take effect immediately on the next reconnect.
func (u *UpstreamProxy) Resolve(targetURL *url.URL) (*url.URL, error) {
	if u == nil {
		return nil, nil
	}
	u.mu.RLock()
	mode := u.mode
	staticURL := u.staticURL
	filePath := u.filePath
	lastFileCfg := u.lastFileCfg
	u.mu.RUnlock()

	if filePath != "" {
		cfg := lastFileCfg
		if data, err := os.ReadFile(filePath); err == nil {
			if parsed, perr := parseProxyFileContent(string(data)); perr == nil {
				cfg = parsed
				u.mu.Lock()
				if u.filePath == filePath {
					u.lastFileCfg = parsed
				}
				u.mu.Unlock()
			}
		}
		if cfg != nil {
			pURL, err := cfg.resolve(targetURL)
			if err != nil || pURL != nil {
				return pURL, err
			}
			// If the proxy file explicitly set "off", respect it.
			if cfg.mode == "off" {
				return nil, nil
			}
		}
	}

	switch mode {
	case "env":
		return resolveFromEnv(targetURL)
	case "url":
		if staticURL != nil {
			cp := *staticURL
			if staticURL.User != nil {
				usr := *staticURL.User
				cp.User = &usr
			}
			return &cp, nil
		}
	}
	return nil, nil
}

// HTTPProxyFunc returns a standard net/http Transport.Proxy callback backed by Resolve.
func (u *UpstreamProxy) HTTPProxyFunc() func(*http.Request) (*url.URL, error) {
	if u == nil {
		return nil
	}
	return func(req *http.Request) (*url.URL, error) {
		if req == nil || req.URL == nil {
			return nil, nil
		}
		return u.Resolve(req.URL)
	}
}

// WebsocketNetDialContext wraps a base TCP dialer for gorilla/websocket.Dialer.NetDialContext.
// When an upstream proxy applies for wsURL, it opens a fresh CONNECT/SOCKS5 tunnel to the proxy
// (sending the raw remote hostname so DNS resolves on the proxy, bypassing container fake-IP DNS).
func (u *UpstreamProxy) WebsocketNetDialContext(
	wsURL string,
	baseDial func(context.Context, string, string) (net.Conn, error),
) func(context.Context, string, string) (net.Conn, error) {
	if baseDial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second}
		baseDial = d.DialContext
	}
	if u == nil {
		return baseDial
	}
	parsedTarget, _ := url.Parse(wsURL)
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		target := parsedTarget
		if target == nil {
			target = &url.URL{Scheme: "https", Host: addr}
		}
		proxyURL, err := u.Resolve(target)
		if err != nil {
			return nil, err
		}
		if proxyURL == nil {
			return baseDial(ctx, network, addr)
		}
		return dialViaProxy(ctx, proxyURL, baseDial, network, addr)
	}
}

func dialViaProxy(
	ctx context.Context,
	proxyURL *url.URL,
	baseDial func(context.Context, string, string) (net.Conn, error),
	network, targetAddr string,
) (net.Conn, error) {
	switch strings.ToLower(proxyURL.Scheme) {
	case "http", "https":
		return dialHTTPConnect(ctx, proxyURL, baseDial, targetAddr)
	case "socks5", "socks5h":
		return dialSOCKS5(ctx, proxyURL, baseDial, network, targetAddr)
	default:
		return nil, fmt.Errorf("unsupported upstream proxy scheme %q", proxyURL.Scheme)
	}
}

func dialHTTPConnect(
	ctx context.Context,
	proxyURL *url.URL,
	baseDial func(context.Context, string, string) (net.Conn, error),
	targetAddr string,
) (net.Conn, error) {
	proxyAddr := hostWithDefaultPort(proxyURL)
	conn, err := baseDial(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("dial upstream proxy %s: %w", RedactProxyURL(proxyURL.String()), err)
	}

	if strings.EqualFold(proxyURL.Scheme, "https") {
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName: proxyURL.Hostname(),
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("TLS handshake with upstream proxy %s: %w", RedactProxyURL(proxyURL.String()), err)
		}
		conn = tlsConn
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}

	// Ensure context cancellation aborts a stuck proxy CONNECT read promptly,
	// and stop+join the watcher goroutine before returning the live connection.
	done := make(chan struct{})
	watchDone := make(chan struct{})
	var closeOnCancel atomic.Bool
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			closeOnCancel.Store(true)
			_ = conn.Close()
		case <-done:
		}
	}()
	stopWatch := func() {
		select {
		case <-done:
		default:
			close(done)
		}
		<-watchDone
	}
	defer stopWatch()

	hdr := make(http.Header)
	hdr.Set("User-Agent", "PeerGate/"+protocol.Version)
	if proxyURL.User != nil {
		user := proxyURL.User.Username()
		pass, _ := proxyURL.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		hdr.Set("Proxy-Authorization", "Basic "+cred)
	}
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: targetAddr},
		Host:   targetAddr,
		Header: hdr,
	}
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write CONNECT to upstream proxy: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read CONNECT response from upstream proxy: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, &ProxyError{
			StatusCode: resp.StatusCode,
			Status:     resp.Status,
			Message:    fmt.Sprintf("upstream proxy CONNECT %s failed: HTTP %s", targetAddr, resp.Status),
		}
	}

	stopWatch()
	if closeOnCancel.Load() || ctx.Err() != nil {
		_ = conn.Close()
		return nil, ctx.Err()
	}

	// Clear CONNECT handshake deadline; caller (e.g. gorilla/websocket) sets its own deadlines.
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, br: br}, nil
	}
	return conn, nil
}

type contextDialerAdapter struct {
	baseDial func(context.Context, string, string) (net.Conn, error)
}

func (a contextDialerAdapter) Dial(network, addr string) (net.Conn, error) {
	return a.baseDial(context.Background(), network, addr)
}

func (a contextDialerAdapter) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return a.baseDial(ctx, network, addr)
}

func dialSOCKS5(
	ctx context.Context,
	proxyURL *url.URL,
	baseDial func(context.Context, string, string) (net.Conn, error),
	network, targetAddr string,
) (net.Conn, error) {
	var auth *proxy.Auth
	if proxyURL.User != nil {
		pass, _ := proxyURL.User.Password()
		auth = &proxy.Auth{
			User:     proxyURL.User.Username(),
			Password: pass,
		}
	}
	d, err := proxy.SOCKS5("tcp", hostWithDefaultPort(proxyURL), auth, contextDialerAdapter{baseDial: baseDial})
	if err != nil {
		return nil, fmt.Errorf("init SOCKS5 upstream proxy: %w", err)
	}
	if cd, ok := d.(proxy.ContextDialer); ok {
		return cd.DialContext(ctx, network, targetAddr)
	}
	return d.Dial(network, targetAddr)
}

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.br.Read(p)
}

func resolveFromEnv(target *url.URL) (*url.URL, error) {
	norm := normalizeTargetURL(target)
	if norm == nil {
		return nil, nil
	}
	cfg := httpproxy.FromEnvironment()
	if pURL, err := cfg.ProxyFunc()(norm); err != nil || pURL != nil {
		return pURL, err
	}
	allProxy := firstEnv("ALL_PROXY", "all_proxy")
	if allProxy == "" {
		return nil, nil
	}
	allCfg := httpproxy.Config{
		HTTPProxy:  allProxy,
		HTTPSProxy: allProxy,
		NoProxy:    cfg.NoProxy,
	}
	return allCfg.ProxyFunc()(norm)
}

func (f *parsedProxyFile) resolve(target *url.URL) (*url.URL, error) {
	if f == nil {
		return nil, nil
	}
	switch f.mode {
	case "off":
		return nil, nil
	case "env":
		return resolveFromEnv(target)
	case "url":
		if f.staticURL == nil {
			return nil, nil
		}
		cp := *f.staticURL
		if f.staticURL.User != nil {
			usr := *f.staticURL.User
			cp.User = &usr
		}
		return &cp, nil
	case "envmap":
		norm := normalizeTargetURL(target)
		if norm == nil {
			return nil, nil
		}
		if pURL, err := f.envCfg.ProxyFunc()(norm); err != nil || pURL != nil {
			return pURL, err
		}
		if f.allProxy != "" {
			allCfg := httpproxy.Config{
				HTTPProxy:  f.allProxy,
				HTTPSProxy: f.allProxy,
				NoProxy:    f.envCfg.NoProxy,
			}
			return allCfg.ProxyFunc()(norm)
		}
	}
	return nil, nil
}

// parseProxyFileContent parses a proxy file containing either:
//   - a single proxy URL line (e.g. "http://user:pass@proxy:8080") or "off"/"env"
//   - or KEY=VALUE lines (e.g. HTTPS_PROXY=..., ALL_PROXY=..., NO_PROXY=..., optional "export ").
func parseProxyFileContent(content string) (*parsedProxyFile, error) {
	var (
		hasEnvKV  bool
		envCfg    httpproxy.Config
		allProxy  string
		directRaw string
	)
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		line = strings.TrimSpace(line)

		if idx := strings.IndexByte(line, '='); idx > 0 {
			key := strings.TrimSpace(line[:idx])
			val := trimQuotes(strings.TrimSpace(line[idx+1:]))
			switch strings.ToUpper(key) {
			case "HTTPS_PROXY":
				envCfg.HTTPSProxy = val
				hasEnvKV = true
				continue
			case "HTTP_PROXY":
				envCfg.HTTPProxy = val
				hasEnvKV = true
				continue
			case "ALL_PROXY":
				allProxy = val
				hasEnvKV = true
				continue
			case "NO_PROXY":
				envCfg.NoProxy = val
				hasEnvKV = true
				continue
			}
		}
		if directRaw == "" {
			directRaw = trimQuotes(line)
		}
	}

	if hasEnvKV {
		return &parsedProxyFile{
			mode:     "envmap",
			envCfg:   envCfg,
			allProxy: allProxy,
		}, nil
	}
	if directRaw == "" {
		return &parsedProxyFile{mode: "off"}, nil
	}
	switch strings.ToLower(directRaw) {
	case "off", "none", "direct":
		return &parsedProxyFile{mode: "off"}, nil
	case "env":
		return &parsedProxyFile{mode: "env"}, nil
	}
	parsed, err := parseProxyURL(directRaw)
	if err != nil {
		return nil, err
	}
	return &parsedProxyFile{
		mode:      "url",
		staticURL: parsed,
	}, nil
}

func parseProxyURL(raw string) (*url.URL, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, err
	}
	u.Scheme = strings.ToLower(u.Scheme)
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q (expected http, https, socks5, or socks5h)", u.Scheme)
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("proxy URL missing host")
	}
	return u, nil
}

func normalizeTargetURL(target *url.URL) *url.URL {
	if target == nil {
		return nil
	}
	cp := *target
	switch strings.ToLower(cp.Scheme) {
	case "wss":
		cp.Scheme = "https"
	case "ws":
		cp.Scheme = "http"
	case "":
		cp.Scheme = "https"
	}
	return &cp
}

func hostWithDefaultPort(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return net.JoinHostPort(u.Hostname(), "443")
	case "socks5", "socks5h":
		return net.JoinHostPort(u.Hostname(), "1080")
	default:
		return net.JoinHostPort(u.Hostname(), "80")
	}
}

// RedactProxyURL replaces embedded proxy credentials with "***" so passwords are never logged.
func RedactProxyURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return s
	}
	if u.User != nil {
		return fmt.Sprintf("%s://***@%s%s", u.Scheme, u.Host, u.RequestURI())
	}
	return u.String()
}

func trimQuotes(s string) string {
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}
