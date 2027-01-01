package userspace

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	nicID             tcpip.NICID = 1
	DefaultProxyAddr              = "127.0.0.1:1055"
	maxInFlightTCPFwd             = 1024
)

// LocalForwardSpec maps a local loopback TCP listener to a remote PeerGate overlay target.
type LocalForwardSpec struct {
	ListenAddr string
	TargetAddr string
}

// Config controls the userspace gVisor netstack TUN device and its proxies/forwarders.
type Config struct {
	MTU             int
	LocalIP         netip.Addr        // Optional initial overlay IP; can also be updated later via SetLocalIP.
	ProxyAddr       string            // Combined SOCKS5 + HTTP CONNECT proxy address (e.g. 127.0.0.1:1055; "off" disables).
	AutoInboundTCP  bool              // Automatically forward inbound overlay TCP :<port> to 127.0.0.1:<port>.
	InboundForwards map[uint16]string // Optional explicit overlay port -> local target overrides (e.g. 22 -> 127.0.0.1:2222).
	LocalForwards   []LocalForwardSpec
	ResolveHost     func(host string) (netip.Addr, bool) // Optional PeerGate *.pg hostname resolver.
	Logf            func(format string, args ...any)
}

// Stack implements a rootless, NET_ADMIN-free WireGuard tun.Device backed by gVisor netstack,
// with transparent inbound TCP forwarding to localhost and outbound SOCKS5/HTTP/port-forward proxies.
type Stack struct {
	cfg Config

	ep             *channel.Endpoint
	stack          *stack.Stack
	notifyHandle   *channel.NotificationHandle
	events         chan tun.Event
	incomingPacket chan *buffer.View
	mtu            int

	mu          sync.RWMutex
	localIP     netip.Addr
	closed      bool
	listeners   []net.Listener
	proxyListen string

	closeOnce sync.Once
	ctx       context.Context
	cancel    context.CancelFunc
}

// New creates and starts a userspace netstack TUN device (plus optional proxy and local forwards).
func New(cfg Config) (*Stack, error) {
	if cfg.MTU <= 0 {
		cfg.MTU = 1380
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.InboundForwards == nil {
		cfg.InboundForwards = map[uint16]string{}
	}

	opts := stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
		HandleLocal: true,
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &Stack{
		cfg:            cfg,
		ep:             channel.New(1024, uint32(cfg.MTU), ""),
		stack:          stack.New(opts),
		events:         make(chan tun.Event, 8),
		incomingPacket: make(chan *buffer.View, 256),
		mtu:            cfg.MTU,
		ctx:            ctx,
		cancel:         cancel,
	}

	sack := tcpip.TCPSACKEnabled(true)
	if err := s.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		cancel()
		return nil, fmt.Errorf("enable TCP SACK: %v", err)
	}
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	_ = s.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &moderate)

	s.notifyHandle = s.ep.AddNotify(s)
	if err := s.stack.CreateNIC(nicID, s.ep); err != nil {
		cancel()
		return nil, fmt.Errorf("create netstack NIC: %v", err)
	}

	// Register transparent inbound TCP forwarder so peers can connect directly to this node's
	// overlay IP without needing NET_ADMIN or root.
	tcpFwd := tcp.NewForwarder(s.stack, 0, maxInFlightTCPFwd, s.handleInboundTCP)
	s.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	if cfg.LocalIP.IsValid() {
		if err := s.SetLocalIP(cfg.LocalIP); err != nil {
			_ = s.Close()
			return nil, err
		}
	}

	// Start combined SOCKS5 + HTTP CONNECT outbound proxy if configured.
	proxyAddr := strings.TrimSpace(cfg.ProxyAddr)
	if proxyAddr != "" && !strings.EqualFold(proxyAddr, "off") && !strings.EqualFold(proxyAddr, "none") {
		ln, err := net.Listen("tcp", proxyAddr)
		if err != nil {
			_ = s.Close()
			return nil, fmt.Errorf("listen userspace proxy %s: %w", proxyAddr, err)
		}
		s.listeners = append(s.listeners, ln)
		s.proxyListen = ln.Addr().String()
		go s.serveProxy(ln)
	}

	// Start optional static local port forwards (local loopback -> overlay peer).
	for _, lf := range cfg.LocalForwards {
		ln, err := net.Listen("tcp", lf.ListenAddr)
		if err != nil {
			_ = s.Close()
			return nil, fmt.Errorf("listen local-forward %s: %w", lf.ListenAddr, err)
		}
		s.listeners = append(s.listeners, ln)
		go s.serveLocalForward(ln, lf.TargetAddr)
	}

	s.events <- tun.EventUp
	return s, nil
}

// SetLocalIP updates the overlay IPv4/IPv6 address assigned to the userspace stack.
// Safe to call dynamically whenever the control plane pushes a bundle.
func (s *Stack) SetLocalIP(ip netip.Addr) error {
	if !ip.IsValid() {
		return nil
	}
	ip = ip.Unmap()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return os.ErrClosed
	}
	if s.localIP == ip {
		return nil
	}
	if s.localIP.IsValid() {
		_ = s.stack.RemoveAddress(nicID, tcpip.AddrFromSlice(s.localIP.AsSlice()))
	}

	protoNum := ipv4.ProtocolNumber
	defaultRoute := tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nicID}
	if ip.Is6() {
		protoNum = ipv6.ProtocolNumber
		defaultRoute = tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: nicID}
	}
	protoAddr := tcpip.ProtocolAddress{
		Protocol:          protoNum,
		AddressWithPrefix: tcpip.AddrFromSlice(ip.AsSlice()).WithPrefix(),
	}
	if err := s.stack.AddProtocolAddress(nicID, protoAddr, stack.AddressProperties{}); err != nil {
		return fmt.Errorf("netstack add address %s: %v", ip, err)
	}
	s.stack.SetRouteTable([]tcpip.Route{defaultRoute})
	s.localIP = ip
	return nil
}

// ProxyAddr returns the actual listening address of the outbound SOCKS5/HTTP proxy, if enabled.
func (s *Stack) ProxyAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.proxyListen
}

// InboundForwardSummary returns human-readable inbound forwarding rules for status display.
func (s *Stack) InboundForwardSummary() []string {
	var out []string
	if len(s.cfg.InboundForwards) > 0 {
		ports := make([]int, 0, len(s.cfg.InboundForwards))
		for p := range s.cfg.InboundForwards {
			ports = append(ports, int(p))
		}
		sort.Ints(ports)
		for _, p := range ports {
			out = append(out, fmt.Sprintf("%d->%s", p, s.cfg.InboundForwards[uint16(p)]))
		}
	}
	if s.cfg.AutoInboundTCP {
		out = append(out, "auto->127.0.0.1:<port>")
	}
	return out
}

// LocalForwardSummary returns human-readable outbound local-forward rules for status display.
func (s *Stack) LocalForwardSummary() []string {
	out := make([]string, 0, len(s.cfg.LocalForwards))
	for _, lf := range s.cfg.LocalForwards {
		out = append(out, lf.ListenAddr+"->"+lf.TargetAddr)
	}
	return out
}

// --- tun.Device implementation ---

func (s *Stack) File() *os.File          { return nil }
func (s *Stack) Name() (string, error)   { return "userspace", nil }
func (s *Stack) MTU() (int, error)       { return s.mtu, nil }
func (s *Stack) BatchSize() int          { return 1 }
func (s *Stack) Events() <-chan tun.Event { return s.events }

func (s *Stack) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-s.ctx.Done():
		return 0, os.ErrClosed
	case view := <-s.incomingPacket:
		if view == nil {
			return 0, os.ErrClosed
		}
		defer view.Release()
		n, err := view.Read(bufs[0][offset:])
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		sizes[0] = n
		return 1, nil
	}
}

func (s *Stack) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		packet := b[offset:]
		if len(packet) == 0 {
			continue
		}
		pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(packet),
		})
		switch packet[0] >> 4 {
		case 4:
			s.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
			pkb.DecRef()
		case 6:
			s.ep.InjectInbound(header.IPv6ProtocolNumber, pkb)
			pkb.DecRef()
		default:
			pkb.DecRef()
			return 0, syscall.EAFNOSUPPORT
		}
	}
	return len(bufs), nil
}

// WriteNotify is invoked by gVisor's channel.Endpoint when the stack emits an outbound IP packet.
func (s *Stack) WriteNotify() {
	for {
		pkt := s.ep.Read()
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		pkt.DecRef()

		select {
		case <-s.ctx.Done():
			view.Release()
			return
		case s.incomingPacket <- view:
		}
	}
}

// Close shuts down the userspace stack, proxy listeners, and TUN channels cleanly.
func (s *Stack) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		listeners := append([]net.Listener(nil), s.listeners...)
		s.listeners = nil
		s.mu.Unlock()

		s.cancel()
		for _, ln := range listeners {
			_ = ln.Close()
		}
		s.ep.RemoveNotify(s.notifyHandle)
		s.stack.RemoveNIC(nicID)
		s.stack.Close()
		s.ep.Close()
		close(s.events)
		// Drain any buffered views without closing incomingPacket (avoids send-on-closed race with WriteNotify).
		for {
			select {
			case v := <-s.incomingPacket:
				if v != nil {
					v.Release()
				}
			default:
				return
			}
		}
	})
	return nil
}

// --- Inbound TCP forwarding ---

func (s *Stack) handleInboundTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	dstPort := id.LocalPort

	target, ok := s.cfg.InboundForwards[dstPort]
	if !ok {
		if !s.cfg.AutoInboundTCP {
			r.Complete(true)
			return
		}
		target = net.JoinHostPort("127.0.0.1", strconv.Itoa(int(dstPort)))
	}

	// Dial local service before completing the remote TCP handshake so closed ports receive
	// an immediate RST just like a real OS kernel.
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	localConn, err := dialer.DialContext(s.ctx, "tcp", target)
	if err != nil {
		r.Complete(true)
		return
	}

	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		_ = localConn.Close()
		r.Complete(true)
		return
	}
	r.Complete(false)

	ep.SocketOptions().SetKeepAlive(true)
	remoteConn := gonet.NewTCPConn(&wq, ep)
	go proxyBidirectional(remoteConn, localConn)
}

// --- Outbound dialing through userspace stack ---

// DialContext opens a TCP or UDP connection through the WireGuard userspace stack.
// PeerGate hostnames (such as "server.pg") are resolved in-memory before dialing.
func (s *Stack) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}

	ip, err := s.resolveAddress(ctx, host)
	if err != nil {
		return nil, err
	}
	ip = ip.Unmap()

	protoNum := ipv4.ProtocolNumber
	if ip.Is6() {
		protoNum = ipv6.ProtocolNumber
	}
	fullAddr := tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFromSlice(ip.AsSlice()),
		Port: uint16(port),
	}

	switch strings.ToLower(network) {
	case "tcp", "tcp4", "tcp6":
		return gonet.DialContextTCP(ctx, s.stack, fullAddr, protoNum)
	case "udp", "udp4", "udp6":
		return gonet.DialUDP(s.stack, nil, &fullAddr, protoNum)
	default:
		return nil, fmt.Errorf("unsupported userspace dial network %q", network)
	}
}

func (s *Stack) resolveAddress(ctx context.Context, host string) (netip.Addr, error) {
	host = strings.TrimSpace(strings.TrimSuffix(host, "."))
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip, nil
	}
	if s.cfg.ResolveHost != nil {
		if ip, ok := s.cfg.ResolveHost(host); ok && ip.IsValid() {
			return ip, nil
		}
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		if err == nil {
			err = fmt.Errorf("no IPv4 address for %q", host)
		}
		return netip.Addr{}, err
	}
	return ips[0], nil
}

// --- Parsing helpers ---

// ParseInboundForwards parses comma-separated inbound port mappings like "22=127.0.0.1:2222,8080=8000".
func ParseInboundForwards(spec string) (map[uint16]string, error) {
	out := map[uint16]string{}
	for _, raw := range strings.Split(spec, ",") {
		part := strings.TrimSpace(raw)
		if part == "" {
			continue
		}
		left, right, ok := strings.Cut(part, "=")
		if !ok {
			return nil, fmt.Errorf("invalid forward %q (expected <port>=<host:port> or <port>=<local_port>)", part)
		}
		p, err := strconv.Atoi(strings.TrimSpace(left))
		if err != nil || p <= 0 || p > 65535 {
			return nil, fmt.Errorf("invalid overlay port %q in %q", left, part)
		}
		target := strings.TrimSpace(right)
		if target == "" {
			return nil, fmt.Errorf("empty target in %q", part)
		}
		if lp, err := strconv.Atoi(target); err == nil && lp > 0 && lp <= 65535 {
			target = net.JoinHostPort("127.0.0.1", strconv.Itoa(lp))
		} else if _, _, err := net.SplitHostPort(target); err != nil {
			return nil, fmt.Errorf("invalid forward target %q: %w", target, err)
		}
		out[uint16(p)] = target
	}
	return out, nil
}

// ParseLocalForwards parses comma-separated outbound port forwards like "127.0.0.1:2214=10.8.0.14:22".
func ParseLocalForwards(spec string) ([]LocalForwardSpec, error) {
	var out []LocalForwardSpec
	for _, raw := range strings.Split(spec, ",") {
		part := strings.TrimSpace(raw)
		if part == "" {
			continue
		}
		left, right, ok := strings.Cut(part, "=")
		if !ok {
			return nil, fmt.Errorf("invalid local-forward %q (expected <local_addr:port>=<peer_ip_or_host:port>)", part)
		}
		listenAddr := strings.TrimSpace(left)
		targetAddr := strings.TrimSpace(right)
		if lp, err := strconv.Atoi(listenAddr); err == nil && lp > 0 && lp <= 65535 {
			listenAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(lp))
		}
		if _, _, err := net.SplitHostPort(listenAddr); err != nil {
			return nil, fmt.Errorf("invalid local listen address %q: %w", listenAddr, err)
		}
		if _, _, err := net.SplitHostPort(targetAddr); err != nil {
			return nil, fmt.Errorf("invalid remote target %q: %w", targetAddr, err)
		}
		out = append(out, LocalForwardSpec{
			ListenAddr: listenAddr,
			TargetAddr: targetAddr,
		})
	}
	return out, nil
}

func proxyBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		if err != nil {
			_ = dst.Close()
			_ = src.Close()
			return
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			if cerr := cw.CloseWrite(); cerr != nil {
				_ = dst.SetDeadline(time.Now().Add(5 * time.Second))
			}
		} else {
			_ = dst.SetDeadline(time.Now().Add(5 * time.Second))
		}
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}
