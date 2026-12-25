package userspace

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

// bridgeStacks wires two userspace TUN devices back-to-back in memory (simulating a WireGuard tunnel).
func bridgeStacks(t *testing.T, a, b *Stack) {
	t.Helper()
	pipe := func(src, dst *Stack) {
		buf := make([]byte, 2048)
		sizes := make([]int, 1)
		for {
			n, err := src.Read([][]byte{buf}, sizes, 0)
			if err != nil || n == 0 {
				return
			}
			pkt := make([]byte, sizes[0])
			copy(pkt, buf[:sizes[0]])
			if _, err := dst.Write([][]byte{pkt}, 0); err != nil {
				return
			}
		}
	}
	go pipe(a, b)
	go pipe(b, a)
}

func TestUserspaceInboundForwardAndOutboundProxies(t *testing.T) {
	// 1. Start a local TCP echo service simulating an unprivileged daemon inside a container.
	localLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer localLn.Close()
	_, localPortStr, _ := net.SplitHostPort(localLn.Addr().String())
	localPort, _ := strconv.Atoi(localPortStr)

	go func() {
		for {
			c, err := localLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// 2. Start a local HTTP service for testing HTTP proxy + explicit port mapping.
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen http: %v", err)
	}
	defer httpLn.Close()
	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "hello-userspace")
		}),
	}
	go httpSrv.Serve(httpLn)
	defer httpSrv.Close()

	// 3. Create two userspace stacks: Node A (10.8.0.20, client with proxy + local-forward)
	//    and Node B (10.8.0.21, server with auto inbound TCP + explicit 8080 -> httpLn).
	ipA := netip.MustParseAddr("10.8.0.20")
	ipB := netip.MustParseAddr("10.8.0.21")

	stackB, err := New(Config{
		MTU:            1380,
		LocalIP:        ipB,
		AutoInboundTCP: true,
		InboundForwards: map[uint16]string{
			8080: httpLn.Addr().String(),
		},
	})
	if err != nil {
		t.Fatalf("new stackB: %v", err)
	}
	defer stackB.Close()

	stackA, err := New(Config{
		MTU:       1380,
		ProxyAddr: "127.0.0.1:0",
		LocalForwards: []LocalForwardSpec{
			{ListenAddr: "127.0.0.1:0", TargetAddr: "peer-b.pg:" + localPortStr},
		},
		ResolveHost: func(host string) (netip.Addr, bool) {
			if strings.EqualFold(host, "peer-b.pg") {
				return ipB, true
			}
			return netip.Addr{}, false
		},
	})
	if err != nil {
		t.Fatalf("new stackA: %v", err)
	}
	defer stackA.Close()

	// Dynamically assign IP to stackA after startup (verifies SetLocalIP hot-update).
	if err := stackA.SetLocalIP(ipA); err != nil {
		t.Fatalf("SetLocalIP(stackA): %v", err)
	}

	bridgeStacks(t, stackA, stackB)

	// 4. Test direct DialContext from A -> B auto-forwarded TCP echo port.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := stackA.DialContext(ctx, "tcp", net.JoinHostPort(ipB.String(), localPortStr))
	if err != nil {
		t.Fatalf("DialContext auto-inbound: %v", err)
	}
	msg := "ping-over-userspace-tun"
	if _, err := io.WriteString(conn, msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	conn.Close()
	if string(buf) != msg {
		t.Fatalf("echo mismatch: got %q want %q", string(buf), msg)
	}

	// 5. Test SOCKS5 outbound proxy with *.pg domain name resolution.
	socksConn, err := net.DialTimeout("tcp", stackA.ProxyAddr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	defer socksConn.Close()
	_, _ = socksConn.Write([]byte{0x05, 0x01, 0x00})
	greet := make([]byte, 2)
	if _, err := io.ReadFull(socksConn, greet); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
		t.Fatalf("socks5 greeting failed: %v %x", err, greet)
	}
	domain := "peer-b.pg"
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(domain))}
	req = append(req, []byte(domain)...)
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, uint16(localPort))
	req = append(req, portBuf...)
	_, _ = socksConn.Write(req)
	rep := make([]byte, 10)
	if _, err := io.ReadFull(socksConn, rep); err != nil || rep[1] != 0x00 {
		t.Fatalf("socks5 connect failed: err=%v rep=%x", err, rep)
	}
	_, _ = io.WriteString(socksConn, "socks5-ok")
	sbuf := make([]byte, 9)
	if _, err := io.ReadFull(socksConn, sbuf); err != nil || string(sbuf) != "socks5-ok" {
		t.Fatalf("socks5 echo failed: err=%v got=%q", err, string(sbuf))
	}

	// 6. Test HTTP CONNECT proxy on the exact same port targeting explicit inbound map (8080 -> httpLn).
	httpConn, err := net.DialTimeout("tcp", stackA.ProxyAddr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial http connect: %v", err)
	}
	defer httpConn.Close()
	_, _ = io.WriteString(httpConn, "CONNECT peer-b.pg:8080 HTTP/1.1\r\nHost: peer-b.pg:8080\r\n\r\n")
	br := bufio.NewReader(httpConn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("CONNECT failed: err=%v line=%q", err, statusLine)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	_, _ = io.WriteString(httpConn, "GET / HTTP/1.1\r\nHost: peer-b.pg:8080\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("http over CONNECT failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello-userspace" {
		t.Fatalf("http body mismatch: got %q", string(body))
	}
}

func TestParseForwards(t *testing.T) {
	inMap, err := ParseInboundForwards("22=2222, 8080=127.0.0.1:8000")
	if err != nil {
		t.Fatalf("ParseInboundForwards: %v", err)
	}
	if inMap[22] != "127.0.0.1:2222" || inMap[8080] != "127.0.0.1:8000" {
		t.Fatalf("unexpected inbound map: %#v", inMap)
	}

	lfs, err := ParseLocalForwards("2214=10.8.0.14:22, 127.0.0.1:8899=server.pg:8000")
	if err != nil {
		t.Fatalf("ParseLocalForwards: %v", err)
	}
	if len(lfs) != 2 || lfs[0].ListenAddr != "127.0.0.1:2214" || lfs[1].TargetAddr != "server.pg:8000" {
		t.Fatalf("unexpected local forwards: %#v", lfs)
	}
}
