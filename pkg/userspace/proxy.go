package userspace

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// serveProxy accepts connections on a single loopback port and automatically detects
// SOCKS5 (first byte 0x05) or HTTP / HTTP CONNECT proxy requests.
func (s *Stack) serveProxy(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go s.handleProxyConn(conn)
	}
}

func (s *Stack) serveLocalForward(ln net.Listener, targetAddr string) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			dialCtx, cancel := context.WithTimeout(s.ctx, 15*time.Second)
			remote, err := s.DialContext(dialCtx, "tcp", targetAddr)
			cancel()
			if err != nil {
				_ = c.Close()
				return
			}
			proxyBidirectional(c, remote)
		}(conn)
	}
}

func (s *Stack) handleProxyConn(conn net.Conn) {
	br := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	first, err := br.Peek(1)
	if err != nil {
		_ = conn.Close()
		return
	}
	if first[0] == 0x05 {
		s.handleSOCKS5(conn, br)
		return
	}
	s.handleHTTPProxy(conn, br)
}

func (s *Stack) handleSOCKS5(conn net.Conn, br *bufio.Reader) {
	// Greeting: VER(1) NMETHODS(1) METHODS(NMETHODS)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil {
		_ = conn.Close()
		return
	}
	if hdr[0] != 0x05 {
		_ = conn.Close()
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		_ = conn.Close()
		return
	}
	hasNoAuth := false
	for _, m := range methods {
		if m == 0x00 {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		_, _ = conn.Write([]byte{0x05, 0xFF})
		_ = conn.Close()
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		_ = conn.Close()
		return
	}

	// Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(br, reqHdr); err != nil {
		_ = conn.Close()
		return
	}
	if reqHdr[0] != 0x05 {
		_ = conn.Close()
		return
	}
	if reqHdr[1] != 0x01 { // Only CONNECT supported
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		_ = conn.Close()
		return
	}

	var host string
	switch reqHdr[3] {
	case 0x01: // IPv4
		ipBytes := make([]byte, 4)
		if _, err := io.ReadFull(br, ipBytes); err != nil {
			_ = conn.Close()
			return
		}
		host = net.IP(ipBytes).String()
	case 0x03: // Domain name
		lenByte, err := br.ReadByte()
		if err != nil {
			_ = conn.Close()
			return
		}
		domain := make([]byte, int(lenByte))
		if _, err := io.ReadFull(br, domain); err != nil {
			_ = conn.Close()
			return
		}
		host = string(domain)
	case 0x04: // IPv6
		ipBytes := make([]byte, 16)
		if _, err := io.ReadFull(br, ipBytes); err != nil {
			_ = conn.Close()
			return
		}
		host = net.IP(ipBytes).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		_ = conn.Close()
		return
	}

	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(br, portBytes); err != nil {
		_ = conn.Close()
		return
	}
	port := binary.BigEndian.Uint16(portBytes)
	_ = conn.SetReadDeadline(time.Time{})

	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	dialCtx, cancel := context.WithTimeout(s.ctx, 15*time.Second)
	remote, err := s.DialContext(dialCtx, "tcp", target)
	cancel()
	if err != nil {
		replyCode := byte(0x05) // Connection refused
		if errors.Is(err, context.DeadlineExceeded) {
			replyCode = 0x04 // Host unreachable
		}
		_, _ = conn.Write([]byte{0x05, replyCode, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		_ = conn.Close()
		return
	}

	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = remote.Close()
		_ = conn.Close()
		return
	}

	proxyBidirectional(&bufferedConn{Conn: conn, br: br}, remote)
}

func (s *Stack) handleHTTPProxy(conn net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	if strings.EqualFold(req.Method, http.MethodConnect) {
		target := req.Host
		if !strings.Contains(target, ":") {
			target = net.JoinHostPort(target, "443")
		}
		dialCtx, cancel := context.WithTimeout(s.ctx, 15*time.Second)
		remote, err := s.DialContext(dialCtx, "tcp", target)
		cancel()
		if err != nil {
			_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
			_ = conn.Close()
			return
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			_ = remote.Close()
			_ = conn.Close()
			return
		}
		proxyBidirectional(&bufferedConn{Conn: conn, br: br}, remote)
		return
	}

	// Plain HTTP proxy request (e.g. GET http://10.8.0.14:8000/path HTTP/1.1)
	defer conn.Close()
	host := req.URL.Host
	if host == "" {
		host = req.Host
	}
	if host == "" {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}
	if _, _, err := net.SplitHostPort(host); err != nil {
		host = net.JoinHostPort(host, "80")
	}

	dialCtx, cancel := context.WithTimeout(s.ctx, 15*time.Second)
	remote, err := s.DialContext(dialCtx, "tcp", host)
	cancel()
	if err != nil {
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n%v\n", err)
		return
	}
	defer remote.Close()

	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Close = true
	if err := req.Write(remote); err != nil {
		return
	}
	_, _ = io.Copy(conn, remote)
}

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if c.br.Buffered() > 0 {
		return c.br.Read(p)
	}
	return c.Conn.Read(p)
}

func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}
