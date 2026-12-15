//go:build !linux

package relay

import (
	"net"
	"net/netip"
)

func enableUDPPktInfo(_ *net.UDPConn) {}

func parseUDPPktInfoDst(_ []byte) netip.Addr {
	return netip.Addr{}
}

func buildUDPPktInfoOOB(_ netip.Addr) []byte {
	return nil
}
