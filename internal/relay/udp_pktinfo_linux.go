//go:build linux

package relay

import (
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

// enableUDPPktInfo enables IP_PKTINFO on a Linux UDP socket so multi-homed relays
// remember the exact local destination IP each client dialed and reply from that same IP.
func enableUDPPktInfo(conn *net.UDPConn) {
	rc, err := conn.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
	})
}

// parseUDPPktInfoDst extracts the IPv4 header destination address (ipi_addr) from IP_PKTINFO OOB data.
func parseUDPPktInfoDst(oob []byte) netip.Addr {
	if len(oob) == 0 {
		return netip.Addr{}
	}
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return netip.Addr{}
	}
	for _, m := range msgs {
		if m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_PKTINFO && len(m.Data) >= int(unsafe.Sizeof(unix.Inet4Pktinfo{})) {
			info := (*unix.Inet4Pktinfo)(unsafe.Pointer(&m.Data[0]))
			ip := netip.AddrFrom4(info.Addr)
			if ip.IsValid() && !ip.IsUnspecified() && !ip.IsMulticast() && info.Addr != [4]byte{255, 255, 255, 255} {
				return ip
			}
		}
	}
	return netip.Addr{}
}

// buildUDPPktInfoOOB encodes an IP_PKTINFO control message that stamps srcIP as the outgoing
// source address (ipi_spec_dst) while keeping ipi_ifindex=0 so Linux routes via the normal table.
func buildUDPPktInfoOOB(srcIP netip.Addr) []byte {
	if !srcIP.IsValid() || !srcIP.Is4() || srcIP.IsUnspecified() {
		return nil
	}
	return unix.PktInfo4(&unix.Inet4Pktinfo{
		Ifindex:  0,
		Spec_dst: srcIP.As4(),
	})
}
