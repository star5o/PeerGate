//go:build (linux && !android) || darwin

package engine

import (
	"fmt"
	"net/netip"
	"os/exec"
	"runtime"

	"golang.zx2c4.com/wireguard/tun"
)

func createOSTUN(preferredName string, mtu int) (tun.Device, error) {
	name := preferredName
	if runtime.GOOS == "darwin" {
		name = "utun"
	} else if name == "" {
		name = "pg0"
	}
	return tun.CreateTUN(name, mtu)
}

// configureInterface assigns ONLY the overlay IP and ONLY the dynamic overlay CIDR route.
// It strictly NEVER touches system DNS, default route (0.0.0.0/0), or 192.168.0/1/2.x routes.
func configureInterface(ifaceName, overlayIP, cidrStr string, mtu int) error {
	p, err := netip.ParsePrefix(cidrStr)
	if err != nil {
		return err
	}
	p = p.Masked()
	mask := prefixToMaskString(p.Bits())

	switch runtime.GOOS {
	case "darwin":
		if out, err := exec.Command("ifconfig", ifaceName, "inet", overlayIP, overlayIP, "netmask", mask, "mtu", fmt.Sprintf("%d", mtu), "up").CombinedOutput(); err != nil {
			return fmt.Errorf("ifconfig %s: %v (%s)", ifaceName, err, string(out))
		}
		// Delete any stale route for this CIDR first, then install exact overlay CIDR route.
		_ = exec.Command("route", "-n", "delete", "-net", p.String()).Run()
		if out, err := exec.Command("route", "-n", "add", "-net", p.String(), "-interface", ifaceName).CombinedOutput(); err != nil {
			return fmt.Errorf("route add %s: %v (%s)", p.String(), err, string(out))
		}
		return nil

	case "linux":
		addrCIDR := fmt.Sprintf("%s/%d", overlayIP, p.Bits())
		if out, err := exec.Command("ip", "addr", "replace", addrCIDR, "dev", ifaceName).CombinedOutput(); err != nil {
			return fmt.Errorf("ip addr replace %s: %v (%s)", addrCIDR, err, string(out))
		}
		if out, err := exec.Command("ip", "link", "set", "dev", ifaceName, "mtu", fmt.Sprintf("%d", mtu), "up").CombinedOutput(); err != nil {
			return fmt.Errorf("ip link set up %s: %v (%s)", ifaceName, err, string(out))
		}
		if out, err := exec.Command("ip", "route", "replace", p.String(), "dev", ifaceName).CombinedOutput(); err != nil {
			return fmt.Errorf("ip route replace %s: %v (%s)", p.String(), err, string(out))
		}
		return nil
	}
	return nil
}

func prefixToMaskString(bits int) string {
	var m uint32 = 0xffffffff << (32 - bits)
	return fmt.Sprintf("%d.%d.%d.%d", byte(m>>24), byte(m>>16), byte(m>>8), byte(m))
}
