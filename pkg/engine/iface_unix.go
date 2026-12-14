//go:build (linux && !android) || darwin

package engine

import (
	"fmt"
	"net/netip"
	"os"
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

// syncSubnetRoutes installs ONLY explicitly approved LAN subnet routes onto the PeerGate TUN
// and removes any revoked routes. Never touches 0.0.0.0/0 or system DNS.
func syncSubnetRoutes(ifaceName, _ string, oldRoutes, newRoutes []string) error {
	if ifaceName == "" {
		return nil
	}
	oldSet := make(map[string]struct{}, len(oldRoutes))
	for _, r := range oldRoutes {
		oldSet[r] = struct{}{}
	}
	newSet := make(map[string]struct{}, len(newRoutes))
	for _, r := range newRoutes {
		newSet[r] = struct{}{}
	}

	for r := range oldSet {
		if _, keep := newSet[r]; keep {
			continue
		}
		switch runtime.GOOS {
		case "darwin":
			_ = exec.Command("route", "-n", "delete", "-net", r).Run()
		case "linux":
			_ = exec.Command("ip", "route", "del", r, "dev", ifaceName).Run()
		}
	}

	for _, r := range newRoutes {
		if _, exists := oldSet[r]; exists {
			continue
		}
		switch runtime.GOOS {
		case "darwin":
			_ = exec.Command("route", "-n", "delete", "-net", r).Run()
			if out, err := exec.Command("route", "-n", "add", "-net", r, "-interface", ifaceName).CombinedOutput(); err != nil {
				return fmt.Errorf("route add subnet %s: %v (%s)", r, err, string(out))
			}
		case "linux":
			if out, err := exec.Command("ip", "route", "replace", r, "dev", ifaceName).CombinedOutput(); err != nil {
				return fmt.Errorf("ip route replace subnet %s: %v (%s)", r, err, string(out))
			}
		}
	}
	return nil
}

func enableIPForwarding() error {
	switch runtime.GOOS {
	case "linux":
		return os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644)
	case "darwin":
		out, err := exec.Command("sysctl", "-w", "net.inet.ip.forwarding=1").CombinedOutput()
		if err != nil {
			return fmt.Errorf("sysctl ip.forwarding: %v (%s)", err, string(out))
		}
		return nil
	}
	return nil
}
