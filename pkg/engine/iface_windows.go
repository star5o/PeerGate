//go:build windows

package engine

import (
	"fmt"
	"net/netip"
	"os/exec"

	"golang.zx2c4.com/wireguard/tun"
)

func createOSTUN(preferredName string, mtu int) (tun.Device, error) {
	name := preferredName
	if name == "" {
		name = "PeerGate"
	}
	return tun.CreateTUN(name, mtu)
}

// configureInterface assigns ONLY the overlay IP/subnet on the Wintun adapter without
// setting a default gateway or modifying system DNS (keeping full compatibility with Clash TUN).
func configureInterface(ifaceName, overlayIP, cidrStr string, mtu int) error {
	p, err := netip.ParsePrefix(cidrStr)
	if err != nil {
		return err
	}
	p = p.Masked()
	mask := prefixToMaskString(p.Bits())
	if out, err := exec.Command("netsh", "interface", "ip", "set", "address",
		fmt.Sprintf("name=%s", ifaceName), "source=static",
		fmt.Sprintf("addr=%s", overlayIP), fmt.Sprintf("mask=%s", mask)).CombinedOutput(); err != nil {
		return fmt.Errorf("netsh set address: %v (%s)", err, string(out))
	}
	_ = exec.Command("netsh", "interface", "ipv4", "set", "subinterface", ifaceName,
		fmt.Sprintf("mtu=%d", mtu), "store=active").Run()
	return nil
}

func prefixToMaskString(bits int) string {
	var m uint32 = 0xffffffff << (32 - bits)
	return fmt.Sprintf("%d.%d.%d.%d", byte(m>>24), byte(m>>16), byte(m>>8), byte(m))
}

func syncSubnetRoutes(ifaceName, overlayIP string, oldRoutes, newRoutes []string) error {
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
		_ = exec.Command("netsh", "interface", "ipv4", "delete", "route", r, ifaceName).Run()
	}
	for _, r := range newRoutes {
		if _, exists := oldSet[r]; exists {
			continue
		}
		if out, err := exec.Command("netsh", "interface", "ipv4", "add", "route", r, ifaceName, overlayIP, "store=active").CombinedOutput(); err != nil {
			// Fallback to set route if already exists.
			_ = exec.Command("netsh", "interface", "ipv4", "set", "route", r, ifaceName, overlayIP, "store=active").Run()
			_ = out
		}
	}
	return nil
}

func enableIPForwarding() error {
	return nil
}
