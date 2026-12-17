package engine

import "testing"

func TestIsExcludedDirectInterface(t *testing.T) {
	excluded := []string{
		"rf", "rf0", "rf1", "rfwg", "rfguest", "RF0",
		"wg0", "utun0", "pg0", "docker0", "br-0123456789ab",
		"veth1234", "virbr0", "tailscale0",
	}
	for _, name := range excluded {
		if !isExcludedDirectInterface(name) {
			t.Errorf("expected interface %q to be excluded from direct endpoints", name)
		}
	}

	allowed := []string{
		"en0", "en4", "eth0", "ens33", "wlp2s0", "br-lan", "br0",
		"tun0", "ppp0", "vpn0", "cscotun0",
	}
	for _, name := range allowed {
		if isExcludedDirectInterface(name) {
			t.Errorf("expected interface %q to be allowed for direct endpoints", name)
		}
	}
}
