//go:build android || (!linux && !darwin && !windows)

package engine

import (
	"errors"

	"golang.zx2c4.com/wireguard/tun"
)

func createOSTUN(preferredName string, mtu int) (tun.Device, error) {
	return nil, errors.New("platform requires injected TUN device (e.g. Android VpnService fd)")
}

func configureInterface(ifaceName, overlayIP, cidrStr string, mtu int) error {
	// Android VpnService.Builder configures address and dynamic overlay CIDR route before establish().
	return nil
}

func syncSubnetRoutes(_, _ string, _, _ []string) error {
	return nil
}

func enableIPForwarding() error {
	return nil
}
