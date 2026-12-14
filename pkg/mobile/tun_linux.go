//go:build linux || android

package mobile

import "golang.zx2c4.com/wireguard/tun"

func openTUNFromFD(fd int, _ int) (tun.Device, error) {
	dev, _, err := tun.CreateUnmonitoredTUNFromFD(fd)
	return dev, err
}
