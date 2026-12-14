//go:build !linux && !android

package mobile

import (
	"os"

	"golang.zx2c4.com/wireguard/tun"
)

func openTUNFromFD(fd int, mtu int) (tun.Device, error) {
	f := os.NewFile(uintptr(fd), "tun")
	return tun.CreateTUNFromFile(f, mtu)
}
