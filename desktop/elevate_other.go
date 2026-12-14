//go:build !darwin && !windows

package main

import (
	"fmt"
	"os/exec"
	"strings"
)

// installSystemService triggers polkit (pkexec) to install & start the systemd PeerGate service on Linux.
func installSystemService(userStatePath string) error {
	elevateMu.Lock()
	defer elevateMu.Unlock()

	cliPath, err := findPeerGateCLI()
	if err != nil {
		return err
	}
	args := []string{cliPath, "service", "install"}
	if strings.TrimSpace(userStatePath) != "" {
		args = append(args, "--migrate-from", userStatePath)
	}
	out, err := exec.Command("pkexec", args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("安装 systemd 服务失败: %s", msg)
		}
		return fmt.Errorf("安装 systemd 服务失败: %w", err)
	}
	return nil
}
