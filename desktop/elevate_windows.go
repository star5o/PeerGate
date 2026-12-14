//go:build windows

package main

import (
	"fmt"
	"os/exec"
	"strings"
)

func psSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// installSystemService triggers the native Windows UAC prompt to install & start the PeerGate Windows Service.
func installSystemService(userStatePath string) error {
	elevateMu.Lock()
	defer elevateMu.Unlock()

	cliPath, err := findPeerGateCLI()
	if err != nil {
		return err
	}
	args := []string{"'service'", "'install'"}
	if strings.TrimSpace(userStatePath) != "" {
		args = append(args, "'--migrate-from'", psSingleQuote(userStatePath))
	}
	psCmd := fmt.Sprintf(
		"$p = Start-Process -FilePath %s -ArgumentList %s -Verb RunAs -Wait -PassThru; exit $p.ExitCode",
		psSingleQuote(cliPath),
		strings.Join(args, ","),
	)
	out, err := exec.Command("powershell.exe", "-NoProfile", "-Command", psCmd).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("Windows 服务授权安装失败: %s", msg)
		}
		return fmt.Errorf("Windows 服务授权安装失败: %w", err)
	}
	return nil
}
