//go:build linux && !android

package service

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const linuxUnitPath = "/etc/systemd/system/peergate.service"

func RunIfService(_ func(ctx context.Context) error) (bool, error) {
	return false, nil
}

func Install(cfg Config) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("installing systemd service requires root (run with sudo)")
	}
	var err error
	cfg, err = NormalizeConfig(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(cfg.StatePath), 0o700); err != nil {
		return err
	}

	args := append([]string{cfg.BinaryPath}, DaemonArgs(cfg)...)
	quoted := make([]string, 0, len(args))
	for _, a := range args {
		if strings.ContainsAny(a, " \t\"") {
			quoted = append(quoted, fmt.Sprintf("%q", a))
		} else {
			quoted = append(quoted, a)
		}
	}

	unit := fmt.Sprintf(`[Unit]
Description=PeerGate Zero-Trust Overlay Network Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s
Restart=always
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`, strings.Join(quoted, " "))

	if err := os.WriteFile(linuxUnitPath, []byte(unit), 0o644); err != nil {
		return fmt.Errorf("write systemd unit: %w", err)
	}
	if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("systemctl", "enable", "--now", ServiceName).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl enable --now: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func Uninstall() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("uninstalling systemd service requires root (run with sudo)")
	}
	_ = exec.Command("systemctl", "disable", "--now", ServiceName).Run()
	if err := os.Remove(linuxUnitPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
	return nil
}

func Start() error {
	if out, err := exec.Command("systemctl", "start", ServiceName).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl start: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func Stop() error {
	if out, err := exec.Command("systemctl", "stop", ServiceName).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl stop: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func GetStatus() StatusInfo {
	st := StatusInfo{Manager: "systemd", UnitPath: linuxUnitPath}
	if _, err := os.Stat(linuxUnitPath); err == nil {
		st.Installed = true
	}
	out, err := exec.Command("systemctl", "is-active", ServiceName).CombinedOutput()
	state := strings.TrimSpace(string(out))
	if err == nil && state == "active" {
		st.Running = true
		st.Detail = "active"
	} else if st.Installed {
		st.Detail = state
		if st.Detail == "" {
			st.Detail = "inactive"
		}
	} else {
		st.Detail = "not installed"
	}
	return st
}
