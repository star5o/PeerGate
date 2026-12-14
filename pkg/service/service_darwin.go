//go:build darwin

package service

import (
	"context"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	darwinLabel = "io.peergate.daemon"
	darwinPlist = "/Library/LaunchDaemons/io.peergate.daemon.plist"
)

func RunIfService(_ func(ctx context.Context) error) (bool, error) {
	return false, nil
}

func Install(cfg Config) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("installing macOS LaunchDaemon requires root (run with sudo)")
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
	var argXML strings.Builder
	for _, a := range args {
		var esc strings.Builder
		_ = xml.EscapeText(&esc, []byte(a))
		argXML.WriteString("\t\t<string>" + esc.String() + "</string>\n")
	}

	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
%s	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>1</integer>
	<key>StandardOutPath</key>
	<string>/var/log/peergate.log</string>
	<key>StandardErrorPath</key>
	<string>/var/log/peergate.log</string>
</dict>
</plist>
`, darwinLabel, argXML.String())

	if err := os.WriteFile(darwinPlist, []byte(plist), 0o644); err != nil {
		return fmt.Errorf("write launchd plist: %w", err)
	}
	_ = exec.Command("launchctl", "bootout", "system/"+darwinLabel).Run()
	// launchctl bootout is asynchronous while the previous daemon shuts down gracefully;
	// wait until launchd removes the old job before bootstrapping the updated plist.
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if err := exec.Command("launchctl", "print", "system/"+darwinLabel).Run(); err != nil {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	var bootErr error
	var bootOut []byte
	for attempt := 0; attempt < 6; attempt++ {
		bootOut, bootErr = exec.Command("launchctl", "bootstrap", "system", darwinPlist).CombinedOutput()
		if bootErr == nil {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if bootErr != nil {
		return fmt.Errorf("launchctl bootstrap: %v (%s)", bootErr, strings.TrimSpace(string(bootOut)))
	}
	_ = exec.Command("launchctl", "kickstart", "-k", "system/"+darwinLabel).Run()
	return nil
}

func Uninstall() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("uninstalling macOS LaunchDaemon requires root (run with sudo)")
	}
	_ = exec.Command("launchctl", "bootout", "system/"+darwinLabel).Run()
	if err := os.Remove(darwinPlist); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func Start() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("starting macOS LaunchDaemon requires root (run with sudo)")
	}
	if _, err := os.Stat(darwinPlist); err != nil {
		return fmt.Errorf("service not installed (%s missing)", darwinPlist)
	}
	_ = exec.Command("launchctl", "bootstrap", "system", darwinPlist).Run()
	if out, err := exec.Command("launchctl", "kickstart", "-k", "system/"+darwinLabel).CombinedOutput(); err != nil {
		return fmt.Errorf("launchctl kickstart: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func Stop() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("stopping macOS LaunchDaemon requires root (run with sudo)")
	}
	if out, err := exec.Command("launchctl", "bootout", "system/"+darwinLabel).CombinedOutput(); err != nil {
		return fmt.Errorf("launchctl bootout: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func GetStatus() StatusInfo {
	st := StatusInfo{Manager: "launchd", UnitPath: darwinPlist}
	if _, err := os.Stat(darwinPlist); err == nil {
		st.Installed = true
	}
	out, err := exec.Command("launchctl", "print", "system/"+darwinLabel).CombinedOutput()
	if err == nil {
		text := string(out)
		if strings.Contains(text, "state = running") {
			st.Running = true
			st.Detail = "running"
		} else {
			st.Detail = "loaded (not running)"
		}
	} else if st.Installed {
		st.Detail = "installed (stopped)"
	} else {
		st.Detail = "not installed"
	}
	return st
}
