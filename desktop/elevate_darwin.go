//go:build darwin

package main

import (
	"fmt"
	"os/exec"
	"strings"
)

func shSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

func appleScriptEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

// installSystemService pops up the native macOS Touch ID / administrator password dialog
// (identical to Clash Verge / Surge) to register the launchd service.
// When PeerGate.app is installed in /Applications, launchd points directly to the app bundle's
// bundled `peergate` binary (and symlinks /usr/local/bin/peergate -> it), so future drag-and-drop
// app updates auto-restart the daemon silently without any extra password prompts or commands.
func installSystemService(userStatePath string) error {
	elevateMu.Lock()
	defer elevateMu.Unlock()

	cliPath, err := findPeerGateCLI()
	if err != nil {
		return err
	}

	const appBundleCLI = "/Applications/PeerGate.app/Contents/MacOS/peergate"
	var cmds []string
	var targetCLI string

	if cliPath == appBundleCLI {
		targetCLI = appBundleCLI
		cmds = append(cmds,
			"xattr -dr com.apple.quarantine '/Applications/PeerGate.app' 2>/dev/null || true",
			"mkdir -p /usr/local/bin",
			fmt.Sprintf("rm -f /usr/local/bin/peergate && ln -s %s /usr/local/bin/peergate", shSingleQuote(appBundleCLI)),
		)
	} else {
		targetCLI = "/usr/local/bin/peergate"
		if cliPath != targetCLI {
			cmds = append(cmds,
				"mkdir -p /usr/local/bin",
				fmt.Sprintf("rm -f /usr/local/bin/peergate && cp -f %s /usr/local/bin/peergate", shSingleQuote(cliPath)),
				"chmod 755 /usr/local/bin/peergate",
				"xattr -d com.apple.quarantine /usr/local/bin/peergate 2>/dev/null || true",
			)
		}
	}

	installCmd := shSingleQuote(targetCLI) + " service install"
	if strings.TrimSpace(userStatePath) != "" {
		installCmd += " --migrate-from " + shSingleQuote(userStatePath)
	}
	cmds = append(cmds, installCmd)

	shellScript := strings.Join(cmds, " && ")
	appleScript := fmt.Sprintf(
		`do shell script "%s" with administrator privileges with prompt "PeerGate 需要管理员权限以安装并启动后台网络服务（与 Clash TUN 零冲突，仅首次需要）"`,
		appleScriptEscape(shellScript),
	)

	out, err := exec.Command("/usr/bin/osascript", "-e", appleScript).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if strings.Contains(msg, "-128") || strings.Contains(strings.ToLower(msg), "canceled") {
			return fmt.Errorf("已取消管理员授权")
		}
		if msg != "" {
			return fmt.Errorf("安装后台服务失败: %s", msg)
		}
		return fmt.Errorf("安装后台服务失败: %w", err)
	}
	return nil
}
