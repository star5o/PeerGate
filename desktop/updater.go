package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/star5o/peergate/pkg/engine"
	"github.com/star5o/peergate/pkg/updater"
)

var desktopUpdateMu sync.Mutex

func desktopComponent() string {
	if runtime.GOOS == "windows" && isWindowsPortable() {
		return "desktop-portable"
	}
	return "desktop"
}

func isWindowsPortable() bool {
	if runtime.GOOS != "windows" {
		return false
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	low := strings.ToLower(exe)
	return !strings.Contains(low, `\program files`) && !strings.Contains(low, `\appdata\local\programs`)
}

func handleDesktopUpdateCheck(w http.ResponseWriter, r *http.Request, serverURL string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	force := r.URL.Query().Get("force") == "1" || r.URL.Query().Get("force") == "true"
	comp := desktopComponent()
	info, err := updater.CheckWithServer(r.Context(), serverURL, engine.Version, comp, force)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	// On macOS, auto-apply requires running from a writable .app bundle (typically /Applications/PeerGate.app).
	if runtime.GOOS == "darwin" {
		if _, ok := currentMacAppBundle(); !ok {
			info.CanAutoApply = false
		}
	}
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(info)
}

func handleDesktopUpdateApply(w http.ResponseWriter, r *http.Request, daemonURL, serverURL string, quitFunc func()) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if !desktopUpdateMu.TryLock() {
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "正在更新中，请稍候"})
		return
	}
	defer desktopUpdateMu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()

	comp := desktopComponent()
	info, err := updater.CheckWithServer(ctx, serverURL, engine.Version, comp, true)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	if !info.UpdateAvailable {
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":          true,
			"relaunching": false,
			"version":     info.CurrentVersion,
			"message":     "当前已是最新版本",
		})
		return
	}
	if info.AssetURL == "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "未找到当前平台的安装包，请前往发布页手动下载"})
		return
	}

	tmpDir, err := os.MkdirTemp("", "peergate-desktop-update-*")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	dlPath := filepath.Join(tmpDir, info.AssetName)
	log.Printf("PeerGate updater: downloading %s (v%s)...", info.AssetName, info.LatestVersion)
	if err := updater.DownloadVerified(ctx, info, dlPath); err != nil {
		_ = os.RemoveAll(tmpDir)
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "下载或 SHA-256 校验失败: " + err.Error()})
		return
	}

	switch runtime.GOOS {
	case "darwin":
		appBundle, ok := currentMacAppBundle()
		if !ok {
			_ = os.RemoveAll(tmpDir)
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "请先将 PeerGate.app 拖入「应用程序」目录后再使用一键自动更新"})
			return
		}
		if err := applyMacDMGUpdate(dlPath, appBundle); err != nil {
			_ = os.RemoveAll(tmpDir)
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		_ = os.RemoveAll(tmpDir)
		// Trigger zero-password silent restart of the background daemon into the updated bundled CLI.
		if daemonURL != "" {
			_ = postDaemon(daemonURL+"/api/restart", nil)
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":          true,
			"relaunching": true,
			"version":     info.LatestVersion,
			"message":     "已更新至 v" + info.LatestVersion + "，正在重启应用…",
		})
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		go func() {
			time.Sleep(400 * time.Millisecond)
			cmd := exec.Command("/bin/sh", "-c", fmt.Sprintf("sleep 1; open -n %s", shellQuotePosix(appBundle)))
			_ = cmd.Start()
			if quitFunc != nil {
				quitFunc()
			}
		}()

	case "windows":
		if comp == "desktop-portable" {
			openExternalURL(info.ReleaseURL)
			_ = os.RemoveAll(tmpDir)
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":          true,
				"relaunching": false,
				"version":     info.LatestVersion,
				"message":     "便携版请直接从已打开的发布页下载最新压缩包覆盖",
			})
			return
		}
		// Keep installer file until Inno Setup completes; silent upgrade stops running app/service,
		// installs the new binaries, restores the Windows service if installed, and relaunches PeerGate GUI.
		cmd := exec.Command(dlPath, "/SILENT", "/CLOSEAPPLICATIONS")
		if err := cmd.Start(); err != nil {
			_ = os.RemoveAll(tmpDir)
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "启动安装向导失败: " + err.Error()})
			return
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":          true,
			"relaunching": true,
			"version":     info.LatestVersion,
			"message":     "已启动 v" + info.LatestVersion + " 安装程序，将自动升级并重启…",
		})
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		go func() {
			time.Sleep(500 * time.Millisecond)
			if quitFunc != nil {
				quitFunc()
			}
		}()

	default:
		exe, err := os.Executable()
		if err != nil {
			_ = os.RemoveAll(tmpDir)
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		if err := updater.ReplaceExecutable(dlPath, exe); err != nil {
			_ = os.RemoveAll(tmpDir)
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "替换程序失败: " + err.Error()})
			return
		}
		_ = os.RemoveAll(tmpDir)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":          true,
			"relaunching": true,
			"version":     info.LatestVersion,
			"message":     "已更新至 v" + info.LatestVersion + "，正在重启…",
		})
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		go func() {
			time.Sleep(400 * time.Millisecond)
			_ = exec.Command(exe).Start()
			if quitFunc != nil {
				quitFunc()
			}
		}()
	}
}

func currentMacAppBundle() (string, bool) {
	if runtime.GOOS != "darwin" {
		return "", false
	}
	exe, err := os.Executable()
	if err != nil {
		return "", false
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	idx := strings.Index(exe, ".app/Contents/MacOS/")
	if idx < 0 {
		return "", false
	}
	bundle := exe[:idx+4]
	if strings.HasPrefix(bundle, "/Volumes/") {
		return "", false
	}
	return bundle, true
}

func applyMacDMGUpdate(dmgPath, targetApp string) error {
	mntDir, err := os.MkdirTemp("", "peergate-dmg-mnt-*")
	if err != nil {
		return err
	}
	defer func() {
		_ = exec.Command("/usr/bin/hdiutil", "detach", mntDir, "-quiet").Run()
		_ = os.RemoveAll(mntDir)
	}()

	if out, err := exec.Command("/usr/bin/hdiutil", "attach", dmgPath, "-mountpoint", mntDir, "-nobrowse", "-quiet").CombinedOutput(); err != nil {
		return fmt.Errorf("挂载 DMG 失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	srcApp := filepath.Join(mntDir, "PeerGate.app")
	if _, err := os.Stat(srcApp); err != nil {
		return fmt.Errorf("DMG 内未找到 PeerGate.app")
	}

	parent := filepath.Dir(targetApp)
	stagedApp := filepath.Join(parent, ".PeerGate.app.new")
	backupApp := filepath.Join(parent, ".PeerGate.app.old")
	_ = os.RemoveAll(stagedApp)
	_ = os.RemoveAll(backupApp)

	if out, err := exec.Command("/bin/cp", "-R", srcApp, stagedApp).CombinedOutput(); err != nil {
		_ = os.RemoveAll(stagedApp)
		return fmt.Errorf("复制新版应用失败（请确认对应用程序目录有写权限）: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	_ = exec.Command("/usr/bin/xattr", "-dr", "com.apple.quarantine", stagedApp).Run()

	if err := os.Rename(targetApp, backupApp); err != nil {
		_ = os.RemoveAll(stagedApp)
		return fmt.Errorf("备份旧版应用失败: %w", err)
	}
	if err := os.Rename(stagedApp, targetApp); err != nil {
		_ = os.Rename(backupApp, targetApp)
		_ = os.RemoveAll(stagedApp)
		return fmt.Errorf("切换新版应用失败: %w", err)
	}
	_ = os.RemoveAll(backupApp)
	return nil
}

func handleOpenURL(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	var req struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	u := strings.TrimSpace(req.URL)
	if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid URL"})
		return
	}
	openExternalURL(u)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}

func openExternalURL(u string) {
	switch runtime.GOOS {
	case "darwin":
		_ = exec.Command("/usr/bin/open", u).Start()
	case "windows":
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", u).Start()
	default:
		_ = exec.Command("xdg-open", u).Start()
	}
}

func shellQuotePosix(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}
