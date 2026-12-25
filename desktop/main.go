package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/star5o/peergate/pkg/engine"
	"github.com/star5o/peergate/pkg/localapi"
	"github.com/star5o/peergate/pkg/protocol"
	"github.com/star5o/peergate/pkg/updater"
	desktopassets "github.com/star5o/peergate/web/desktop"
	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
)

//go:embed tray_icon.png
var trayIconPNG []byte

func main() {
	daemonURLRaw := flag.String("daemon-url", envOr("PEERGATE_LOCAL_API", "http://127.0.0.1:31090"), "Existing peergate daemon loopback API URL")
	statePath := flag.String("state", engine.DefaultStatePath(), "Local state file path")
	standalone := flag.Bool("standalone", false, "Force running tunnel engine in-process instead of attaching to peergate daemon")
	flag.Parse()

	daemonURL := strings.TrimRight(strings.TrimSpace(*daemonURLRaw), "/")
	if daemonURL == "" {
		daemonURL = "http://127.0.0.1:31090"
	}

	// Privilege-split mode selection:
	// 1. If an elevated `peergate daemon` is already listening on 127.0.0.1:31090, attach & proxy to it.
	// 2. Otherwise, if running with root/Administrator privileges (or --standalone), run the engine in-process.
	// 3. Otherwise (normal unprivileged desktop launch with no daemon yet), run in dynamic attached mode:
	//    the Magpie UI renders immediately, shows a clear hint to start `sudo peergate daemon`, allows
	//    unprivileged join/mode config, and auto-attaches as soon as the daemon comes up.
	embeddedMode := *standalone || (!daemonAlive(daemonURL) && isPrivileged())

	var (
		eng         *engine.Engine
		uiHandler   http.Handler
		startAction func()
		stopAction  func()
		modeAction  func(string)
		quitDesktop func()
	)

	wailsAssets := application.BundledAssetFileServer(desktopassets.AssetsFS())

	if embeddedMode {
		log.Printf("PeerGate Desktop starting in embedded engine mode (privileged=%v)", isPrivileged())
		eng = engine.New(engine.Options{
			StatePath:  *statePath,
			DirectPort: protocol.DefaultDirectUDPPort,
		})
		if eng.Status().Joined {
			if err := eng.Start(context.Background()); err != nil {
				log.Printf("auto-start tunnel: %v", err)
			}
		}

		localSrv := localapi.New(eng)
		apiHandler := localSrv.Handler()
		uiHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/update":
				handleDesktopUpdateCheck(w, r, eng.Status().ServerURL)
				return
			case r.Method == http.MethodPost && r.URL.Path == "/api/update/apply":
				handleDesktopUpdateApply(w, r, "", eng.Status().ServerURL, func() {
					if quitDesktop != nil {
						quitDesktop()
					}
				})
				return
			case r.Method == http.MethodPost && r.URL.Path == "/api/open-url":
				handleOpenURL(w, r)
				return
			case strings.HasPrefix(r.URL.Path, "/api/"):
				apiHandler.ServeHTTP(w, r)
				return
			}
			wailsAssets.ServeHTTP(w, r)
		})
		// Expose loopback local API so `peergate` CLI commands control the embedded desktop app seamlessly.
		go func() {
			if err := http.ListenAndServe("127.0.0.1:31090", apiHandler); err != nil {
				log.Printf("local loopback API listener note: %v", err)
			}
		}()

		startAction = func() { _ = eng.Start(context.Background()) }
		stopAction = func() { eng.Stop() }
		modeAction = func(m string) { _ = eng.SetMode(m) }
	} else {
		log.Printf("PeerGate Desktop starting in attached daemon-proxy mode (target=%s)", daemonURL)
		go syncDaemonVersion(daemonURL, *statePath)
		uiHandler = newAttachedHandler(daemonURL, *statePath, wailsAssets, func() {
			if quitDesktop != nil {
				quitDesktop()
			}
		})
		startAction = func() {
			if !daemonAlive(daemonURL) {
				if err := ensureDaemonInstalled(daemonURL, *statePath); err != nil {
					log.Printf("elevated service install failed: %v", err)
					return
				}
			}
			_ = postDaemon(daemonURL+"/api/up", nil)
		}
		stopAction = func() { _ = postDaemon(daemonURL+"/api/down", nil) }
		modeAction = func(m string) {
			b, _ := json.Marshal(map[string]string{"mode": m})
			_ = postDaemon(daemonURL+"/api/mode", b)
		}
	}

	var (
		isQuitting atomic.Bool
		win        *application.WebviewWindow
		showWindow func()
	)

	app := application.New(application.Options{
		Name:        "PeerGate",
		Description: "Zero-Trust Private Overlay Network",
		Assets: application.AssetOptions{
			Handler: uiHandler,
		},
		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: false,
		},
		Windows: application.WindowsOptions{
			DisableQuitOnLastWindowClosed: true,
		},
		ShouldQuit: func() bool {
			isQuitting.Store(true)
			return true
		},
		OnShutdown: func() {
			if eng != nil {
				eng.Stop()
			}
		},
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID: "io.peergate.desktop",
			OnSecondInstanceLaunch: func(_ application.SecondInstanceData) {
				if showWindow != nil {
					showWindow()
				}
			},
		},
	})
	quitDesktop = func() {
		isQuitting.Store(true)
		if eng != nil {
			eng.Stop()
		}
		app.Quit()
	}

	// Register standard macOS application menu so Cmd+C/V/X/A/Z, Cmd+W, Cmd+M, and Cmd+Q work natively.
	if runtime.GOOS == "darwin" {
		appMenu := application.NewMenu()
		appMenu.AddRole(application.AppMenu)
		appMenu.AddRole(application.EditMenu)
		appMenu.AddRole(application.WindowMenu)
		app.Menu.SetApplicationMenu(appMenu)
	}

	win = app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:                      "PeerGate",
		Width:                      980,
		Height:                     660,
		MinWidth:                   760,
		MinHeight:                  520,
		InitialPosition:            application.WindowCentered,
		DefaultContextMenuDisabled: true,
		UseApplicationMenu:         false,
		Mac: application.MacWindow{
			TitleBar: application.MacTitleBarHiddenInset,
		},
		Windows: application.WindowsWindow{
			Theme:       application.SystemDefault,
			DisableMenu: true,
		},
	})

	showWindow = func() {
		application.InvokeAsync(func() {
			if win == nil {
				return
			}
			if win.IsMinimised() {
				win.UnMinimise()
			}
			win.Show()
			win.Focus()
		})
	}

	// Standard desktop tray-app lifecycle: clicking Close (X / Cmd+W) hides to tray/menu bar
	// instead of terminating the app. Only explicit Quit (tray menu or Cmd+Q) exits.
	win.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		if isQuitting.Load() {
			return
		}
		e.Cancel()
		win.Hide()
	})
	if runtime.GOOS == "darwin" {
		app.Event.OnApplicationEvent(events.Mac.ApplicationShouldHandleReopen, func(_ *application.ApplicationEvent) {
			showWindow()
		})
		app.Event.OnApplicationEvent(events.Mac.ApplicationWillTerminate, func(_ *application.ApplicationEvent) {
			isQuitting.Store(true)
		})
	}

	// System Tray / Menu Bar quick controls with live state sync
	tray := app.SystemTray.New()
	if runtime.GOOS == "darwin" {
		tray.SetTemplateIcon(trayIconPNG)
	} else {
		tray.SetIcon(trayIconPNG)
	}
	tray.SetTooltip("PeerGate")
	menu := app.NewMenu()
	statusItem := menu.Add("○ 正在读取状态…")
	statusItem.SetEnabled(false)
	menu.AddSeparator()
	menu.Add("打开 PeerGate").OnClick(func(_ *application.Context) {
		showWindow()
	})
	menu.AddSeparator()
	var tunnelRunning atomic.Bool
	toggleTunnelItem := menu.Add("连接隧道")
	toggleTunnelItem.OnClick(func(_ *application.Context) {
		if tunnelRunning.Load() {
			go stopAction()
		} else {
			go startAction()
		}
	})
	menu.AddSeparator()
	modeAutoItem := menu.AddRadio("模式: 自动（直连优先）", true)
	modeAutoItem.OnClick(func(_ *application.Context) {
		go modeAction(protocol.ModeAuto)
	})
	modeDirectItem := menu.AddRadio("模式: 仅直连", false)
	modeDirectItem.OnClick(func(_ *application.Context) {
		go modeAction(protocol.ModeDirectOnly)
	})
	modeRelayItem := menu.AddRadio("模式: 中继转发", false)
	modeRelayItem.OnClick(func(_ *application.Context) {
		go modeAction(protocol.ModeRelay)
	})
	menu.AddSeparator()
	updateItem := menu.Add("检查更新…")
	updateItem.OnClick(func(_ *application.Context) {
		showWindow()
		application.InvokeAsync(func() {
			if win != nil {
				win.ExecJS("window.__pgOpenUpdateModal && window.__pgOpenUpdateModal()")
			}
		})
	})
	menu.AddSeparator()
	if embeddedMode {
		menu.Add("退出 PeerGate").OnClick(func(_ *application.Context) {
			quitDesktop()
		})
	} else {
		menu.Add("退出托盘界面（保持后台连接）").OnClick(func(_ *application.Context) {
			quitDesktop()
		})
		menu.Add("断开隧道并退出").OnClick(func(_ *application.Context) {
			go func() {
				stopAction()
				time.Sleep(350 * time.Millisecond)
				quitDesktop()
			}()
		})
	}
	tray.SetMenu(menu)
	if runtime.GOOS != "darwin" {
		tray.OnClick(showWindow)
		tray.OnDoubleClick(showWindow)
	}

	// Background status sync for tray tooltip, status header, active routing mode checkmark,
	// and daily background update notifications.
	// Starts once the native UI loop is ready to avoid any pre-Run main-thread race.
	app.Event.OnApplicationEvent(events.Common.ApplicationStarted, func(_ *application.ApplicationEvent) {
		var latestUpdateVer atomic.Value
		latestUpdateVer.Store("")

		// Daily background update poller (first check 8s after launch, then every 24h via control-plane cache).
		go func() {
			checkDaily := func() {
				if isQuitting.Load() {
					return
				}
				srvURL := ""
				if embeddedMode && eng != nil {
					srvURL = eng.Status().ServerURL
				} else {
					srvURL = resolveDesktopServerURL(daemonURL, *statePath)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				info, err := updater.CheckWithServer(ctx, srvURL, engine.Version, desktopComponent(), false)
				cancel()
				if err != nil || info == nil {
					return
				}
				nextVer := ""
				if info.UpdateAvailable && info.LatestVersion != "" {
					nextVer = info.LatestVersion
				}
				latestUpdateVer.Store(nextVer)
			}

			time.Sleep(8 * time.Second)
			lastCheck := time.Now()
			checkDaily()
			// Tick hourly so laptop sleep/wake cycles still trigger promptly once 24h elapses.
			ticker := time.NewTicker(1 * time.Hour)
			defer ticker.Stop()
			for range ticker.C {
				if isQuitting.Load() {
					return
				}
				if time.Since(lastCheck) >= 24*time.Hour {
					lastCheck = time.Now()
					checkDaily()
				}
			}
		}()

		go func() {
			var lastSig string
			syncOnce := func() {
				var (
					snap engine.StatusSnapshot
					ok   bool
				)
				if embeddedMode && eng != nil {
					snap = eng.Status()
					ok = true
				} else {
					snap, ok = getDaemonStatus(daemonURL)
				}
				running := ok && snap.Running
				tunnelRunning.Store(running)

				var statusLabel, tooltip string
				switch {
				case running && snap.OverlayIP != "":
					statusLabel = "● 已连接 · " + snap.OverlayIP
					tooltip = "PeerGate · 已连接 (" + snap.OverlayIP + ")"
				case running:
					statusLabel = "● 已连接"
					tooltip = "PeerGate · 已连接"
				case !ok && !embeddedMode:
					statusLabel = "○ 后台服务未启动"
					tooltip = "PeerGate · 后台服务未启动"
				case snap.OverlayIP != "":
					statusLabel = "○ 已断开 · " + snap.OverlayIP
					tooltip = "PeerGate · 已断开 (" + snap.OverlayIP + ")"
				default:
					statusLabel = "○ 未连接"
					tooltip = "PeerGate · 未连接"
				}

				updVer, _ := latestUpdateVer.Load().(string)
				updateLabel := "检查更新…"
				if updVer != "" {
					updateLabel = "⬆ 发现新版本 v" + updVer + "（点击更新）"
					tooltip += " · 有新版本 v" + updVer
				}

				toggleLabel := "连接隧道"
				if running {
					toggleLabel = "断开隧道"
				}
				mode := snap.Mode
				if mode == "" {
					mode = protocol.ModeAuto
				}
				if mode == protocol.ModeFallback {
					mode = protocol.ModeRelay
				}

				sig := statusLabel + "|" + toggleLabel + "|" + mode + "|" + updateLabel
				if sig == lastSig {
					return
				}
				lastSig = sig

				application.InvokeAsync(func() {
					if isQuitting.Load() {
						return
					}
					statusItem.SetLabel(statusLabel)
					toggleTunnelItem.SetLabel(toggleLabel)
					updateItem.SetLabel(updateLabel)
					modeAutoItem.SetChecked(mode == protocol.ModeAuto)
					modeDirectItem.SetChecked(mode == protocol.ModeDirectOnly)
					modeRelayItem.SetChecked(mode == protocol.ModeRelay)
					tray.SetTooltip(tooltip)
					menu.Update()
				})
			}

			syncOnce()
			ticker := time.NewTicker(3 * time.Second)
			defer ticker.Stop()
			for range ticker.C {
				if isQuitting.Load() {
					return
				}
				syncOnce()
			}
		}()
	})

	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
	if eng != nil {
		eng.Stop()
	}
}

func newAttachedHandler(daemonURL, statePath string, assets http.Handler, quitFunc func()) http.Handler {
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: (&net.Dialer{
				Timeout:   800 * time.Millisecond,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ResponseHeaderTimeout: 15 * time.Second,
		},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/update":
			handleDesktopUpdateCheck(w, r, resolveDesktopServerURL(daemonURL, statePath))
			return
		case r.Method == http.MethodPost && r.URL.Path == "/api/update/apply":
			handleDesktopUpdateApply(w, r, daemonURL, resolveDesktopServerURL(daemonURL, statePath), quitFunc)
			return
		case r.Method == http.MethodPost && r.URL.Path == "/api/open-url":
			handleOpenURL(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			// Read body explicitly: macOS WKWebView WKURLSchemeTask omits Content-Length
			// on POST fetch(), which caused httputil.ReverseProxy to drop the body (EOF).
			var bodyBytes []byte
			if r.Body != nil {
				bodyBytes, _ = io.ReadAll(io.LimitReader(r.Body, 4<<20))
			}
			var bodyReader io.Reader
			if len(bodyBytes) > 0 {
				bodyReader = bytes.NewReader(bodyBytes)
			}
			outReq, err := http.NewRequestWithContext(r.Context(), r.Method, daemonURL+r.URL.RequestURI(), bodyReader)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			if ct := r.Header.Get("Content-Type"); ct != "" {
				outReq.Header.Set("Content-Type", ct)
			} else if len(bodyBytes) > 0 {
				outReq.Header.Set("Content-Type", "application/json")
			}
			outReq.ContentLength = int64(len(bodyBytes))

			resp, err := client.Do(outReq)
			if err != nil {
				r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
				r.ContentLength = int64(len(bodyBytes))
				handleOfflineAPI(w, r, daemonURL, statePath)
				return
			}
			defer resp.Body.Close()
			for k, vals := range resp.Header {
				for _, v := range vals {
					w.Header().Add(k, v)
				}
			}
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(w, resp.Body)
			return
		}
		assets.ServeHTTP(w, r)
	})
}

func handleOfflineAPI(w http.ResponseWriter, r *http.Request, daemonURL, statePath string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/status":
		snap := engine.New(engine.Options{StatePath: statePath}).Status()
		snap.Running = false
		snap.LastError = daemonHint()
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(snap)

	case r.Method == http.MethodPost && (r.URL.Path == "/api/up" || r.URL.Path == "/api/service/install"):
		if err := ensureDaemonInstalled(daemonURL, statePath); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		// Trigger tunnel start on the newly running elevated daemon (best-effort if already auto-started).
		_ = postDaemon(daemonURL+"/api/up", nil)
		if body, ok := getDaemonRaw(daemonURL + "/api/status"); ok {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
			return
		}
		snap := engine.New(engine.Options{StatePath: statePath}).Status()
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(snap)

	case r.Method == http.MethodGet && r.URL.Path == "/api/flows":
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"flows": []any{}})

	case r.Method == http.MethodPost && r.URL.Path == "/api/join":
		var req struct {
			ServerURL   string `json:"server_url"`
			Code        string `json:"code"`
			Name        string `json:"name"`
			PreferredIP string `json:"preferred_ip"`
			AutoStart   bool   `json:"auto_start"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		eng := engine.New(engine.Options{StatePath: statePath})
		bundle, err := eng.Join(r.Context(), req.ServerURL, req.Code, req.Name, req.PreferredIP)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		if req.AutoStart {
			if err := ensureDaemonInstalled(daemonURL, statePath); err == nil {
				_ = postDaemon(daemonURL+"/api/up", nil)
				if body, ok := getDaemonRaw(daemonURL + "/api/status"); ok {
					var liveSnap engine.StatusSnapshot
					if json.Unmarshal(body, &liveSnap) == nil {
						w.WriteHeader(http.StatusOK)
						_ = json.NewEncoder(w).Encode(map[string]any{
							"joined": true,
							"config": bundle,
							"status": liveSnap,
						})
						return
					}
				}
			}
		}
		snap := eng.Status()
		snap.LastError = daemonHint()
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"joined":      true,
			"start_error": daemonHint(),
			"config":      bundle,
			"status":      snap,
		})

	case r.Method == http.MethodPost && r.URL.Path == "/api/mode":
		var req struct {
			Mode    string  `json:"mode"`
			RelayID *string `json:"relay_id,omitempty"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		eng := engine.New(engine.Options{StatePath: statePath})
		if req.RelayID != nil {
			_ = eng.SetPreferredRelay(*req.RelayID)
		}
		if req.Mode != "" {
			if err := eng.SetMode(req.Mode); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
		}
		snap := eng.Status()
		snap.LastError = daemonHint()
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(snap)

	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": daemonHint()})
	}
}

func ensureDaemonInstalled(daemonURL, statePath string) error {
	if daemonAlive(daemonURL) {
		return nil
	}
	if err := installSystemService(statePath); err != nil {
		return err
	}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if daemonAlive(daemonURL) {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return nil
}

func getDaemonRaw(endpoint string) ([]byte, bool) {
	c := &http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get(endpoint)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return b, err == nil
}

func daemonAlive(apiAddr string) bool {
	c := &http.Client{Timeout: 600 * time.Millisecond}
	resp, err := c.Get(apiAddr + "/api/status")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func postDaemon(endpoint string, body []byte) error {
	c := &http.Client{Timeout: 8 * time.Second}
	resp, err := c.Post(endpoint, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	return nil
}

func postDaemonStrict(endpoint string, body []byte) error {
	c := &http.Client{Timeout: 4 * time.Second}
	resp, err := c.Post(endpoint, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode >= 300 {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func getDaemonStatus(daemonURL string) (engine.StatusSnapshot, bool) {
	var snap engine.StatusSnapshot
	raw, ok := getDaemonRaw(daemonURL + "/api/status")
	if !ok {
		return snap, false
	}
	if err := json.Unmarshal(raw, &snap); err != nil {
		return snap, false
	}
	return snap, true
}

// syncDaemonVersion ensures a running background daemon matches this desktop app's version.
// On macOS /Applications installs (v0.2.4+), launchd runs directly from the app bundle, so
// POST /api/restart silently upgrades the daemon in ~1s with zero password prompts or commands.
// Legacy installs pointing at an older copied binary automatically migrate once via OS elevation.
func syncDaemonVersion(daemonURL, statePath string) {
	if engine.Version == "" {
		return
	}
	snap, ok := getDaemonStatus(daemonURL)
	if !ok || snap.Version == engine.Version {
		return
	}
	log.Printf("PeerGate daemon version mismatch (daemon=%q, desktop=%q); auto-upgrading...", snap.Version, engine.Version)
	wasRunning := snap.Running

	if runtime.GOOS == "darwin" {
		if cliPath, err := findPeerGateCLI(); err == nil {
			_ = exec.Command("/usr/bin/xattr", "-d", "com.apple.quarantine", cliPath).Run()
		}
	}

	if err := postDaemonStrict(daemonURL+"/api/restart", nil); err == nil {
		time.Sleep(450 * time.Millisecond)
		deadline := time.Now().Add(7 * time.Second)
		for time.Now().Before(deadline) {
			if next, ok := getDaemonStatus(daemonURL); ok && next.Version == engine.Version {
				log.Printf("PeerGate daemon auto-upgraded silently to v%s", next.Version)
				if !wasRunning && next.Running {
					_ = postDaemon(daemonURL+"/api/down", nil)
				}
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
	}

	log.Printf("PeerGate daemon still on %q after soft restart; migrating service definition once...", snap.Version)
	if err := installSystemService(statePath); err != nil {
		log.Printf("daemon auto-migration skipped/failed: %v", err)
		return
	}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if next, ok := getDaemonStatus(daemonURL); ok && next.Version == engine.Version {
			log.Printf("PeerGate daemon migrated to v%s (future app updates will be silent)", next.Version)
			if !wasRunning && next.Running {
				_ = postDaemon(daemonURL+"/api/down", nil)
			}
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func resolveDesktopServerURL(daemonURL, statePath string) string {
	if snap, ok := getDaemonStatus(daemonURL); ok && strings.TrimSpace(snap.ServerURL) != "" {
		return snap.ServerURL
	}
	return engine.New(engine.Options{StatePath: statePath}).Status().ServerURL
}

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}
