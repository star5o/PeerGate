package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/star5o/peergate/pkg/engine"
	"github.com/star5o/peergate/pkg/localapi"
	"github.com/star5o/peergate/pkg/protocol"
	"github.com/wailsapp/wails/v3/pkg/application"
)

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
	)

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
		uiHandler = localSrv.Handler()
		// Expose loopback local API so `peergate` CLI commands control the embedded desktop app seamlessly.
		go func() {
			if err := http.ListenAndServe("127.0.0.1:31090", localSrv.Handler()); err != nil {
				log.Printf("local loopback API listener note: %v", err)
			}
		}()

		startAction = func() { _ = eng.Start(context.Background()) }
		stopAction = func() { eng.Stop() }
		modeAction = func(m string) { _ = eng.SetMode(m) }
	} else {
		log.Printf("PeerGate Desktop starting in attached daemon-proxy mode (target=%s)", daemonURL)
		uiHandler = newAttachedHandler(daemonURL, *statePath)
		startAction = func() { _ = postDaemon(daemonURL+"/api/up", nil) }
		stopAction = func() { _ = postDaemon(daemonURL+"/api/down", nil) }
		modeAction = func(m string) {
			b, _ := json.Marshal(map[string]string{"mode": m})
			_ = postDaemon(daemonURL+"/api/mode", b)
		}
	}

	app := application.New(application.Options{
		Name:        "PeerGate",
		Description: "Zero-Trust Private Overlay Network",
		Assets: application.AssetOptions{
			Handler: uiHandler,
		},
		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: false,
		},
	})

	win := app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:            "PeerGate",
		Width:            980,
		Height:           660,
		MinWidth:         760,
		MinHeight:        520,
		BackgroundColour: application.NewRGB(244, 244, 246),
		Mac: application.MacWindow{
			TitleBar: application.MacTitleBarHiddenInset,
		},
	})

	// System Tray / Menu Bar (Magpie-style quick controls)
	tray := app.SystemTray.New()
	tray.SetLabel("PG")
	menu := app.NewMenu()
	menu.Add("打开 PeerGate").OnClick(func(_ *application.Context) {
		win.Show()
		win.Focus()
	})
	menu.AddSeparator()
	menu.Add("连接隧道").OnClick(func(_ *application.Context) {
		go startAction()
	})
	menu.Add("断开隧道").OnClick(func(_ *application.Context) {
		go stopAction()
	})
	menu.AddSeparator()
	menu.Add("模式: 自动（校园直连优先）").OnClick(func(_ *application.Context) {
		go modeAction(protocol.ModeAuto)
	})
	menu.Add("模式: 仅校园直连").OnClick(func(_ *application.Context) {
		go modeAction(protocol.ModeDirectOnly)
	})
	menu.Add("模式: 北京中转").OnClick(func(_ *application.Context) {
		go modeAction(protocol.ModeBeijing)
	})
	menu.Add("模式: 香港中转").OnClick(func(_ *application.Context) {
		go modeAction(protocol.ModeHongKong)
	})
	menu.AddSeparator()
	quitLabel := "退出 PeerGate"
	if !embeddedMode {
		quitLabel = "退出桌面界面（保持后台隧道）"
	}
	menu.Add(quitLabel).OnClick(func(_ *application.Context) {
		if eng != nil {
			eng.Stop()
		}
		app.Quit()
	})
	tray.SetMenu(menu)
	tray.OnClick(func() {
		win.Show()
		win.Focus()
	})

	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
	if eng != nil {
		eng.Stop()
	}
}

func newAttachedHandler(daemonURL, statePath string) http.Handler {
	target, err := url.Parse(daemonURL)
	if err != nil {
		log.Fatalf("invalid --daemon-url %q: %v", daemonURL, err)
	}
	assets := localapi.AssetsHandler()
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   800 * time.Millisecond,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, _ error) {
		handleOfflineAPI(w, r, statePath)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			proxy.ServeHTTP(w, r)
			return
		}
		assets.ServeHTTP(w, r)
	})
}

func handleOfflineAPI(w http.ResponseWriter, r *http.Request, statePath string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/status":
		snap := engine.New(engine.Options{StatePath: statePath}).Status()
		snap.Running = false
		snap.LastError = daemonHint()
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
			Mode string `json:"mode"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		eng := engine.New(engine.Options{StatePath: statePath})
		if err := eng.SetMode(req.Mode); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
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

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}
