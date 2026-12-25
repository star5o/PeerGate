package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/star5o/peergate/pkg/engine"
	"github.com/star5o/peergate/pkg/localapi"
	"github.com/star5o/peergate/pkg/protocol"
	"github.com/star5o/peergate/pkg/service"
	"github.com/star5o/peergate/pkg/updater"
	"github.com/star5o/peergate/pkg/userspace"
)

const defaultLocalAPI = "http://127.0.0.1:31090"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(0)
	}
	sub := os.Args[1]
	args := os.Args[2:]

	switch sub {
	case "join":
		cmdJoin(args)
	case "daemon", "serve":
		cmdDaemon(args)
	case "up":
		cmdUp(args)
	case "down":
		cmdDown(args)
	case "status":
		cmdStatus(args)
	case "peers":
		cmdPeers(args)
	case "flows":
		cmdFlows(args)
	case "mode":
		cmdMode(args)
	case "probe":
		cmdProbe(args)
	case "routes":
		cmdRoutes(args)
	case "jump-relay":
		cmdJumpRelay(args)
	case "set-proxy", "upstream-proxy":
		cmdSetProxy(args)
	case "service":
		cmdService(args)
	case "ui":
		cmdUI(args)
	case "check-update":
		cmdUpdate(append([]string{"--check"}, args...))
	case "update", "upgrade":
		cmdUpdate(args)
	case "version", "-v", "--version":
		fmt.Printf("peergate v%s (%s/%s)\n", engine.Version, runtime.GOOS, runtime.GOARCH)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", sub)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`PeerGate CLI — Zero-Trust Private Overlay Network (Direct-First, Multi-Relay, In-Process ACL)

Usage:
  peergate join --server https://pg.example.com --code PG-XXXX-XXXX [--name device] [--ip 10.8.0.15]
  peergate daemon [--listen 127.0.0.1:31090] [--port 31820] [--iface pg0] [--userspace] [--tun system|userspace|auto] [--proxy 127.0.0.1:1055] [--forward 22=2222] [--local-forward 127.0.0.1:2214=10.8.0.14:22] [--upstream-proxy off|env|<url>] [--upstream-proxy-file <path>] [--disable-udp] [--advertise-routes 192.168.1.0/24] [--hosts=true] [--open]
  peergate set-proxy <url|env|off> [--file <path>] [--reconnect]  Hot-update daemon upstream proxy (for rotating credentials)
  peergate service <install|uninstall|start|stop|status>  Install/manage OS background service (launchd/systemd/Windows SCM)
  peergate routes [list | set <cidr1,cidr2> | clear]      Advertise LAN subnets as a Subnet Router
  peergate jump-relay <on|off|status>                     Toggle embedded stateless jump-relay on this node
  peergate up                      Start tunnel on running daemon (or run foreground if no daemon)
  peergate down                    Stop tunnel on running daemon
  peergate status [--json]         Show local node IP, hostname, CIDR, routes, path, and peer summary
  peergate peers                   List permitted peers, overlay IPs, *.pg hostnames, subnets, ports & RTT
  peergate flows                   Show live & blocked L3/L4 connections on this node
  peergate mode <auto|direct|relay|fallback> Switch path mode immediately
  peergate probe                   Trigger immediate direct LAN probe
  peergate ui                      Open local web UI in browser
  peergate check-update            Check GitHub Releases for newer version
  peergate update [--check]        Verify SHA-256 and self-update CLI/daemon (restarts service)
  peergate version                 Print version`)
}

func cmdJoin(args []string) {
	fs := flag.NewFlagSet("join", flag.ExitOnError)
	srv := fs.String("server", envOr("PEERGATE_SERVER_URL", ""), "Control plane URL (e.g. https://pg.example.com)")
	code := fs.String("code", "", "Invite code (e.g. PG-XXXX-XXXX)")
	name := fs.String("name", "", "Device display name (defaults to hostname)")
	ip := fs.String("ip", "", "Preferred overlay IP inside network CIDR (optional)")
	upstreamProxy := fs.String("upstream-proxy", envOr("PEERGATE_UPSTREAM_PROXY", "off"), "Optional upstream proxy for control-plane requests: off | env | <url>")
	upstreamProxyFile := fs.String("upstream-proxy-file", envOr("PEERGATE_UPSTREAM_PROXY_FILE", ""), "Optional file containing upstream proxy URL")
	statePath := fs.String("state", engine.DefaultStatePath(), "State file path")
	apiAddr := fs.String("api", envOr("PEERGATE_LOCAL_API", defaultLocalAPI), "Local daemon API URL")
	_ = fs.Parse(args)

	if strings.TrimSpace(*srv) == "" {
		log.Fatal("missing --server (or set PEERGATE_SERVER_URL, e.g. https://pg.example.com)")
	}
	if *code == "" {
		log.Fatal("missing --code (generate an invite code in the PeerGate Web Console)")
	}

	// If daemon is already running, join through daemon so UI stays in sync.
	if daemonAlive(*apiAddr) {
		body, _ := json.Marshal(map[string]any{
			"server_url":   *srv,
			"code":         *code,
			"name":         *name,
			"preferred_ip": *ip,
			"auto_start":   true,
		})
		resp, err := postLocal(*apiAddr+"/api/join", body)
		if err != nil {
			log.Fatalf("join via daemon failed: %v", err)
		}
		var res map[string]any
		_ = json.Unmarshal(resp, &res)
		fmt.Printf("Joined via daemon. Current status:\n")
		cmdStatus([]string{"--api", *apiAddr})
		return
	}

	eng := engine.New(engine.Options{
		StatePath:         *statePath,
		UpstreamProxy:     *upstreamProxy,
		UpstreamProxyFile: *upstreamProxyFile,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	bundle, err := eng.Join(ctx, *srv, *code, *name, *ip)
	if err != nil {
		log.Fatalf("join failed: %v", err)
	}
	fmt.Printf("Joined PeerGate network %q (%s)\n", bundle.NetworkName, bundle.NetworkCIDR)
	fmt.Printf("  Node:       %s (%s)\n", bundle.NodeName, bundle.NodeID)
	fmt.Printf("  Overlay IP: %s\n", bundle.OverlayIP)
	fmt.Printf("  Peers:      %d permitted\n", len(bundle.Peers))
	fmt.Printf("  State file: %s\n", *statePath)
	fmt.Println("\nNext: run `sudo peergate service install` (auto-start background service) or `sudo peergate daemon`.")
}

func cmdDaemon(args []string) {
	fs := flag.NewFlagSet("daemon", flag.ExitOnError)
	listen := fs.String("listen", envOr("PEERGATE_LOCAL_LISTEN", "127.0.0.1:31090"), "Local control API & Web UI listen address")
	statePath := fs.String("state", engine.DefaultStatePath(), "State file path")
	iface := fs.String("iface", "pg0", "TUN interface name (Linux/Windows; macOS uses utun)")
	port := fs.Uint("port", protocol.DefaultDirectUDPPort, "Direct LAN UDP listen port")
	userspaceFlag := fs.Bool("userspace", envBool("PEERGATE_USERSPACE"), "Run rootless userspace networking (gVisor netstack, no NET_ADMIN or /dev/net/tun required)")
	tunMode := fs.String("tun", envOr("PEERGATE_TUN_MODE", "system"), "TUN mode: system | userspace | auto (fallback to userspace when TUN is unavailable)")
	proxyAddr := fs.String("proxy", envOr("PEERGATE_USERSPACE_PROXY", userspace.DefaultProxyAddr), "Userspace outbound SOCKS5+HTTP proxy listen address (set 'off' to disable)")
	inboundFwd := fs.String("forward", envOr("PEERGATE_INBOUND_FORWARDS", ""), "Userspace inbound port overrides (e.g. 22=2222,8080=127.0.0.1:8000)")
	autoInbound := fs.Bool("auto-inbound", true, "Userspace mode: auto-forward inbound overlay TCP :<port> to 127.0.0.1:<port>")
	localFwd := fs.String("local-forward", envOr("PEERGATE_LOCAL_FORWARDS", ""), "Userspace outbound local port forwards (e.g. 127.0.0.1:2214=10.8.0.14:22)")
	upstreamProxy := fs.String("upstream-proxy", envOr("PEERGATE_UPSTREAM_PROXY", "off"), "Optional upstream proxy for control/relay WSS (default 'off' = direct, no Clash conflict; use 'env' or proxy URL)")
	upstreamProxyFile := fs.String("upstream-proxy-file", envOr("PEERGATE_UPSTREAM_PROXY_FILE", ""), "Optional file re-read on every reconnect for rotating upstream proxy credentials")
	disableUDP := fs.Bool("disable-udp", envBool("PEERGATE_DISABLE_UDP"), "Disable direct/relay UDP and use WSS relays only (useful in strict HTTP-proxy-only containers)")
	advRoutes := fs.String("advertise-routes", envOr("PEERGATE_ADVERTISE_ROUTES", ""), "Comma-separated private LAN CIDRs to advertise as Subnet Router (e.g. 192.168.1.0/24)")
	manageHosts := fs.Bool("hosts", true, "Automatically sync zero-DNS-conflict # PeerGate block in OS hosts file")
	autoStart := fs.Bool("up", true, "Automatically bring up tunnel if already joined")
	openUI := fs.Bool("open", false, "Open local UI in browser")
	_ = fs.Parse(args)

	effectiveTUNMode := strings.ToLower(strings.TrimSpace(*tunMode))
	if *userspaceFlag {
		effectiveTUNMode = "userspace"
	}
	inMap, err := userspace.ParseInboundForwards(*inboundFwd)
	if err != nil {
		log.Fatalf("invalid --forward: %v", err)
	}
	localSpecs, err := userspace.ParseLocalForwards(*localFwd)
	if err != nil {
		log.Fatalf("invalid --local-forward: %v", err)
	}
	ai := *autoInbound
	mh := *manageHosts
	var routeList []string
	for _, r := range strings.Split(*advRoutes, ",") {
		if t := strings.TrimSpace(r); t != "" {
			routeList = append(routeList, t)
		}
	}

	runDaemon := func(parentCtx context.Context) error {
		ctx, cancel := context.WithCancel(parentCtx)
		defer cancel()

		eng := engine.New(engine.Options{
			StatePath:         *statePath,
			InterfaceName:     *iface,
			DirectPort:        uint16(*port),
			TUNMode:           effectiveTUNMode,
			UserspaceProxy:    *proxyAddr,
			AutoInboundTCP:    &ai,
			InboundForwards:   inMap,
			LocalForwards:     localSpecs,
			UpstreamProxy:     *upstreamProxy,
			UpstreamProxyFile: *upstreamProxyFile,
			DisableUDP:        *disableUDP,
			ManageHosts:       &mh,
			AdvertiseRoutes:   routeList,
		})

		if *autoStart && eng.Status().Joined {
			if err := eng.Start(ctx); err != nil {
				log.Printf("auto-start tunnel warning (may need root/admin): %v", err)
			}
		}

		api := localapi.New(eng)
		api.SetRestartFunc(cancel)
		httpSrv := &http.Server{
			Addr:              *listen,
			Handler:           api.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
		}

		go func() {
			log.Printf("PeerGate daemon v%s & local UI listening on http://%s", engine.Version, *listen)
			if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatalf("local API error: %v", err)
			}
		}()

		if *openUI {
			openBrowser("http://" + *listen)
		}

		<-ctx.Done()
		log.Printf("shutting down peergate daemon...")
		eng.Stop()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shutCancel()
		_ = httpSrv.Shutdown(shutCtx)
		return nil
	}

	if handled, err := service.RunIfService(runDaemon); handled {
		if err != nil {
			log.Fatalf("windows service error: %v", err)
		}
		return
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	_ = runDaemon(ctx)
}

func cmdUp(args []string) {
	apiAddr := envOr("PEERGATE_LOCAL_API", defaultLocalAPI)
	hasDaemonFlags := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--api" && i+1 < len(args) {
			apiAddr = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(a, "--api=") {
			apiAddr = strings.TrimPrefix(a, "--api=")
			continue
		}
		hasDaemonFlags = true
	}

	if !hasDaemonFlags && daemonAlive(apiAddr) {
		if _, err := postLocal(apiAddr+"/api/up", nil); err != nil {
			log.Fatalf("up failed: %v", err)
		}
		cmdStatus([]string{"--api", apiAddr})
		return
	}
	// No daemon running (or explicit daemon/userspace flags passed): run foreground daemon + tunnel directly.
	cmdDaemon(args)
}

func cmdDown(args []string) {
	fs := flag.NewFlagSet("down", flag.ExitOnError)
	apiAddr := fs.String("api", envOr("PEERGATE_LOCAL_API", defaultLocalAPI), "Local daemon API URL")
	_ = fs.Parse(args)

	if !daemonAlive(*apiAddr) {
		fmt.Println("PeerGate daemon is not running.")
		return
	}
	if _, err := postLocal(*apiAddr+"/api/down", nil); err != nil {
		log.Fatalf("down failed: %v", err)
	}
	fmt.Println("PeerGate tunnel stopped.")
}

func cmdStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	apiAddr := fs.String("api", envOr("PEERGATE_LOCAL_API", defaultLocalAPI), "Local daemon API URL")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	statePath := fs.String("state", engine.DefaultStatePath(), "Fallback state file when daemon offline")
	_ = fs.Parse(args)

	snap := fetchStatus(*apiAddr, *statePath)
	if *asJSON {
		b, _ := json.MarshalIndent(snap, "", "  ")
		fmt.Println(string(b))
		return
	}
	stateStr := "STOPPED"
	if snap.Running {
		stateStr = "RUNNING"
	}
	ctrlStr := "offline"
	if snap.ControlOnline {
		ctrlStr = "online"
	}
	fmt.Printf("PeerGate %s | Control: %s (%s)\n", stateStr, ctrlStr, snap.ServerURL)
	if !snap.Joined {
		fmt.Println("Not joined yet. Run: peergate join --server https://pg.example.com --code <CODE>")
		return
	}
	fmt.Printf("Node:    %s (%s / %s)  Role: %s  Approved: %v\n", snap.NodeName, snap.OverlayIP, snap.Hostname, snap.Role, snap.Approved)
	fmt.Printf("Network: %s (%s)  Mode: %s  Path: %s", snap.NetworkName, snap.NetworkCIDR, snap.Mode, snap.PrimaryPath)
	if snap.AvgRTTMs > 0 {
		fmt.Printf(" (%.1f ms)", snap.AvgRTTMs)
	}
	fmt.Println()
	if len(snap.AdvertisedRoutes) > 0 || len(snap.ApprovedRoutes) > 0 {
		fmt.Printf("Subnets: advertised=%v  approved=%v\n", snap.AdvertisedRoutes, snap.ApprovedRoutes)
	}
	if snap.Userspace {
		fmt.Printf("TUN:     userspace (rootless gVisor netstack, no NET_ADMIN required)\n")
		if snap.ProxyAddr != "" {
			fmt.Printf("Proxy:   socks5h://%s  |  http://%s\n", snap.ProxyAddr, snap.ProxyAddr)
		}
		if len(snap.InboundForwards) > 0 {
			fmt.Printf("Inbound: %s\n", strings.Join(snap.InboundForwards, ", "))
		}
		if len(snap.LocalForwards) > 0 {
			fmt.Printf("Forward: %s\n", strings.Join(snap.LocalForwards, ", "))
		}
	}
	if snap.UpstreamProxy != "" {
		fmt.Printf("Upstream: %s\n", snap.UpstreamProxy)
	}
	fmt.Printf("Hosts:   managed=%v (*.%s)\n", snap.ManageHosts, snap.HostDomain)
	if snap.LastError != "" {
		fmt.Printf("Warning: %s\n", snap.LastError)
	}
	if len(snap.Peers) > 0 {
		fmt.Println()
		printPeersTable(snap.Peers)
	}
}

func cmdPeers(args []string) {
	fs := flag.NewFlagSet("peers", flag.ExitOnError)
	apiAddr := fs.String("api", envOr("PEERGATE_LOCAL_API", defaultLocalAPI), "Local daemon API URL")
	statePath := fs.String("state", engine.DefaultStatePath(), "State file")
	_ = fs.Parse(args)

	snap := fetchStatus(*apiAddr, *statePath)
	if len(snap.Peers) == 0 {
		fmt.Println("No permitted peers configured.")
		return
	}
	printPeersTable(snap.Peers)
}

func cmdFlows(args []string) {
	fs := flag.NewFlagSet("flows", flag.ExitOnError)
	apiAddr := fs.String("api", envOr("PEERGATE_LOCAL_API", defaultLocalAPI), "Local daemon API URL")
	statePath := fs.String("state", engine.DefaultStatePath(), "State file")
	_ = fs.Parse(args)

	snap := fetchStatus(*apiAddr, *statePath)
	if len(snap.ActiveFlows) == 0 {
		fmt.Println("No active or blocked flows recorded.")
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ACTION\tSOURCE\tDEST\tPROTO:PORT\tPATH\tRULE\tBYTES")
	for _, f := range snap.ActiveFlows {
		fmt.Fprintf(tw, "%s\t%s (%s)\t%s (%s)\t%s:%d\t%s\t%s\t%d/%d\n",
			strings.ToUpper(f.Action), f.SrcName, f.SrcIP, f.DstName, f.DstIP,
			f.Protocol, f.DstPort, f.PathType, f.RuleName, f.BytesTx, f.BytesRx)
	}
	_ = tw.Flush()
}

func cmdMode(args []string) {
	fs := flag.NewFlagSet("mode", flag.ExitOnError)
	apiAddr := fs.String("api", envOr("PEERGATE_LOCAL_API", defaultLocalAPI), "Local daemon API URL")
	statePath := fs.String("state", engine.DefaultStatePath(), "State file")
	_ = fs.Parse(args)

	if fs.NArg() < 1 {
		log.Fatal("usage: peergate mode <auto|direct|relay|fallback>")
	}
	m := fs.Arg(0)
	if daemonAlive(*apiAddr) {
		body, _ := json.Marshal(map[string]string{"mode": m})
		if _, err := postLocal(*apiAddr+"/api/mode", body); err != nil {
			log.Fatalf("set mode failed: %v", err)
		}
		fmt.Printf("Mode switched to %s.\n", m)
		return
	}
	eng := engine.New(engine.Options{StatePath: *statePath})
	if err := eng.SetMode(m); err != nil {
		log.Fatalf("set mode failed: %v", err)
	}
	fmt.Printf("Mode saved as %s (will take effect on next `peergate daemon`).\n", m)
}

func cmdProbe(args []string) {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	apiAddr := fs.String("api", envOr("PEERGATE_LOCAL_API", defaultLocalAPI), "Local daemon API URL")
	_ = fs.Parse(args)
	if _, err := postLocal(*apiAddr+"/api/probe", nil); err != nil {
		log.Fatalf("probe failed (is daemon running?): %v", err)
	}
	fmt.Println("Direct probe triggered.")
}

func cmdRoutes(args []string) {
	fs := flag.NewFlagSet("routes", flag.ExitOnError)
	apiAddr := fs.String("api", envOr("PEERGATE_LOCAL_API", defaultLocalAPI), "Local daemon API URL")
	statePath := fs.String("state", engine.DefaultStatePath(), "State file")
	_ = fs.Parse(args)

	action := "list"
	if fs.NArg() > 0 {
		action = strings.ToLower(fs.Arg(0))
	}
	switch action {
	case "list":
		snap := fetchStatus(*apiAddr, *statePath)
		fmt.Printf("Advertised routes: %v\n", snap.AdvertisedRoutes)
		fmt.Printf("Approved routes:   %v\n", snap.ApprovedRoutes)
	case "set", "clear":
		var routes []string
		if action == "set" {
			if fs.NArg() < 2 {
				log.Fatal("usage: peergate routes set <cidr1,cidr2> (e.g. 192.168.1.0/24)")
			}
			for _, part := range strings.Split(fs.Arg(1), ",") {
				if t := strings.TrimSpace(part); t != "" {
					routes = append(routes, t)
				}
			}
		}
		if daemonAlive(*apiAddr) {
			body, _ := json.Marshal(map[string]any{"routes": routes})
			if _, err := postLocal(*apiAddr+"/api/routes", body); err != nil {
				log.Fatalf("update routes failed: %v", err)
			}
			fmt.Printf("Advertised routes updated on running daemon: %v (awaiting admin approval in Console)\n", routes)
			return
		}
		eng := engine.New(engine.Options{StatePath: *statePath})
		if err := eng.SetAdvertisedRoutes(routes); err != nil {
			log.Fatalf("update routes failed: %v", err)
		}
		fmt.Printf("Advertised routes saved: %v\n", routes)
	default:
		log.Fatalf("unknown routes subcommand %q (expected list|set|clear)", action)
	}
}

func cmdService(args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: peergate service <install|uninstall|start|stop|status> [flags]")
		os.Exit(1)
	}
	sub := args[0]
	fs := flag.NewFlagSet("service "+sub, flag.ExitOnError)
	statePath := fs.String("state", service.DefaultServiceStatePath(), "System service state file path")
	listen := fs.String("listen", "127.0.0.1:31090", "Local control API & Web UI listen address")
	iface := fs.String("iface", "pg0", "TUN interface name")
	port := fs.Uint("port", protocol.DefaultDirectUDPPort, "Direct LAN UDP port")
	advRoutes := fs.String("advertise-routes", "", "Comma-separated private LAN CIDRs to advertise")
	manageHosts := fs.Bool("hosts", true, "Manage # PeerGate block in OS hosts file")
	migrateFrom := fs.String("migrate-from", "", "Optional user state.json path to migrate into the system service state")
	_ = fs.Parse(args[1:])

	switch sub {
	case "install":
		// If the invoking user already ran `peergate join` (via --migrate-from or sudo), migrate their state.json cleanly.
		if strings.TrimSpace(*migrateFrom) != "" {
			if service.MigrateUserStateIfNeeded(*statePath, strings.TrimSpace(*migrateFrom)) {
				fmt.Printf("Migrated existing enrollment state from %s -> %s\n", strings.TrimSpace(*migrateFrom), *statePath)
			}
		} else if sudoUser := os.Getenv("SUDO_USER"); sudoUser != "" && runtime.GOOS != "windows" {
			var src string
			if runtime.GOOS == "darwin" {
				src = "/Users/" + sudoUser + "/Library/Application Support/peergate/state.json"
			} else {
				src = "/home/" + sudoUser + "/.config/peergate/state.json"
			}
			if service.MigrateUserStateIfNeeded(*statePath, src) {
				fmt.Printf("Migrated existing enrollment state from %s -> %s\n", src, *statePath)
			}
		} else if service.MigrateUserStateIfNeeded(*statePath, engine.DefaultStatePath()) {
			fmt.Printf("Migrated existing enrollment state to %s\n", *statePath)
		}
		cfg := service.Config{
			StatePath:       *statePath,
			ListenAddr:      *listen,
			InterfaceName:   *iface,
			DirectPort:      uint16(*port),
			AdvertiseRoutes: *advRoutes,
			ManageHosts:     *manageHosts,
		}
		if err := service.Install(cfg); err != nil {
			log.Fatalf("service install failed: %v", err)
		}
		st := service.GetStatus()
		fmt.Printf("PeerGate system service installed and started (%s: %s)\n", st.Manager, st.UnitPath)
		fmt.Println("Desktop GUI and `peergate` CLI will now attach automatically without sudo.")
	case "uninstall":
		if err := service.Uninstall(); err != nil {
			log.Fatalf("service uninstall failed: %v", err)
		}
		fmt.Println("PeerGate system service uninstalled.")
	case "start":
		if err := service.Start(); err != nil {
			log.Fatalf("service start failed: %v", err)
		}
		fmt.Println("PeerGate system service started.")
	case "stop":
		if err := service.Stop(); err != nil {
			log.Fatalf("service stop failed: %v", err)
		}
		fmt.Println("PeerGate system service stopped.")
	case "status":
		st := service.GetStatus()
		fmt.Printf("Service Manager: %s\nUnit:            %s\nInstalled:       %v\nRunning:         %v\nDetail:          %s\n",
			st.Manager, st.UnitPath, st.Installed, st.Running, st.Detail)
	default:
		log.Fatalf("unknown service subcommand %q (expected install|uninstall|start|stop|status)", sub)
	}
}

func cmdUI(args []string) {
	fs := flag.NewFlagSet("ui", flag.ExitOnError)
	apiAddr := fs.String("api", envOr("PEERGATE_LOCAL_API", defaultLocalAPI), "Local daemon API URL")
	_ = fs.Parse(args)
	if !daemonAlive(*apiAddr) {
		fmt.Printf("Local daemon not running on %s. Start it with: sudo peergate daemon --open\n", *apiAddr)
		os.Exit(1)
	}
	openBrowser(*apiAddr)
}

func cmdUpdate(args []string) {
	fs := flag.NewFlagSet("update", flag.ExitOnError)
	checkOnly := fs.Bool("check", false, "Only check for updates without installing")
	force := fs.Bool("force", false, "Reinstall even if already on the latest version")
	asJSON := fs.Bool("json", false, "Output update check info as JSON")
	apiAddr := fs.String("api", envOr("PEERGATE_LOCAL_API", defaultLocalAPI), "Local daemon API URL")
	statePath := fs.String("state", engine.DefaultStatePath(), "State file path")
	_ = fs.Parse(args)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	serverURL := fetchStatus(*apiAddr, *statePath).ServerURL
	info, err := updater.CheckWithServer(ctx, serverURL, engine.Version, "cli", true)
	if err != nil {
		log.Fatalf("update check failed: %v", err)
	}
	if *asJSON {
		b, _ := json.MarshalIndent(info, "", "  ")
		fmt.Println(string(b))
		return
	}

	if !info.UpdateAvailable && !*force {
		fmt.Printf("PeerGate v%s is already up to date (latest: v%s).\n", info.CurrentVersion, info.LatestVersion)
		return
	}
	fmt.Printf("PeerGate update available: v%s -> v%s\n", info.CurrentVersion, info.LatestVersion)
	fmt.Printf("Release page: %s\n", info.ReleaseURL)
	if *checkOnly {
		return
	}
	if info.InDocker {
		fmt.Println("Running inside Docker container — upgrade with:\n  docker compose pull && docker compose up -d")
		return
	}
	if runtime.GOOS == "windows" {
		fmt.Printf("On Windows, download and run PeerGate-Setup-x64.exe from %s\n", info.ReleaseURL)
		return
	}
	if info.AssetURL == "" {
		log.Fatalf("no release binary found for %s/%s at %s", runtime.GOOS, runtime.GOARCH, info.ReleaseURL)
	}

	exe, err := os.Executable()
	if err != nil {
		log.Fatalf("resolve executable path: %v", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	if runtime.GOOS == "darwin" && strings.Contains(exe, ".app/Contents/MacOS/") {
		fmt.Println("PeerGate CLI is bundled inside PeerGate.app — open PeerGate Desktop and click 「检查更新」 to auto-update both the app and background service.")
		return
	}

	tmpDir, err := os.MkdirTemp("", "peergate-update-*")
	if err != nil {
		log.Fatalf("create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)
	dlPath := filepath.Join(tmpDir, info.AssetName)

	fmt.Printf("Downloading %s (verifying SHA-256)...\n", info.AssetName)
	if err := updater.DownloadVerified(ctx, info, dlPath); err != nil {
		log.Fatalf("download failed: %v", err)
	}
	if err := updater.ReplaceExecutable(dlPath, exe); err != nil {
		log.Fatalf("replace %s failed (try with sudo): %v", exe, err)
	}
	fmt.Printf("Updated %s to v%s.\n", exe, info.LatestVersion)

	if daemonAlive(*apiAddr) {
		if _, err := postLocal(*apiAddr+"/api/restart", nil); err == nil {
			fmt.Println("Requested running PeerGate daemon to gracefully restart into the new version.")
		} else {
			fmt.Printf("Note: restart the background service manually (`sudo peergate service start`): %v\n", err)
		}
	}
}

func cmdJumpRelay(args []string) {
	fs := flag.NewFlagSet("jump-relay", flag.ExitOnError)
	apiAddr := fs.String("api", envOr("PEERGATE_LOCAL_API", defaultLocalAPI), "Local daemon API URL")
	statePath := fs.String("state", engine.DefaultStatePath(), "State file path")
	_ = fs.Parse(args)

	action := "status"
	if fs.NArg() > 0 {
		action = strings.ToLower(strings.TrimSpace(fs.Arg(0)))
	}
	switch action {
	case "on", "enable", "true":
		body, _ := json.Marshal(map[string]bool{"enabled": true})
		if daemonAlive(*apiAddr) {
			if _, err := postLocal(*apiAddr+"/api/jump-relay", body); err != nil {
				log.Fatalf("enable jump-relay failed: %v", err)
			}
		} else {
			eng := engine.New(engine.Options{StatePath: *statePath})
			if err := eng.SetJumpRelayWanted(true); err != nil {
				log.Fatalf("save jump-relay preference failed: %v", err)
			}
		}
		fmt.Println("Jump-relay opt-in enabled (control plane will activate stateless forwarding for admin nodes).")
	case "off", "disable", "false":
		body, _ := json.Marshal(map[string]bool{"enabled": false})
		if daemonAlive(*apiAddr) {
			if _, err := postLocal(*apiAddr+"/api/jump-relay", body); err != nil {
				log.Fatalf("disable jump-relay failed: %v", err)
			}
		} else {
			eng := engine.New(engine.Options{StatePath: *statePath})
			if err := eng.SetJumpRelayWanted(false); err != nil {
				log.Fatalf("save jump-relay preference failed: %v", err)
			}
		}
		fmt.Println("Jump-relay mode disabled.")
	case "status":
		snap := fetchStatus(*apiAddr, *statePath)
		if snap.JumpRelay != nil && snap.JumpRelay.Active {
			fmt.Printf("Jump-Relay: ACTIVE (UDP :%d, WSS :%d, peers=%d, bytes=%d)\n",
				snap.JumpRelay.UDPPort, snap.JumpRelay.WSSPort, snap.JumpRelay.ActivePeers, snap.JumpRelay.RelayedBytes)
			if snap.JumpRelay.CertSHA256 != "" {
				fmt.Printf("Cert SHA256: %s\n", snap.JumpRelay.CertSHA256)
			}
		} else if snap.JumpRelayWanted {
			fmt.Println("Jump-Relay: REQUESTED (waiting for control plane activation)")
			if snap.JumpRelay != nil && snap.JumpRelay.Error != "" {
				fmt.Printf("Error: %s\n", snap.JumpRelay.Error)
			}
		} else {
			fmt.Println("Jump-Relay: OFF")
		}
	default:
		log.Fatalf("unknown jump-relay action %q (expected on|off|status)", action)
	}
}

func printPeersTable(peers []engine.PeerStatusView) {
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tHOSTNAME\tOVERLAY IP\tSTATUS\tPATH\tRTT\tSUBNETS\tALLOWED PORTS")
	for _, p := range peers {
		st := "offline"
		if p.Online {
			st = "online"
		}
		rtt := "-"
		if p.RTTMs > 0 {
			rtt = fmt.Sprintf("%.1fms", p.RTTMs)
		}
		ports := p.AllowedPorts
		if ports == "" {
			ports = "inbound-only"
		}
		subs := "-"
		if len(p.ApprovedRoutes) > 0 {
			subs = strings.Join(p.ApprovedRoutes, ",")
		}
		hn := p.Hostname
		if hn == "" {
			hn = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			p.Name, hn, p.OverlayIP, st, p.PathType, rtt, subs, ports)
	}
	_ = tw.Flush()
}

func cmdSetProxy(args []string) {
	fs := flag.NewFlagSet("set-proxy", flag.ExitOnError)
	apiAddr := fs.String("api", envOr("PEERGATE_LOCAL_API", defaultLocalAPI), "Local daemon API URL")
	proxyFile := fs.String("file", "", "Optional proxy file path re-read on every reconnect")
	reconnect := fs.Bool("reconnect", false, "Force active control/relay WSS sessions to reconnect immediately")

	// Allow flags before or after the positional proxy argument (e.g. `set-proxy "$HTTPS_PROXY" --reconnect`).
	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--reconnect" || a == "-reconnect" || strings.HasPrefix(a, "--reconnect=") || strings.HasPrefix(a, "-reconnect=") {
			flagArgs = append(flagArgs, a)
			continue
		}
		if a == "--api" || a == "-api" || a == "--file" || a == "-file" {
			flagArgs = append(flagArgs, a)
			if i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		if strings.HasPrefix(a, "--api=") || strings.HasPrefix(a, "-api=") ||
			strings.HasPrefix(a, "--file=") || strings.HasPrefix(a, "-file=") {
			flagArgs = append(flagArgs, a)
			continue
		}
		posArgs = append(posArgs, a)
	}
	_ = fs.Parse(flagArgs)

	proxySpec := ""
	if len(posArgs) > 0 {
		proxySpec = strings.TrimSpace(posArgs[0])
	}
	if proxySpec == "" && strings.TrimSpace(*proxyFile) == "" {
		log.Fatal("usage: peergate set-proxy <url|env|off> [--file /path/to/proxy] [--reconnect]")
	}
	if !daemonAlive(*apiAddr) {
		log.Fatalf("PeerGate daemon is not running at %s", *apiAddr)
	}
	body, _ := json.Marshal(map[string]any{
		"proxy":     proxySpec,
		"file":      strings.TrimSpace(*proxyFile),
		"reconnect": *reconnect,
	})
	resp, err := postLocal(*apiAddr+"/api/upstream-proxy", body)
	if err != nil {
		log.Fatalf("set-proxy failed: %v", err)
	}
	var snap engine.StatusSnapshot
	if json.Unmarshal(resp, &snap) == nil {
		if snap.UpstreamProxy != "" {
			fmt.Printf("Upstream proxy updated: %s\n", snap.UpstreamProxy)
		} else {
			fmt.Println("Upstream proxy disabled (direct connections).")
		}
		return
	}
	fmt.Println("Upstream proxy updated.")
}

func localHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: nil, // Local daemon loopback API must never be routed through HTTP_PROXY.
		},
	}
}

func daemonAlive(apiAddr string) bool {
	c := localHTTPClient(800 * time.Millisecond)
	resp, err := c.Get(apiAddr + "/api/status")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func fetchStatus(apiAddr, statePath string) engine.StatusSnapshot {
	c := localHTTPClient(2 * time.Second)
	if resp, err := c.Get(apiAddr + "/api/status"); err == nil {
		defer resp.Body.Close()
		var snap engine.StatusSnapshot
		if json.NewDecoder(resp.Body).Decode(&snap) == nil {
			return snap
		}
	}
	eng := engine.New(engine.Options{StatePath: statePath})
	return eng.Status()
}

func postLocal(endpoint string, body []byte) ([]byte, error) {
	c := localHTTPClient(15 * time.Second)
	resp, err := c.Post(endpoint, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode >= 300 {
		var er struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(b, &er) == nil && er.Error != "" {
			return nil, fmt.Errorf("%s", er.Error)
		}
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(b))
	}
	return b, nil
}

func openBrowser(u string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", u)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	_ = cmd.Start()
}

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}

func envBool(k string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(k)))
	return v == "1" || v == "true" || v == "yes" || v == "on"
}
