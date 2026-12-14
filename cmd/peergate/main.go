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
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/star5o/peergate/pkg/engine"
	"github.com/star5o/peergate/pkg/localapi"
	"github.com/star5o/peergate/pkg/protocol"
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
	case "ui":
		cmdUI(args)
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
  peergate daemon [--listen 127.0.0.1:31090] [--port 31820] [--iface pg0] [--open]
  peergate up                      Start tunnel on running daemon (or run foreground if no daemon)
  peergate down                    Stop tunnel on running daemon
  peergate status [--json]         Show local node IP, CIDR, active path, and peer summary
  peergate peers                   List permitted peers, overlay IPs, ports, path & RTT
  peergate flows                   Show live & blocked L3/L4 connections on this node
  peergate mode <auto|direct|bj|hk> Switch path mode immediately
  peergate probe                   Trigger immediate direct LAN/campus probe
  peergate ui                      Open Magpie-style local web UI in browser
  peergate version                 Print version`)
}

func cmdJoin(args []string) {
	fs := flag.NewFlagSet("join", flag.ExitOnError)
	srv := fs.String("server", envOr("PEERGATE_SERVER_URL", ""), "Control plane URL (e.g. https://pg.example.com)")
	code := fs.String("code", "", "Invite code (e.g. PG-XXXX-XXXX)")
	name := fs.String("name", "", "Device display name (defaults to hostname)")
	ip := fs.String("ip", "", "Preferred overlay IP inside network CIDR (optional)")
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

	eng := engine.New(engine.Options{StatePath: *statePath})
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
	fmt.Println("\nNext: run `sudo peergate daemon` (or open PeerGate Desktop) to bring up the tunnel.")
}

func cmdDaemon(args []string) {
	fs := flag.NewFlagSet("daemon", flag.ExitOnError)
	listen := fs.String("listen", envOr("PEERGATE_LOCAL_LISTEN", "127.0.0.1:31090"), "Local control API & Magpie UI listen address")
	statePath := fs.String("state", engine.DefaultStatePath(), "State file path")
	iface := fs.String("iface", "pg0", "TUN interface name (Linux/Windows; macOS uses utun)")
	port := fs.Uint("port", protocol.DefaultDirectUDPPort, "Direct LAN/campus UDP listen port")
	autoStart := fs.Bool("up", true, "Automatically bring up tunnel if already joined")
	openUI := fs.Bool("open", false, "Open Magpie-style local UI in browser")
	_ = fs.Parse(args)

	eng := engine.New(engine.Options{
		StatePath:     *statePath,
		InterfaceName: *iface,
		DirectPort:    uint16(*port),
	})

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if *autoStart && eng.Status().Joined {
		if err := eng.Start(ctx); err != nil {
			log.Printf("auto-start tunnel warning (may need root/admin): %v", err)
		}
	}

	api := localapi.New(eng)
	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           api.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("PeerGate daemon & Magpie UI listening on http://%s", *listen)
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
}

func cmdUp(args []string) {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	apiAddr := fs.String("api", envOr("PEERGATE_LOCAL_API", defaultLocalAPI), "Local daemon API URL")
	_ = fs.Parse(args)

	if daemonAlive(*apiAddr) {
		if _, err := postLocal(*apiAddr+"/api/up", nil); err != nil {
			log.Fatalf("up failed: %v", err)
		}
		cmdStatus([]string{"--api", *apiAddr})
		return
	}
	// No daemon running: run foreground daemon + tunnel directly.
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
	fmt.Printf("Node:    %s (%s)  Role: %s\n", snap.NodeName, snap.OverlayIP, snap.Role)
	fmt.Printf("Network: %s (%s)  Mode: %s  Path: %s", snap.NetworkName, snap.NetworkCIDR, snap.Mode, snap.PrimaryPath)
	if snap.AvgRTTMs > 0 {
		fmt.Printf(" (%.1f ms)", snap.AvgRTTMs)
	}
	fmt.Println()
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
		log.Fatal("usage: peergate mode <auto|direct|bj|hk>")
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

func printPeersTable(peers []engine.PeerStatusView) {
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tOVERLAY IP\tSTATUS\tPATH\tRTT\tALLOWED PORTS\tROLE")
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
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			p.Name, p.OverlayIP, st, p.PathType, rtt, ports, p.Role)
	}
	_ = tw.Flush()
}

func daemonAlive(apiAddr string) bool {
	c := &http.Client{Timeout: 800 * time.Millisecond}
	resp, err := c.Get(apiAddr + "/api/status")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func fetchStatus(apiAddr, statePath string) engine.StatusSnapshot {
	c := &http.Client{Timeout: 2 * time.Second}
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
	c := &http.Client{Timeout: 15 * time.Second}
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
