package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/star5o/peergate/internal/relay"
	"github.com/star5o/peergate/pkg/engine"
	"github.com/star5o/peergate/pkg/updater"
)

func main() {
	udpListen := flag.String("udp", envOr("PEERGATE_RELAY_UDP", ":31820"), "UDP relay listen address (empty to disable)")
	wssListen := flag.String("wss", envOr("PEERGATE_RELAY_WSS", ":31443"), "TLS WSS relay listen address (empty to disable)")
	secret := flag.String("secret", os.Getenv("PEERGATE_RELAY_SECRET"), "Shared relay secret from control plane")
	dataDir := flag.String("data", envOr("PEERGATE_RELAY_DATA", "./relay-data"), "Directory for auto-generated TLS cert/key")
	publicHosts := flag.String("hosts", os.Getenv("PEERGATE_RELAY_HOSTS"), "Comma-separated public IPs/hostnames for TLS cert SANs")
	showVersion := flag.Bool("version", false, "Print version and exit")
	checkUpdate := flag.Bool("check-update", false, "Check GitHub Releases for a newer relay binary")
	doUpdate := flag.Bool("update", false, "Verify SHA-256 and self-update the relay binary")
	flag.Parse()

	if *showVersion {
		fmt.Printf("peergate-relay v%s (%s/%s)\n", engine.Version, runtime.GOOS, runtime.GOARCH)
		return
	}
	if *checkUpdate || *doUpdate {
		runRelayUpdate(*checkUpdate && !*doUpdate)
		return
	}

	if strings.TrimSpace(*secret) == "" {
		log.Fatal("missing --secret / PEERGATE_RELAY_SECRET (copy from Control Plane Settings -> Relays)")
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	hub := relay.NewHub(*secret)

	if *udpListen != "" {
		addr, err := hub.ServeUDP(ctx, *udpListen)
		if err != nil {
			log.Fatalf("UDP relay listen %s: %v", *udpListen, err)
		}
		log.Printf("PeerGate Relay UDP listening on %s", addr)
	}

	var wssSrv *http.Server
	if *wssListen != "" {
		certPath := filepath.Join(*dataDir, "relay.crt")
		keyPath := filepath.Join(*dataDir, "relay.key")
		var hosts []string
		for _, h := range strings.Split(*publicHosts, ",") {
			if t := strings.TrimSpace(h); t != "" {
				hosts = append(hosts, t)
			}
		}
		tlsCert, fp, err := relay.LoadOrCreateSelfSignedCert(certPath, keyPath, hosts)
		if err != nil {
			log.Fatalf("load/generate TLS cert: %v", err)
		}
		hub.SetCertFingerprint(fp)
		log.Printf("PeerGate Relay WSS TLS SHA-256 fingerprint (pin in Control Plane): %s", fp)

		mux := http.NewServeMux()
		mux.HandleFunc("/ws/relay", hub.ServeWS)
		mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(hub.Stats())
		})

		wssSrv = &http.Server{
			Addr:              *wssListen,
			Handler:           mux,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
			TLSConfig: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{tlsCert},
			},
		}
		go func() {
			log.Printf("PeerGate Relay WSS listening on https://%s/ws/relay", *wssListen)
			if err := wssSrv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
				log.Fatalf("WSS relay error: %v", err)
			}
		}()
	}

	<-ctx.Done()
	log.Printf("shutting down peergate-relay...")
	hub.Close()
	if wssSrv != nil {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = wssSrv.Shutdown(shutCtx)
	}
}

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}

func runRelayUpdate(checkOnly bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	info, err := updater.Check(ctx, engine.Version, "relay", true)
	if err != nil {
		log.Fatalf("update check failed: %v", err)
	}
	if !info.UpdateAvailable {
		fmt.Printf("peergate-relay v%s is already up to date (latest: v%s).\n", info.CurrentVersion, info.LatestVersion)
		return
	}
	fmt.Printf("peergate-relay update available: v%s -> v%s (%s)\n", info.CurrentVersion, info.LatestVersion, info.ReleaseURL)
	if checkOnly {
		return
	}
	if info.InDocker {
		fmt.Println("Running inside Docker — upgrade with: docker compose pull && docker compose up -d")
		return
	}
	exe, err := os.Executable()
	if err != nil {
		log.Fatalf("resolve executable: %v", err)
	}
	tmpDir, err := os.MkdirTemp("", "peergate-relay-update-*")
	if err != nil {
		log.Fatalf("temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)
	dl := filepath.Join(tmpDir, info.AssetName)
	fmt.Printf("Downloading %s (verifying SHA-256)...\n", info.AssetName)
	if err := updater.DownloadVerified(ctx, info, dl); err != nil {
		log.Fatalf("download failed: %v", err)
	}
	if err := updater.ReplaceExecutable(dl, exe); err != nil {
		log.Fatalf("replace %s failed: %v", exe, err)
	}
	fmt.Printf("Updated %s to v%s. Restart the relay service to apply.\n", exe, info.LatestVersion)
}
