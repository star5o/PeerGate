package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/star5o/peergate/internal/server"
	"github.com/star5o/peergate/internal/store"
	"github.com/star5o/peergate/web/console"
)

func main() {
	listen := flag.String("listen", envOr("PEERGATE_LISTEN", "127.0.0.1:31080"), "HTTP listen address (bind 127.0.0.1 behind a reverse proxy)")
	dataDir := flag.String("data", envOr("PEERGATE_DATA", "./data"), "SQLite data directory")
	publicURL := flag.String("public-url", envOr("PEERGATE_PUBLIC_URL", "https://pg.example.com"), "Public HTTPS base URL of control plane")
	defaultCIDR := flag.String("cidr", envOr("PEERGATE_DEFAULT_CIDR", "10.8.0.0/24"), "Default overlay private CIDR on first boot")
	adminPass := flag.String("admin-password", os.Getenv("PEERGATE_ADMIN_PASSWORD"), "Initial admin password (auto-generated if empty)")
	flag.Parse()

	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		log.Fatalf("create data dir: %v", err)
	}
	dbPath := filepath.Join(*dataDir, "peergate.db")
	st, err := store.Open(dbPath, *defaultCIDR, *publicURL)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer st.Close()

	pw, generated, err := st.EnsureAdminPassword(*adminPass)
	if err != nil {
		log.Fatalf("init admin password: %v", err)
	}
	if generated {
		pwFile := filepath.Join(*dataDir, "admin.password")
		_ = os.WriteFile(pwFile, []byte(pw+"\n"), 0o600)
		log.Printf("============================================================")
		log.Printf("PeerGate initial admin password saved to: %s (chmod 600)", pwFile)
		log.Printf("============================================================")
	}

	srv := server.New(st, *publicURL, console.DistFS())
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	srv.StartBackground(ctx)

	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("PeerGate Control Plane v%s listening on http://%s (public: %s)", server.Version, *listen, *publicURL)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("shutting down peergate-server...")
	srv.CloseAll()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	_ = httpSrv.Shutdown(shutCtx)
}

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}
