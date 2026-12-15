package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.2.4", "0.2.5", -1},
		{"v0.2.5", "0.2.5", 0},
		{"0.2.10", "0.2.9", 1},
		{"1.0.0", "0.9.9", 1},
		{"0.2.5-rc1", "0.2.5", -1},
		{"0.2.5", "0.2.5-rc1", 1},
	}
	for _, tc := range cases {
		if got := CompareVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestCheckAndDownloadVerified(t *testing.T) {
	payload := []byte("peergate-binary-payload-v0.2.5")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name":     "v0.2.5",
				"html_url":     "https://github.com/star5o/PeerGate/releases/tag/v0.2.5",
				"body":         "Added auto-update",
				"published_at": "2026-12-15T00:00:00Z",
				"assets": []map[string]any{
					{
						"name":                 "peergate-cli-linux-amd64",
						"browser_download_url": srv.URL + "/bin",
						"size":                 len(payload),
					},
					{
						"name":                 "SHA256SUMS.txt",
						"browser_download_url": srv.URL + "/sums",
						"size":                 80,
					},
				},
			})
		case "/bin":
			_, _ = w.Write(payload)
		case "/sums":
			_, _ = w.Write([]byte(hexSum + "  peergate-cli-linux-amd64\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("PEERGATE_UPDATE_API", srv.URL+"/latest")

	info, err := CheckForPlatform(context.Background(), "0.2.4", "cli", "linux", "amd64", true)
	if err != nil {
		t.Fatalf("CheckForPlatform failed: %v", err)
	}
	if !info.UpdateAvailable || info.LatestVersion != "0.2.5" || info.AssetName != "peergate-cli-linux-amd64" {
		t.Fatalf("unexpected UpdateInfo: %+v", info)
	}

	dest := filepath.Join(t.TempDir(), "peergate")
	if err := DownloadVerified(context.Background(), info, dest); err != nil {
		t.Fatalf("DownloadVerified failed: %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("downloaded content mismatch: %q, err=%v", string(got), err)
	}

	// Verify ReplaceExecutable
	target := filepath.Join(t.TempDir(), "peergate-installed")
	if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceExecutable(dest, target); err != nil {
		t.Fatalf("ReplaceExecutable failed: %v", err)
	}
	got2, _ := os.ReadFile(target)
	if string(got2) != string(payload) {
		t.Fatalf("replaced binary mismatch: %q", string(got2))
	}
}

func TestCheckWithControlPlaneProxy(t *testing.T) {
	var hits int
	cpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/updates/latest" {
			http.NotFound(w, r)
			return
		}
		hits++
		_ = json.NewEncoder(w).Encode(UpdateInfo{
			CurrentVersion:  "0.2.10",
			LatestVersion:   "0.3.2",
			UpdateAvailable: true,
			ReleaseURL:      "https://github.com/star5o/PeerGate/releases/tag/v0.3.2",
			ReleaseNotes:    "Cached from control plane",
			AssetName:       "PeerGate-Setup-x64.exe",
			AssetURL:        "https://github.com/star5o/PeerGate/releases/download/v0.3.2/PeerGate-Setup-x64.exe",
			ChecksumsURL:    "https://github.com/star5o/PeerGate/releases/download/v0.3.2/SHA256SUMS.txt",
		})
	}))
	defer cpSrv.Close()

	t.Setenv("PEERGATE_UPDATE_API", "")
	info, err := CheckForPlatformWithServer(context.Background(), cpSrv.URL, "0.2.10", "desktop", "windows", "amd64", true)
	if err != nil {
		t.Fatalf("CheckForPlatformWithServer failed: %v", err)
	}
	if hits != 1 || !info.UpdateAvailable || info.LatestVersion != "0.3.2" || !info.CanAutoApply {
		t.Fatalf("unexpected control-plane UpdateInfo: hits=%d info=%+v", hits, info)
	}
}
