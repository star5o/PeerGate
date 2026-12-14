package updater

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultRepo    = "star5o/PeerGate"
	maxDownloadLen = 256 << 20 // 256 MiB safety cap
	cacheTTL       = 10 * time.Minute
)

// UpdateInfo describes the latest available PeerGate release for a component/platform.
type UpdateInfo struct {
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version"`
	UpdateAvailable bool   `json:"update_available"`
	ReleaseURL      string `json:"release_url"`
	ReleaseNotes    string `json:"release_notes"`
	PublishedAt     string `json:"published_at,omitempty"`
	AssetName       string `json:"asset_name,omitempty"`
	AssetURL        string `json:"asset_url,omitempty"`
	AssetSize       int64  `json:"asset_size,omitempty"`
	ChecksumsURL    string `json:"checksums_url,omitempty"`
	CanAutoApply    bool   `json:"can_auto_apply"`
	InDocker        bool   `json:"in_docker,omitempty"`
	CheckedAt       string `json:"checked_at"`
}

type githubRelease struct {
	TagName     string `json:"tag_name"`
	HTMLURL     string `json:"html_url"`
	Body        string `json:"body"`
	PublishedAt string `json:"published_at"`
	Assets      []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
		Size               int64  `json:"size"`
	} `json:"assets"`
}

type cacheEntry struct {
	info      *UpdateInfo
	expiresAt time.Time
}

var (
	cacheMu sync.Mutex
	cache   = map[string]cacheEntry{}
)

// Repo returns the configured GitHub repository ("owner/repo") used for update checks.
func Repo() string {
	if v := strings.TrimSpace(os.Getenv("PEERGATE_UPDATE_REPO")); v != "" {
		return v
	}
	return DefaultRepo
}

// InDocker reports whether the current process is running inside a Docker container.
func InDocker() bool {
	_, err := os.Stat("/.dockerenv")
	return err == nil
}

// AssetNameFor returns the expected GitHub Release filename for a component/OS/arch tuple.
func AssetNameFor(component, goos, goarch string) string {
	switch component {
	case "cli":
		switch goos {
		case "linux":
			return fmt.Sprintf("peergate-cli-linux-%s", goarch)
		case "darwin":
			return fmt.Sprintf("peergate-cli-darwin-%s", goarch)
		case "windows":
			return fmt.Sprintf("peergate-cli-windows-%s.zip", goarch)
		}
	case "desktop":
		switch goos {
		case "darwin":
			return fmt.Sprintf("PeerGate-darwin-%s.dmg", goarch)
		case "windows":
			return "PeerGate-Setup-x64.exe"
		case "linux":
			return fmt.Sprintf("peergate-desktop-linux-%s", goarch)
		}
	case "desktop-portable":
		if goos == "windows" {
			return fmt.Sprintf("PeerGate-Portable-windows-%s.zip", goarch)
		}
	case "relay":
		return fmt.Sprintf("peergate-relay-%s-%s", goos, goarch)
	case "server":
		return fmt.Sprintf("peergate-server-%s-%s", goos, goarch)
	case "android":
		return "PeerGate-android-release.apk"
	}
	return ""
}

// CompareVersions compares two semver strings (with or without leading "v").
// Returns -1 if a < b, 0 if equal, +1 if a > b.
func CompareVersions(a, b string) int {
	pa, prea := parseSemver(a)
	pb, preb := parseSemver(b)
	for i := 0; i < 3; i++ {
		if pa[i] < pb[i] {
			return -1
		}
		if pa[i] > pb[i] {
			return 1
		}
	}
	// Release > pre-release (e.g. 0.2.5 > 0.2.5-rc1).
	if prea == "" && preb != "" {
		return 1
	}
	if prea != "" && preb == "" {
		return -1
	}
	return strings.Compare(prea, preb)
}

func parseSemver(v string) ([3]int, string) {
	var nums [3]int
	s := strings.TrimPrefix(strings.TrimSpace(v), "v")
	s = strings.TrimPrefix(s, "V")
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	var pre string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	for i := 0; i < len(parts) && i < 3; i++ {
		n, err := strconv.Atoi(parts[i])
		if err == nil {
			nums[i] = n
		}
	}
	return nums, pre
}

// Check queries GitHub Releases for the latest PeerGate release.
func Check(ctx context.Context, currentVersion, component string, force bool) (*UpdateInfo, error) {
	return CheckForPlatform(ctx, currentVersion, component, runtime.GOOS, runtime.GOARCH, force)
}

// CheckForPlatform queries GitHub Releases for a specific OS/arch target.
func CheckForPlatform(ctx context.Context, currentVersion, component, goos, goarch string, force bool) (*UpdateInfo, error) {
	apiURL := strings.TrimSpace(os.Getenv("PEERGATE_UPDATE_API"))
	repo := Repo()
	if apiURL == "" {
		apiURL = fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)
	}
	cacheKey := apiURL + "|" + component + "|" + goos + "|" + goarch + "|" + currentVersion

	if !force {
		cacheMu.Lock()
		ent, ok := cache[cacheKey]
		cacheMu.Unlock()
		if ok && time.Now().Before(ent.expiresAt) {
			cp := *ent.info
			return &cp, nil
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "PeerGate/"+strings.TrimPrefix(currentVersion, "v"))

	client := &http.Client{Timeout: 12 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("check update failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("update API HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var rel githubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&rel); err != nil {
		return nil, fmt.Errorf("decode release metadata: %w", err)
	}

	latest := strings.TrimPrefix(strings.TrimSpace(rel.TagName), "v")
	cur := strings.TrimPrefix(strings.TrimSpace(currentVersion), "v")
	wantAsset := AssetNameFor(component, goos, goarch)

	info := &UpdateInfo{
		CurrentVersion:  cur,
		LatestVersion:   latest,
		UpdateAvailable: latest != "" && CompareVersions(cur, latest) < 0,
		ReleaseURL:      rel.HTMLURL,
		ReleaseNotes:    strings.TrimSpace(rel.Body),
		PublishedAt:     rel.PublishedAt,
		InDocker:        InDocker(),
		CheckedAt:       time.Now().UTC().Format(time.RFC3339),
	}
	if info.ReleaseURL == "" {
		info.ReleaseURL = fmt.Sprintf("https://github.com/%s/releases/latest", repo)
	}

	for _, a := range rel.Assets {
		if a.Name == "SHA256SUMS.txt" {
			info.ChecksumsURL = a.BrowserDownloadURL
		}
		if wantAsset != "" && a.Name == wantAsset {
			info.AssetName = a.Name
			info.AssetURL = a.BrowserDownloadURL
			info.AssetSize = a.Size
		}
	}

	info.CanAutoApply = info.AssetURL != "" && !info.InDocker &&
		(component == "desktop" || component == "cli" || component == "relay" || component == "server")

	cacheMu.Lock()
	cache[cacheKey] = cacheEntry{info: info, expiresAt: time.Now().Add(cacheTTL)}
	cacheMu.Unlock()

	cp := *info
	return &cp, nil
}

// DownloadVerified downloads info.AssetURL to destPath and verifies its SHA-256 digest
// against SHA256SUMS.txt whenever info.ChecksumsURL is present.
func DownloadVerified(ctx context.Context, info *UpdateInfo, destPath string) error {
	if info == nil || info.AssetURL == "" {
		return errors.New("no downloadable release asset for this platform")
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return err
	}

	var expectedHash string
	if info.ChecksumsURL != "" && info.AssetName != "" {
		h, err := fetchExpectedSHA256(ctx, info.ChecksumsURL, info.AssetName)
		if err != nil {
			return fmt.Errorf("fetch SHA256SUMS: %w", err)
		}
		expectedHash = h
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, info.AssetURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "PeerGate-Updater")

	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download %s: %w", info.AssetName, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: HTTP %d", info.AssetName, resp.StatusCode)
	}

	tmpPath := destPath + ".part"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}

	hasher := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(f, hasher), io.LimitReader(resp.Body, maxDownloadLen))
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write %s: %w", info.AssetName, copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return closeErr
	}

	gotHash := strings.ToLower(hex.EncodeToString(hasher.Sum(nil)))
	if expectedHash != "" && gotHash != expectedHash {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("SHA-256 mismatch for %s (got %s, want %s)", info.AssetName, gotHash, expectedHash)
	}

	_ = os.Remove(destPath)
	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func fetchExpectedSHA256(ctx context.Context, checksumsURL, assetName string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumsURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "PeerGate-Updater")
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 256<<10))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 {
			name := strings.TrimPrefix(fields[1], "*")
			if name == assetName {
				return strings.ToLower(fields[0]), nil
			}
		}
	}
	return "", fmt.Errorf("asset %q not listed in SHA256SUMS.txt", assetName)
}

// ReplaceExecutable atomically replaces targetPath with the newly downloaded binary at srcPath.
// On macOS/Linux it unlinks before renaming to avoid AMFI / ETXTBSY issues on running executables.
func ReplaceExecutable(srcPath, targetPath string) error {
	if resolved, err := filepath.EvalSymlinks(targetPath); err == nil {
		targetPath = resolved
	}
	dir := filepath.Dir(targetPath)
	staged := filepath.Join(dir, fmt.Sprintf(".%s.new.%d", filepath.Base(targetPath), os.Getpid()))

	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(staged, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		in.Close()
		return err
	}
	_, copyErr := io.Copy(out, in)
	in.Close()
	closeErr := out.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(staged)
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	}

	if runtime.GOOS == "windows" {
		backup := targetPath + ".old"
		_ = os.Remove(backup)
		if err := os.Rename(targetPath, backup); err != nil {
			_ = os.Remove(staged)
			return err
		}
		if err := os.Rename(staged, targetPath); err != nil {
			_ = os.Rename(backup, targetPath)
			_ = os.Remove(staged)
			return err
		}
		return nil
	}

	if err := os.Rename(staged, targetPath); err != nil {
		_ = os.Remove(staged)
		return err
	}
	return nil
}
