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
	"net/url"
	"os"
	"path"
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

type originRelease struct {
	TagName     string
	HTMLURL     string
	Body        string
	PublishedAt string
	Assets      map[string]originAsset
}

type originAsset struct {
	URL  string
	Size int64
}

type originCacheEntry struct {
	rel       *originRelease
	fetchedAt time.Time
	expiresAt time.Time
}

var (
	originCacheMu sync.Mutex
	originCache   = map[string]originCacheEntry{}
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

// Check queries for the latest PeerGate release directly without hitting rate-limited GitHub REST APIs.
func Check(ctx context.Context, currentVersion, component string, force bool) (*UpdateInfo, error) {
	return CheckForPlatformWithServer(ctx, "", currentVersion, component, runtime.GOOS, runtime.GOARCH, force)
}

// CheckWithServer prefers the joined PeerGate control plane's cached update feed (zero GitHub API rate-limit,
// fast in restricted networks) and transparently falls back to GitHub's non-API 302 redirect probe.
func CheckWithServer(ctx context.Context, serverURL, currentVersion, component string, force bool) (*UpdateInfo, error) {
	return CheckForPlatformWithServer(ctx, serverURL, currentVersion, component, runtime.GOOS, runtime.GOARCH, force)
}

// CheckForPlatform queries for the latest PeerGate release for a specific OS/arch target.
func CheckForPlatform(ctx context.Context, currentVersion, component, goos, goarch string, force bool) (*UpdateInfo, error) {
	return CheckForPlatformWithServer(ctx, "", currentVersion, component, goos, goarch, force)
}

// CheckOriginForPlatform is intended for control-plane servers serving cached release metadata
// to all fleet clients: it tries GitHub REST API (with optional GITHUB_TOKEN for release notes)
// and falls back to GitHub's 302 /releases/latest redirect whenever API rate limits apply.
func CheckOriginForPlatform(ctx context.Context, currentVersion, component, goos, goarch string, force bool) (*UpdateInfo, error) {
	return checkOrigin(ctx, currentVersion, component, goos, goarch, force, true)
}

// CheckForPlatformWithServer resolves the latest release for a platform, preferring the control plane
// update proxy when serverURL is supplied and falling back to rate-limit-free GitHub 302 redirect.
func CheckForPlatformWithServer(ctx context.Context, serverURL, currentVersion, component, goos, goarch string, force bool) (*UpdateInfo, error) {
	srv := strings.TrimRight(strings.TrimSpace(serverURL), "/")
	apiOverride := strings.TrimSpace(os.Getenv("PEERGATE_UPDATE_API"))
	if srv != "" && apiOverride == "" {
		if info, err := fetchFromControlPlane(ctx, srv, currentVersion, component, goos, goarch, force); err == nil && info != nil {
			return info, nil
		}
	}
	return checkOrigin(ctx, currentVersion, component, goos, goarch, force, apiOverride != "")
}

func fetchFromControlPlane(ctx context.Context, serverURL, currentVersion, component, goos, goarch string, force bool) (*UpdateInfo, error) {
	q := url.Values{}
	q.Set("component", component)
	q.Set("os", goos)
	q.Set("arch", goarch)
	q.Set("current", currentVersion)
	if force {
		q.Set("force", "1")
	}
	endpoint := serverURL + "/api/v1/updates/latest?" + q.Encode()
	reqCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "PeerGate/"+strings.TrimPrefix(currentVersion, "v"))
	client := &http.Client{Timeout: 6 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("control plane update HTTP %d", resp.StatusCode)
	}
	var info UpdateInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&info); err != nil {
		return nil, err
	}
	if strings.TrimSpace(info.LatestVersion) == "" {
		return nil, errors.New("empty control plane update version")
	}
	cur := strings.TrimPrefix(strings.TrimSpace(currentVersion), "v")
	info.CurrentVersion = cur
	info.UpdateAvailable = CompareVersions(cur, info.LatestVersion) < 0
	info.InDocker = InDocker()
	info.CanAutoApply = info.AssetURL != "" && !info.InDocker &&
		(component == "desktop" || component == "cli" || component == "relay" || component == "server")
	return &info, nil
}

func checkOrigin(ctx context.Context, currentVersion, component, goos, goarch string, force, preferAPI bool) (*UpdateInfo, error) {
	apiOverride := strings.TrimSpace(os.Getenv("PEERGATE_UPDATE_API"))
	repo := Repo()
	originKey := apiOverride + "|" + repo

	var rel *originRelease
	originCacheMu.Lock()
	ent, ok := originCache[originKey]
	originCacheMu.Unlock()
	if ok && time.Now().Before(ent.expiresAt) {
		// Even on force=true, coalesce bursts within 30s so clients never hammer GitHub.
		if !force || time.Since(ent.fetchedAt) < 30*time.Second {
			rel = ent.rel
		}
	}

	if rel == nil {
		var err error
		if apiOverride != "" {
			rel, err = fetchOriginFromAPI(ctx, apiOverride, currentVersion)
		} else {
			if preferAPI || githubToken() != "" {
				apiURL := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)
				rel, err = fetchOriginFromAPI(ctx, apiURL, currentVersion)
			}
			if rel == nil {
				// Rate-limit-free fallback: GitHub web 302 /releases/latest + SHA256SUMS.txt.
				var redirErr error
				rel, redirErr = fetchOriginFromRedirect(ctx, repo, currentVersion)
				if redirErr == nil {
					err = nil
				} else if err == nil {
					err = redirErr
				}
			}
		}
		if err != nil {
			// Stale-while-error: if we have a cached release, prefer serving it over erroring out.
			if ok && ent.rel != nil {
				rel = ent.rel
			} else {
				return nil, err
			}
		} else if rel != nil {
			originCacheMu.Lock()
			originCache[originKey] = originCacheEntry{
				rel:       rel,
				fetchedAt: time.Now(),
				expiresAt: time.Now().Add(cacheTTL),
			}
			originCacheMu.Unlock()
		}
	}

	return buildUpdateInfo(rel, repo, currentVersion, component, goos, goarch), nil
}

func githubToken() string {
	if v := strings.TrimSpace(os.Getenv("PEERGATE_GITHUB_TOKEN")); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
}

func fetchOriginFromAPI(ctx context.Context, apiURL, currentVersion string) (*originRelease, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "PeerGate/"+strings.TrimPrefix(currentVersion, "v"))
	if tok := githubToken(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("check update failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("update API HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var raw githubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&raw); err != nil {
		return nil, fmt.Errorf("decode release metadata: %w", err)
	}
	assets := make(map[string]originAsset, len(raw.Assets))
	for _, a := range raw.Assets {
		assets[a.Name] = originAsset{URL: a.BrowserDownloadURL, Size: a.Size}
	}
	return &originRelease{
		TagName:     strings.TrimSpace(raw.TagName),
		HTMLURL:     strings.TrimSpace(raw.HTMLURL),
		Body:        strings.TrimSpace(raw.Body),
		PublishedAt: strings.TrimSpace(raw.PublishedAt),
		Assets:      assets,
	}, nil
}

// fetchOriginFromRedirect resolves the latest release tag via GitHub's web 302 redirect
// (https://github.com/<repo>/releases/latest -> /releases/tag/<tag>) and discovers
// verified release assets from SHA256SUMS.txt without consuming api.github.com quota.
func fetchOriginFromRedirect(ctx context.Context, repo, currentVersion string) (*originRelease, error) {
	latestURL := fmt.Sprintf("https://github.com/%s/releases/latest", repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, latestURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "PeerGate/"+strings.TrimPrefix(currentVersion, "v"))

	client := &http.Client{
		Timeout: 12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("check update redirect failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	loc := strings.TrimSpace(resp.Header.Get("Location"))
	if resp.StatusCode < 300 || resp.StatusCode >= 400 || loc == "" {
		return nil, fmt.Errorf("unexpected release redirect HTTP %d", resp.StatusCode)
	}
	u, err := url.Parse(loc)
	if err != nil {
		return nil, fmt.Errorf("parse release redirect URL: %w", err)
	}
	tag := strings.TrimSpace(path.Base(strings.TrimRight(u.Path, "/")))
	if tag == "" || tag == "latest" || tag == "releases" || tag == "." || tag == "/" {
		return nil, fmt.Errorf("cannot extract release tag from %q", loc)
	}

	releaseURL := fmt.Sprintf("https://github.com/%s/releases/tag/%s", repo, tag)
	baseDL := fmt.Sprintf("https://github.com/%s/releases/download/%s", repo, tag)
	sumsURL := baseDL + "/SHA256SUMS.txt"

	assets := map[string]originAsset{}
	if names, err := fetchChecksumsManifestNames(ctx, sumsURL); err == nil && len(names) > 0 {
		assets["SHA256SUMS.txt"] = originAsset{URL: sumsURL}
		for _, name := range names {
			assets[name] = originAsset{URL: baseDL + "/" + name}
		}
	}

	return &originRelease{
		TagName: tag,
		HTMLURL: releaseURL,
		Body:    fmt.Sprintf("PeerGate %s 现已发布（经 GitHub Release 直链校验，点击更新将自动完成 SHA-256 校验与安装）。", tag),
		Assets:  assets,
	}, nil
}

func fetchChecksumsManifestNames(ctx context.Context, checksumsURL string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumsURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "PeerGate-Updater")
	client := &http.Client{Timeout: 12 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var names []string
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 256<<10))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 {
			name := strings.TrimPrefix(fields[1], "*")
			if name != "" {
				names = append(names, name)
			}
		}
	}
	return names, nil
}

func buildUpdateInfo(rel *originRelease, repo, currentVersion, component, goos, goarch string) *UpdateInfo {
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

	if sums, ok := rel.Assets["SHA256SUMS.txt"]; ok {
		info.ChecksumsURL = sums.URL
	}
	if wantAsset != "" {
		if a, ok := rel.Assets[wantAsset]; ok {
			info.AssetName = wantAsset
			info.AssetURL = a.URL
			info.AssetSize = a.Size
		}
	}

	info.CanAutoApply = info.AssetURL != "" && !info.InDocker &&
		(component == "desktop" || component == "cli" || component == "relay" || component == "server")
	return info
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
	written, copyErr := io.Copy(io.MultiWriter(f, hasher), io.LimitReader(resp.Body, maxDownloadLen+1))
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write %s: %w", info.AssetName, copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return closeErr
	}
	if written > maxDownloadLen {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("download %s exceeded max allowed size (%d bytes)", info.AssetName, maxDownloadLen)
	}
	if resp.ContentLength > 0 && written != resp.ContentLength {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("download %s truncated (got %d of %d bytes)", info.AssetName, written, resp.ContentLength)
	}
	if resp.ContentLength <= 0 && info.AssetSize > 0 && written != info.AssetSize {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("download %s size mismatch (got %d of expected %d bytes)", info.AssetName, written, info.AssetSize)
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
