package service

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const ServiceName = "peergate"

// Config defines how the PeerGate background OS service is installed and invoked.
type Config struct {
	BinaryPath      string
	StatePath       string
	ListenAddr      string
	InterfaceName   string
	DirectPort      uint16
	AdvertiseRoutes string
	ManageHosts     bool
}

// StatusInfo describes the current OS system service installation & runtime state.
type StatusInfo struct {
	Installed bool   `json:"installed"`
	Running   bool   `json:"running"`
	Manager   string `json:"manager"`
	UnitPath  string `json:"unit_path"`
	Detail    string `json:"detail"`
}

// DefaultServiceStatePath returns the system-wide persistent state path used by the OS service.
func DefaultServiceStatePath() string {
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/PeerGate/state.json"
	case "windows":
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "PeerGate", "state.json")
	default:
		return "/var/lib/peergate/state.json"
	}
}

// NormalizeConfig fills in defaults and resolves the current binary path.
func NormalizeConfig(cfg Config) (Config, error) {
	if strings.TrimSpace(cfg.BinaryPath) == "" {
		exe, err := os.Executable()
		if err != nil {
			return cfg, fmt.Errorf("resolve executable path: %w", err)
		}
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		cfg.BinaryPath = exe
	}
	if strings.TrimSpace(cfg.StatePath) == "" {
		cfg.StatePath = DefaultServiceStatePath()
	}
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		cfg.ListenAddr = "127.0.0.1:31090"
	}
	if strings.TrimSpace(cfg.InterfaceName) == "" {
		cfg.InterfaceName = "pg0"
	}
	if cfg.DirectPort == 0 {
		cfg.DirectPort = 31820
	}
	return cfg, nil
}

// DaemonArgs builds the argument list passed to the installed `peergate` service executable.
func DaemonArgs(cfg Config) []string {
	args := []string{
		"daemon",
		"--state", cfg.StatePath,
		"--listen", cfg.ListenAddr,
		"--iface", cfg.InterfaceName,
		"--port", strconv.Itoa(int(cfg.DirectPort)),
		fmt.Sprintf("--hosts=%v", cfg.ManageHosts),
	}
	if strings.TrimSpace(cfg.AdvertiseRoutes) != "" {
		args = append(args, "--advertise-routes", strings.TrimSpace(cfg.AdvertiseRoutes))
	}
	return args
}

// MigrateUserStateIfNeeded copies an existing user-enrolled state.json to the service state path
// if the service state file does not yet exist (so `peergate join` + `sudo peergate service install` works seamlessly).
func MigrateUserStateIfNeeded(targetStatePath, sourceStatePath string) bool {
	if targetStatePath == "" || sourceStatePath == "" || targetStatePath == sourceStatePath {
		return false
	}
	if _, err := os.Stat(targetStatePath); err == nil {
		return false
	}
	b, err := os.ReadFile(sourceStatePath)
	if err != nil || len(b) == 0 {
		return false
	}
	if err := os.MkdirAll(filepath.Dir(targetStatePath), 0o700); err != nil {
		return false
	}
	return os.WriteFile(targetStatePath, b, 0o600) == nil
}
