package hosts

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

const (
	DefaultDomain = "pg"
	beginMarker   = "# >>> PeerGate Managed Hosts (DO NOT EDIT) >>>"
	endMarker     = "# <<< PeerGate Managed Hosts <<<"
)

// Entry maps an overlay IP to a device name for zero-DNS-conflict /etc/hosts resolution.
type Entry struct {
	IP   string
	Name string
}

// DefaultHostsPath returns the OS hosts file path without touching system DNS resolvers.
func DefaultHostsPath() string {
	if runtime.GOOS == "windows" {
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		return filepath.Join(root, "System32", "drivers", "etc", "hosts")
	}
	return "/etc/hosts"
}

// SanitizeLabel converts an arbitrary device name into a safe lowercase RFC-1123 DNS label.
func SanitizeLabel(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	if s == "" {
		return ""
	}
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevDash = false
		case r == '-' || r == '_' || r == ' ' || r == '.':
			if b.Len() > 0 && !prevDash {
				b.WriteByte('-')
				prevDash = true
			}
		}
		if b.Len() >= 48 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" || out == "localhost" || out == "broadcasthost" || out == "ip6-localhost" {
		return ""
	}
	return out
}

// Hostname returns the managed FQDN for a node (e.g. "a100.pg").
func Hostname(name, domain string) string {
	lbl := SanitizeLabel(name)
	if lbl == "" {
		return ""
	}
	dom := SanitizeLabel(domain)
	if dom == "" {
		dom = DefaultDomain
	}
	return lbl + "." + dom
}

// Sync atomically updates ONLY the PeerGate-managed block inside the hosts file.
// All existing user and OS entries outside the block are preserved verbatim.
func Sync(hostsPath, domain string, entries []Entry) error {
	if hostsPath == "" {
		hostsPath = DefaultHostsPath()
	}
	dom := SanitizeLabel(domain)
	if dom == "" {
		dom = DefaultDomain
	}

	existingBytes, err := os.ReadFile(hostsPath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	eol := "\n"
	if strings.Contains(string(existingBytes), "\r\n") {
		eol = "\r\n"
	}

	cleaned := stripManagedBlock(string(existingBytes), eol)
	block := renderManagedBlock(dom, entries, eol)

	var final string
	if block == "" {
		final = cleaned
	} else {
		base := strings.TrimRight(cleaned, "\r\n")
		if base == "" {
			final = block + eol
		} else {
			final = base + eol + eol + block + eol
		}
	}
	if final == string(existingBytes) {
		return nil
	}
	return writePreservingPerms(hostsPath, []byte(final), existingBytes)
}

// Remove cleanly removes the PeerGate-managed block from the hosts file.
func Remove(hostsPath string) error {
	if hostsPath == "" {
		hostsPath = DefaultHostsPath()
	}
	existingBytes, err := os.ReadFile(hostsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	eol := "\n"
	if strings.Contains(string(existingBytes), "\r\n") {
		eol = "\r\n"
	}
	cleaned := stripManagedBlock(string(existingBytes), eol)
	if cleaned == string(existingBytes) {
		return nil
	}
	return writePreservingPerms(hostsPath, []byte(cleaned), existingBytes)
}

func renderManagedBlock(domain string, entries []Entry, eol string) string {
	type normEntry struct {
		ip    string
		label string
	}
	valid := make([]normEntry, 0, len(entries))
	for _, e := range entries {
		ip, err := netip.ParseAddr(strings.TrimSpace(e.IP))
		if err != nil || !ip.Is4() {
			continue
		}
		lbl := SanitizeLabel(e.Name)
		if lbl == "" {
			continue
		}
		valid = append(valid, normEntry{ip: ip.String(), label: lbl})
	}
	if len(valid) == 0 {
		return ""
	}
	sort.Slice(valid, func(i, j int) bool {
		if valid[i].label == valid[j].label {
			return valid[i].ip < valid[j].ip
		}
		return valid[i].label < valid[j].label
	})

	usedLabels := make(map[string]int, len(valid))
	lines := make([]string, 0, len(valid)+2)
	lines = append(lines, beginMarker)
	for _, v := range valid {
		usedLabels[v.label]++
		lbl := v.label
		if usedLabels[v.label] > 1 {
			lbl = fmt.Sprintf("%s-%d", v.label, usedLabels[v.label])
		}
		lines = append(lines, fmt.Sprintf("%s %s.%s %s", v.ip, lbl, domain, lbl))
	}
	lines = append(lines, endMarker)
	return strings.Join(lines, eol)
}

func stripManagedBlock(content, eol string) string {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	out := make([]string, 0, len(lines))
	inBlock := false
	for _, ln := range lines {
		trim := strings.TrimSpace(ln)
		if trim == beginMarker {
			inBlock = true
			continue
		}
		if trim == endMarker {
			inBlock = false
			continue
		}
		if !inBlock {
			out = append(out, ln)
		}
	}
	res := strings.Join(out, "\n")
	res = strings.TrimRight(res, "\n")
	if res != "" {
		res += "\n"
	}
	if eol == "\r\n" {
		res = strings.ReplaceAll(res, "\n", "\r\n")
	}
	return res
}

func writePreservingPerms(path string, data, existing []byte) error {
	mode := os.FileMode(0o644)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	return os.WriteFile(path, data, mode)
}
