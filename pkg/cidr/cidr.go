package cidr

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Preset represents a recommended private IPv4 subnet preset for network creators.
type Preset struct {
	CIDR        string `json:"cidr"`
	Label       string `json:"label"`
	Description string `json:"description"`
	Recommended bool   `json:"recommended,omitempty"`
}

// Info holds validated metadata for a custom overlay subnet.
type Info struct {
	CIDR        string `json:"cidr"`
	Network     string `json:"network"`
	PrefixLen   int    `json:"prefix_len"`
	FirstHost   string `json:"first_host"`
	LastHost    string `json:"last_host"`
	UsableHosts uint32 `json:"usable_hosts"`
	RangeClass  string `json:"range_class"`
	Warning     string `json:"warning,omitempty"`
}

var (
	rfc1918A = netip.MustParsePrefix("10.0.0.0/8")
	rfc1918B = netip.MustParsePrefix("172.16.0.0/12")
	rfc1918C = netip.MustParsePrefix("192.168.0.0/16")
	rfc6598  = netip.MustParsePrefix("100.64.0.0/10")

	homeRouterRanges = []netip.Prefix{
		netip.MustParsePrefix("192.168.0.0/24"),
		netip.MustParsePrefix("192.168.1.0/24"),
		netip.MustParsePrefix("192.168.2.0/24"),
		netip.MustParsePrefix("192.168.31.0/24"),
		netip.MustParsePrefix("192.168.100.0/24"),
	}
)

// Presets returns curated private IPv4 ranges safe from common home/campus router conflicts.
func Presets() []Preset {
	return []Preset{
		{
			CIDR:        "10.8.0.0/24",
			Label:       "10.8.0.0/24（推荐）",
			Description: "RFC 1918 A 类私网，254 个地址，与家用路由器极少冲突",
			Recommended: true,
		},
		{
			CIDR:        "10.66.0.0/24",
			Label:       "10.66.0.0/24",
			Description: "RFC 1918 A 类私网，254 个地址，适合并行部署第二张网",
		},
		{
			CIDR:        "172.26.0.0/24",
			Label:       "172.26.0.0/24",
			Description: "RFC 1918 B 类私网，避开 Docker 默认 172.17-172.23 段",
		},
		{
			CIDR:        "100.88.0.0/24",
			Label:       "100.88.0.0/24",
			Description: "RFC 6598 CGNAT 保留段，254 个地址",
		},
		{
			CIDR:        "10.8.0.0/16",
			Label:       "10.8.0.0/16（大网段）",
			Description: "65,534 个地址，适合大型集群或多团队分段管理",
		},
	}
}

// Validate checks that raw is a valid private/reserved IPv4 CIDR (/16 to /29).
func Validate(raw string) (Info, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Info{}, errors.New("CIDR cannot be empty")
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return Info{}, fmt.Errorf("invalid CIDR %q: %w", raw, err)
	}
	if !p.Addr().Is4() {
		return Info{}, errors.New("only IPv4 private CIDRs are supported")
	}
	p = p.Masked()
	bits := p.Bits()
	if bits < 16 || bits > 29 {
		return Info{}, fmt.Errorf("prefix length /%d out of allowed range (/16 to /29)", bits)
	}

	rangeClass := classifyPrivatePrefix(p)
	if rangeClass == "" {
		return Info{}, fmt.Errorf("CIDR %s is not inside a reserved private range (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10)", p.String())
	}

	netU32 := addrToUint32(p.Addr())
	hostCount := uint32(1) << (32 - bits)
	usable := hostCount - 2
	first := uint32ToAddr(netU32 + 1)
	last := uint32ToAddr(netU32 + hostCount - 2)

	var warning string
	for _, hr := range homeRouterRanges {
		if p.Overlaps(hr) {
			warning = fmt.Sprintf("该网段与常见家用路由器段 %s 重叠，笔记本在家里或酒店连接时可能路由冲突", hr.String())
			break
		}
	}

	return Info{
		CIDR:        p.String(),
		Network:     p.Addr().String(),
		PrefixLen:   bits,
		FirstHost:   first.String(),
		LastHost:    last.String(),
		UsableHosts: usable,
		RangeClass:  rangeClass,
		Warning:     warning,
	}, nil
}

// ValidateSubnetRoute validates an advertised/approved LAN subnet route (/8 to /32 inside private ranges).
// Strictly rejects 0.0.0.0/0 and public internet CIDRs so Clash / proxy TUN routing is never disturbed.
func ValidateSubnetRoute(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("subnet route cannot be empty")
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return "", fmt.Errorf("invalid subnet route %q: %w", raw, err)
	}
	if !p.Addr().Is4() {
		return "", errors.New("only IPv4 private subnet routes are supported")
	}
	p = p.Masked()
	if p.Bits() < 8 || p.Bits() > 32 {
		return "", fmt.Errorf("subnet route prefix /%d out of allowed range (/8 to /32)", p.Bits())
	}
	if classifyPrivatePrefix(p) == "" {
		return "", fmt.Errorf("subnet route %s must be inside RFC 1918 / RFC 6598 private ranges (0.0.0.0/0 and public routes are forbidden)", p.String())
	}
	return p.String(), nil
}

// ValidateSubnetRoutes normalizes, validates, and deduplicates a list of private subnet routes.
func ValidateSubnetRoutes(routes []string) ([]string, error) {
	seen := make(map[string]struct{}, len(routes))
	out := make([]string, 0, len(routes))
	for _, r := range routes {
		if strings.TrimSpace(r) == "" {
			continue
		}
		norm, err := ValidateSubnetRoute(r)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out, nil
}

// Contains reports whether ipStr is a valid usable host address inside cidrStr.
func Contains(cidrStr, ipStr string) bool {
	p, err := netip.ParsePrefix(strings.TrimSpace(cidrStr))
	if err != nil || !p.Addr().Is4() {
		return false
	}
	p = p.Masked()
	ip, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil || !ip.Is4() || !p.Contains(ip) {
		return false
	}
	netU32 := addrToUint32(p.Addr())
	bcastU32 := netU32 + (uint32(1) << (32 - p.Bits())) - 1
	ipU32 := addrToUint32(ip)
	return ipU32 > netU32 && ipU32 < bcastU32
}

// Allocate picks an unused host IP inside cidrStr. If preferred is provided, it validates and uses it.
func Allocate(cidrStr string, used []string, preferred string) (string, error) {
	info, err := Validate(cidrStr)
	if err != nil {
		return "", err
	}
	usedSet := make(map[uint32]struct{}, len(used))
	for _, u := range used {
		if ip, err := netip.ParseAddr(strings.TrimSpace(u)); err == nil && ip.Is4() {
			usedSet[addrToUint32(ip)] = struct{}{}
		}
	}

	p := netip.MustParsePrefix(info.CIDR)
	netU32 := addrToUint32(p.Addr())
	firstU32 := netU32 + 1
	lastU32 := netU32 + info.UsableHosts

	if pref := strings.TrimSpace(preferred); pref != "" {
		ip, err := netip.ParseAddr(pref)
		if err != nil || !ip.Is4() {
			return "", fmt.Errorf("invalid preferred IP %q", preferred)
		}
		v := addrToUint32(ip)
		if v < firstU32 || v > lastU32 {
			return "", fmt.Errorf("IP %s is outside usable range of %s (%s-%s)", pref, info.CIDR, info.FirstHost, info.LastHost)
		}
		if _, taken := usedSet[v]; taken {
			return "", fmt.Errorf("IP %s is already allocated", pref)
		}
		return ip.String(), nil
	}

	// Start auto-allocation from .10 on larger subnets so .1-.9 stay clean for manual servers.
	start := firstU32
	if info.UsableHosts >= 30 {
		start = netU32 + 10
	}
	for v := start; v <= lastU32; v++ {
		if _, taken := usedSet[v]; !taken {
			return uint32ToAddr(v).String(), nil
		}
	}
	for v := firstU32; v < start; v++ {
		if _, taken := usedSet[v]; !taken {
			return uint32ToAddr(v).String(), nil
		}
	}
	return "", fmt.Errorf("subnet %s has no free IP addresses", info.CIDR)
}

func classifyPrivatePrefix(p netip.Prefix) string {
	switch {
	case prefixContainedIn(p, rfc1918A):
		return "RFC1918-10/8"
	case prefixContainedIn(p, rfc1918B):
		return "RFC1918-172.16/12"
	case prefixContainedIn(p, rfc1918C):
		return "RFC1918-192.168/16"
	case prefixContainedIn(p, rfc6598):
		return "RFC6598-CGNAT"
	default:
		return ""
	}
}

func prefixContainedIn(child, parent netip.Prefix) bool {
	return child.Bits() >= parent.Bits() && parent.Contains(child.Addr())
}

func addrToUint32(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func uint32ToAddr(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}
