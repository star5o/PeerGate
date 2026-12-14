package cidr

import (
	"strings"
	"testing"
)

func TestValidateCustomPrivateCIDRs(t *testing.T) {
	valid := []struct {
		in      string
		want    string
		hosts   uint32
		hasWarn bool
	}{
		{"10.8.0.0/24", "10.8.0.0/24", 254, false},
		{"10.8.0.55/24", "10.8.0.0/24", 254, false}, // normalizes host bits
		{"172.26.0.0/24", "172.26.0.0/24", 254, false},
		{"192.168.55.0/24", "192.168.55.0/24", 254, false},
		{"192.168.1.0/24", "192.168.1.0/24", 254, true}, // home router overlap warning
		{"100.88.0.0/24", "100.88.0.0/24", 254, false},  // CGNAT
		{"10.9.0.0/16", "10.9.0.0/16", 65534, false},
		{"10.9.0.0/29", "10.9.0.0/29", 6, false},
	}
	for _, tc := range valid {
		info, err := Validate(tc.in)
		if err != nil {
			t.Fatalf("Validate(%q) unexpected error: %v", tc.in, err)
		}
		if info.CIDR != tc.want || info.UsableHosts != tc.hosts {
			t.Fatalf("Validate(%q) got %+v, want cidr=%s hosts=%d", tc.in, info, tc.want, tc.hosts)
		}
		if tc.hasWarn && info.Warning == "" {
			t.Fatalf("Validate(%q) expected conflict warning, got empty", tc.in)
		}
		if !tc.hasWarn && info.Warning != "" {
			t.Fatalf("Validate(%q) unexpected warning: %s", tc.in, info.Warning)
		}
	}

	invalid := []string{
		"",
		"8.8.8.0/24",       // public
		"1.1.1.0/24",       // public
		"172.32.0.0/24",    // outside 172.16/12
		"10.0.0.0/8",       // prefix too large (< /16)
		"10.8.0.0/30",      // prefix too small (> /29)
		"fd00::/64",        // IPv6
		"not-a-cidr",
	}
	for _, bad := range invalid {
		if _, err := Validate(bad); err == nil {
			t.Fatalf("Validate(%q) expected error, got nil", bad)
		}
	}
}

func TestAllocate(t *testing.T) {
	ip1, err := Allocate("172.27.0.0/24", nil, "")
	if err != nil || ip1 != "172.27.0.10" {
		t.Fatalf("first auto IP got %q err=%v, want 172.27.0.10", ip1, err)
	}
	ip2, err := Allocate("172.27.0.0/24", []string{"172.27.0.10"}, "172.27.0.15")
	if err != nil || ip2 != "172.27.0.15" {
		t.Fatalf("preferred IP got %q err=%v", ip2, err)
	}
	if _, err := Allocate("172.27.0.0/24", []string{"172.27.0.15"}, "172.27.0.15"); err == nil {
		t.Fatal("expected duplicate IP error")
	}
	if _, err := Allocate("172.27.0.0/24", nil, "10.8.0.15"); err == nil || !strings.Contains(err.Error(), "outside usable range") {
		t.Fatalf("expected outside range error, got %v", err)
	}
}
