package hosts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHostsSyncAndRemovePreservesUserEntries(t *testing.T) {
	dir := t.TempDir()
	hp := filepath.Join(dir, "hosts")
	orig := "127.0.0.1 localhost\n::1 localhost\n192.168.1.10 nas.local\n"
	if err := os.WriteFile(hp, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}

	entries := []Entry{
		{IP: "10.8.0.13", Name: "A100_Server"},
		{IP: "10.8.0.15", Name: "gpu-01"},
		{IP: "10.8.0.16", Name: "gpu-01"}, // duplicate name disambiguated
		{IP: "10.8.0.99", Name: "localhost"},
	}
	if err := Sync(hp, "pg", entries); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}
	gotB, err := os.ReadFile(hp)
	if err != nil {
		t.Fatal(err)
	}
	got := string(gotB)
	for _, want := range []string{
		"127.0.0.1 localhost",
		"192.168.1.10 nas.local",
		"10.8.0.13 a100-server.pg a100-server",
		"10.8.0.15 gpu-01.pg gpu-01",
		"10.8.0.16 gpu-01-2.pg gpu-01-2",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q in hosts output:\n%s", want, got)
		}
	}
	if strings.Contains(got, "10.8.0.99") {
		t.Fatalf("localhost label should have been skipped:\n%s", got)
	}

	// Re-sync with updated IP must replace cleanly without duplicating blocks.
	if err := Sync(hp, "pg", []Entry{{IP: "10.99.0.13", Name: "A100_Server"}}); err != nil {
		t.Fatalf("second Sync failed: %v", err)
	}
	gotB2, _ := os.ReadFile(hp)
	got2 := string(gotB2)
	if strings.Count(got2, beginMarker) != 1 || strings.Contains(got2, "10.8.0.13") || !strings.Contains(got2, "10.99.0.13 a100-server.pg") {
		t.Fatalf("unexpected re-sync output:\n%s", got2)
	}

	// Remove must restore original content cleanly.
	if err := Remove(hp); err != nil {
		t.Fatalf("Remove failed: %v", err)
	}
	gotB3, _ := os.ReadFile(hp)
	if string(gotB3) != orig {
		t.Fatalf("expected restored original hosts:\nwant:\n%q\ngot:\n%q", orig, string(gotB3))
	}
}
