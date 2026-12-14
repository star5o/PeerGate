package server

import (
	"testing"
	"time"
)

func TestLoginRateLimiterBlocksAndRecovers(t *testing.T) {
	now := time.Now()
	rl := newLoginRateLimiter(3, 5*time.Minute, 2*time.Minute)
	rl.nowFn = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		if ok, _ := rl.Check("ip:1.2.3.4", "user:alice"); !ok {
			t.Fatalf("attempt %d should be allowed", i+1)
		}
		rl.RecordFailure("ip:1.2.3.4", "user:alice")
	}

	if ok, retry := rl.Check("ip:1.2.3.4", "user:alice"); ok || retry <= 0 {
		t.Fatalf("expected lockout after 3 failures, got ok=%v retry=%d", ok, retry)
	}

	// Still locked for another username from the same IP.
	if ok, _ := rl.Check("ip:1.2.3.4", "user:bob"); ok {
		t.Fatal("expected IP lockout to protect other usernames")
	}

	// Advance past lockout window -> recovers cleanly.
	now = now.Add(3 * time.Minute)
	if ok, _ := rl.Check("ip:1.2.3.4", "user:alice"); !ok {
		t.Fatal("expected lockout to expire after duration")
	}

	// Reset clears failures.
	rl.RecordFailure("ip:1.2.3.4")
	rl.Reset("ip:1.2.3.4")
	if ok, _ := rl.Check("ip:1.2.3.4"); !ok {
		t.Fatal("expected clean state after Reset")
	}
}
