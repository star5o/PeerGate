package server

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// loginRateLimiter enforces sliding-window brute-force protection per IP and per username.
type loginRateLimiter struct {
	mu          sync.Mutex
	maxAttempts int
	window      time.Duration
	lockout     time.Duration
	buckets     map[string]*attemptBucket
	nowFn       func() time.Time
}

type attemptBucket struct {
	failures    []time.Time
	lockedUntil time.Time
}

func newLoginRateLimiter(maxAttempts int, window, lockout time.Duration) *loginRateLimiter {
	return &loginRateLimiter{
		maxAttempts: maxAttempts,
		window:      window,
		lockout:     lockout,
		buckets:     make(map[string]*attemptBucket),
		nowFn:       time.Now,
	}
}

// Check returns (allowed, retryAfterSeconds) for the given keys (e.g. "ip:1.2.3.4", "user:admin").
func (l *loginRateLimiter) Check(keys ...string) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.nowFn()
	maxRetry := 0
	for _, k := range keys {
		if k == "" {
			continue
		}
		b, ok := l.buckets[k]
		if !ok {
			continue
		}
		if now.Before(b.lockedUntil) {
			sec := int(b.lockedUntil.Sub(now).Seconds()) + 1
			if sec > maxRetry {
				maxRetry = sec
			}
		}
	}
	if maxRetry > 0 {
		return false, maxRetry
	}
	return true, 0
}

// RecordFailure records a failed authentication attempt and locks the key if threshold is reached.
func (l *loginRateLimiter) RecordFailure(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.nowFn()
	cutoff := now.Add(-l.window)

	// Bound memory size if attacked from huge IP botnets.
	if len(l.buckets) > 4096 {
		for k, b := range l.buckets {
			if now.After(b.lockedUntil) && (len(b.failures) == 0 || b.failures[len(b.failures)-1].Before(cutoff)) {
				delete(l.buckets, k)
			}
		}
	}

	for _, k := range keys {
		if k == "" {
			continue
		}
		b, ok := l.buckets[k]
		if !ok {
			b = &attemptBucket{}
			l.buckets[k] = b
		}
		pruned := b.failures[:0]
		for _, ts := range b.failures {
			if ts.After(cutoff) {
				pruned = append(pruned, ts)
			}
		}
		pruned = append(pruned, now)
		b.failures = pruned
		if len(b.failures) >= l.maxAttempts {
			b.lockedUntil = now.Add(l.lockout)
			b.failures = b.failures[:0]
		}
	}
}

// Reset clears failure history on successful login.
func (l *loginRateLimiter) Reset(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		delete(l.buckets, k)
	}
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if first != "" {
			return first
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}
