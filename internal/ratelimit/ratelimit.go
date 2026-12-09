// Package ratelimit implements small in-memory sliding-window limiters for
// public scans and admin login attempts.
package ratelimit

import (
	"sync"
	"time"
)

// Limiter is a per-key sliding window.
type Limiter struct {
	mu      sync.Mutex
	entries map[string]*entry
	limit   int
	window  time.Duration
	maxKeys int
	now     func() time.Time
}

type entry struct {
	times []time.Time
}

// New creates a limiter allowing limit events per window per key.
func New(limit int, window time.Duration) *Limiter {
	return &Limiter{
		entries: make(map[string]*entry),
		limit:   limit,
		window:  window,
		maxKeys: 100000,
		now:     time.Now,
	}
}

// Allow reports whether another event is allowed for key. It does not record
// the event; call Record when the event occurs.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	e := l.entries[key]
	if e == nil {
		if len(l.entries) >= l.maxKeys {
			l.cleanupLocked(now)
			if len(l.entries) >= l.maxKeys {
				return false, l.window
			}
		}
		return true, 0
	}
	e.times = trim(e.times, now.Add(-l.window))
	if len(e.times) < l.limit {
		return true, 0
	}
	wait := e.times[0].Add(l.window).Sub(now)
	if wait < 0 {
		wait = 0
	}
	return false, wait
}

// Record adds an event for key.
func (l *Limiter) Record(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.entries) >= l.maxKeys {
		l.cleanupLocked(now)
		if len(l.entries) >= l.maxKeys {
			// Fail closed for new keys under memory pressure rather than
			// growing without a bound.
			return
		}
	}
	e := l.entries[key]
	if e == nil {
		e = &entry{}
		l.entries[key] = e
	}
	e.times = append(trim(e.times, now.Add(-l.window)), now)
}

// Reset forgets all events for key, for example after a successful login.
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	delete(l.entries, key)
	l.mu.Unlock()
}

// Cleanup removes stale keys. Call it periodically.
func (l *Limiter) Cleanup() {
	l.mu.Lock()
	l.cleanupLocked(l.now())
	l.mu.Unlock()
}

func (l *Limiter) cleanupLocked(now time.Time) {
	cutoff := now.Add(-l.window)
	for k, e := range l.entries {
		e.times = trim(e.times, cutoff)
		if len(e.times) == 0 {
			delete(l.entries, k)
		}
	}
}

func trim(times []time.Time, cutoff time.Time) []time.Time {
	i := 0
	for i < len(times) && times[i].Before(cutoff) {
		i++
	}
	if i == 0 {
		return times
	}
	return times[i:]
}

// Bool is a counted limiter with a separate failure-only mode used by the
// admin login form. Successful logins reset the key.
type Login struct {
	mu       sync.Mutex
	failures map[string][]time.Time
	limit    int
	window   time.Duration
	now      func() time.Time
}

// NewLogin creates a failed-attempt limiter.
func NewLogin(limit int, window time.Duration) *Login {
	return &Login{failures: make(map[string][]time.Time), limit: limit, window: window, now: time.Now}
}

// Allowed reports whether key has remaining failures.
func (l *Login) Allowed(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	times := trim(l.failures[key], now.Add(-l.window))
	if len(times) > 0 {
		l.failures[key] = times
	} else {
		delete(l.failures, key)
	}
	if len(times) < l.limit {
		return true, 0
	}
	wait := times[0].Add(l.window).Sub(now)
	if wait < 0 {
		wait = 0
	}
	return false, wait
}

// Fail records a failed attempt.
func (l *Login) Fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.failures) > 100000 {
		return
	}
	l.failures[key] = append(trim(l.failures[key], now.Add(-l.window)), now)
}

// Reset clears failures after a successful login.
func (l *Login) Reset(key string) {
	l.mu.Lock()
	delete(l.failures, key)
	l.mu.Unlock()
}
