package ratelimit

import (
	"testing"
	"time"
)

func TestLimiterSlidingWindow(t *testing.T) {
	l := New(2, time.Minute)
	now := time.Unix(1000, 0)
	l.now = func() time.Time { return now }

	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("first event should be allowed")
	}
	l.Record("a")
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("second event should be allowed")
	}
	l.Record("a")
	if ok, wait := l.Allow("a"); ok || wait <= 0 {
		t.Fatalf("third event should be limited with a wait, got ok=%v wait=%v", ok, wait)
	}
	now = now.Add(time.Minute + time.Second)
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("event should be allowed after the window")
	}
	if ok, _ := l.Allow("b"); !ok {
		t.Fatal("independent keys should not share a bucket")
	}
}

func TestLoginLimiter(t *testing.T) {
	l := NewLogin(2, time.Minute)
	now := time.Unix(2000, 0)
	l.now = func() time.Time { return now }
	l.Fail("ip")
	l.Fail("ip")
	if ok, wait := l.Allowed("ip"); ok || wait <= 0 {
		t.Fatalf("expected throttling, got ok=%v wait=%v", ok, wait)
	}
	l.Reset("ip")
	if ok, _ := l.Allowed("ip"); !ok {
		t.Fatal("reset should clear failures")
	}
}
