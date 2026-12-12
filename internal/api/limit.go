package api

import (
	"sync"
	"time"
)

// Limits are per-key rate limits (in-memory; a restart resets them).
type Limits struct {
	RegisterPerHour int // per client IP
	PushPerMinute   int // per endpoint
}

var DefaultLimits = Limits{RegisterPerHour: 20, PushPerMinute: 30}

type bucket struct {
	start time.Time
	n     int
}

type limiter struct {
	mu sync.Mutex
	b  map[string]*bucket
}

func newLimiter() *limiter { return &limiter{b: map[string]*bucket{}} }

// allow is a fixed-window counter: simple, and good enough to stop floods.
func (l *limiter) allow(key string, max int, window time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if len(l.b) > 200000 {
		for k, v := range l.b {
			if now.Sub(v.start) > time.Hour {
				delete(l.b, k)
			}
		}
	}
	b := l.b[key]
	if b == nil || now.Sub(b.start) >= window {
		l.b[key] = &bucket{start: now, n: 1}
		return true
	}
	b.n++
	return b.n <= max
}
