package provider

import (
	"context"
	"log"
	"sync"
)

// Mock records notifications instead of sending them (development, tests).
type Mock struct {
	mu   sync.Mutex
	Sent []Notification
	// Fail makes Send return this error (e.g. ErrInvalidToken) when set.
	Fail error
}

func (m *Mock) Send(_ context.Context, t Target, n Notification) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Fail != nil {
		return m.Fail
	}
	m.Sent = append(m.Sent, n)
	log.Printf("mock push -> %s/%s: %q", t.Platform, t.AppID, n.Title)
	return nil
}
