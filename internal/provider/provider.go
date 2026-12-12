// Package provider delivers a notification to a platform push service (APNs, FCM, ...).
package provider

import (
	"context"
	"errors"
)

// ErrInvalidToken means the platform says this device token is dead (uninstalled, expired):
// the endpoint should be removed.
var ErrInvalidToken = errors.New("device token no longer valid")

// Target is what a provider needs to know about a device.
type Target struct {
	Platform string
	Token    string
	AppID    string // APNs topic / FCM app
	Env      string // "sandbox" | "production" (APNs)
}

// Notification is the platform-neutral message. Data is free-form JSON for the app.
type Notification struct {
	Title      string         `json:"title"`
	Body       string         `json:"body"`
	Data       map[string]any `json:"data,omitempty"`
	CollapseID string         `json:"collapse_id,omitempty"`
	Priority   string         `json:"priority,omitempty"` // "normal" | "high"
	Sound      string         `json:"sound,omitempty"`
}

type Provider interface {
	Send(ctx context.Context, t Target, n Notification) error
}

// Router picks the provider by platform.
type Router map[string]Provider

func (r Router) Send(ctx context.Context, t Target, n Notification) error {
	p, ok := r[t.Platform]
	if !ok {
		return errors.New("no provider for platform " + t.Platform)
	}
	return p.Send(ctx, t, n)
}
