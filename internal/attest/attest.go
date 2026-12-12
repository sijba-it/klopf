// Package attest verifies that a registration comes from a genuine install of the app:
// App Attest on iOS, Play Integrity on Android. Verifiers are pluggable and the relay fails
// closed: without a working verifier (or an explicit dev mode) it refuses to register devices.
package attest

import (
	"context"
	"encoding/json"
	"errors"
)

var ErrNotImplemented = errors.New("attestation verifier not implemented for this platform")

// Request is a registration to be verified. Evidence is platform-specific JSON from the app.
type Request struct {
	Platform  string          `json:"platform"`
	AppID     string          `json:"app_id"`
	Token     string          `json:"token"`
	Challenge []byte          `json:"-"` // server-issued, single use
	Evidence  json.RawMessage `json:"attest"`
}

// Verifier returns free-form facts to store with the endpoint (key id, counter, ...).
type Verifier interface {
	Verify(ctx context.Context, r Request) (map[string]any, error)
}

// Registry maps platform -> verifier.
type Registry map[string]Verifier

func (r Registry) Verify(ctx context.Context, req Request) (map[string]any, error) {
	v, ok := r[req.Platform]
	if !ok {
		return nil, ErrNotImplemented
	}
	return v.Verify(ctx, req)
}

// Dev accepts everything and records that it did. Only for local development.
type Dev struct{}

func (Dev) Verify(context.Context, Request) (map[string]any, error) {
	return map[string]any{"mode": "dev", "verified": false}, nil
}

// Apple is the App Attest verifier. TODO: CBOR attestation object, x5c chain to Apple's App
// Attestation root, nonce = SHA256(authData || SHA256(challenge)), credCert key id check,
// rpIdHash = SHA256(appID), counter = 0, aaguid, then store the public key + counter.
type Apple struct{}

func (Apple) Verify(context.Context, Request) (map[string]any, error) { return nil, ErrNotImplemented }

// Google is the Play Integrity verifier. TODO: decodeIntegrityToken via the Play Integrity API,
// check package name, nonce (challenge), app/device verdicts.
type Google struct{}

func (Google) Verify(context.Context, Request) (map[string]any, error) { return nil, ErrNotImplemented }
