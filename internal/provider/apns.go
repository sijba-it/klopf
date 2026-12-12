package provider

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// APNs sends through Apple's HTTP/2 provider API with token-based (.p8) auth.
type APNs struct {
	KeyID, TeamID string
	key           *ecdsa.PrivateKey
	// BaseURL overrides the endpoints (tests). Empty: production/sandbox by Target.Env.
	BaseURL string
	Client  *http.Client

	mu    sync.Mutex
	jwt   string
	jwtAt time.Time
}

func NewAPNs(p8PEM []byte, keyID, teamID string) (*APNs, error) {
	blk, _ := pem.Decode(p8PEM)
	if blk == nil {
		return nil, errors.New("apns: key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("apns: %w", err)
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("apns: key is not an EC key")
	}
	return &APNs{KeyID: keyID, TeamID: teamID, key: ec, Client: &http.Client{Timeout: 15 * time.Second}}, nil
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// token returns a provider token, refreshed before Apple's 60 minute limit (and not more often
// than every 20 minutes, which Apple also requires).
func (a *APNs) token() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.jwt != "" && time.Since(a.jwtAt) < 40*time.Minute {
		return a.jwt, nil
	}
	hdr, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": a.KeyID})
	cl, _ := json.Marshal(map[string]any{"iss": a.TeamID, "iat": time.Now().Unix()})
	in := b64(hdr) + "." + b64(cl)
	h := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, a.key, h[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	a.jwt, a.jwtAt = in+"."+b64(sig), time.Now()
	return a.jwt, nil
}

func (a *APNs) Send(ctx context.Context, t Target, n Notification) error {
	jwt, err := a.token()
	if err != nil {
		return err
	}
	base := a.BaseURL
	if base == "" {
		base = "https://api.push.apple.com"
		if t.Env == "sandbox" {
			base = "https://api.sandbox.push.apple.com"
		}
	}
	aps := map[string]any{"alert": map[string]string{"title": n.Title, "body": n.Body}}
	if n.Sound != "" {
		aps["sound"] = n.Sound
	} else {
		aps["sound"] = "default"
	}
	payload := map[string]any{"aps": aps}
	for k, v := range n.Data { // app-specific keys, never override "aps"
		if k != "aps" {
			payload[k] = v
		}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/3/device/"+t.Token, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("authorization", "bearer "+jwt)
	req.Header.Set("apns-topic", t.AppID)
	req.Header.Set("apns-push-type", "alert")
	if n.CollapseID != "" {
		req.Header.Set("apns-collapse-id", n.CollapseID)
	}
	if n.Priority == "normal" {
		req.Header.Set("apns-priority", "5")
	}
	resp, err := a.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	var e struct {
		Reason string `json:"reason"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = json.Unmarshal(b, &e)
	switch {
	case resp.StatusCode == http.StatusGone, e.Reason == "BadDeviceToken", e.Reason == "Unregistered", e.Reason == "DeviceTokenNotForTopic":
		return ErrInvalidToken
	}
	return fmt.Errorf("apns: %d %s", resp.StatusCode, e.Reason)
}
