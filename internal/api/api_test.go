package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sijba-it/klopf/internal/api"
	"github.com/sijba-it/klopf/internal/attest"
	"github.com/sijba-it/klopf/internal/crypt"
	"github.com/sijba-it/klopf/internal/provider"
	"github.com/sijba-it/klopf/internal/store"
)

func setup(t *testing.T, v attest.Verifier, lim api.Limits) (*httptest.Server, *provider.Mock, string) {
	t.Helper()
	k, _ := crypt.GenerateKey("k1", "aes-256-gcm")
	ring, err := crypt.ParseKeyring(k)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	st, _ := store.Open(dir, ring)
	m := &provider.Mock{}
	s := api.New(api.Config{PublicURL: "https://push.example", Limits: lim}, st, provider.Router{"apns": m}, v)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return ts, m, dir
}

func do(t *testing.T, method, url, auth string, body any) (int, map[string]any) {
	t.Helper()
	var rd *bytes.Reader
	b, _ := json.Marshal(body)
	rd = bytes.NewReader(b)
	req, _ := http.NewRequest(method, url, rd)
	if auth != "" {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func register(t *testing.T, ts *httptest.Server) (id, manage string) {
	t.Helper()
	_, c := do(t, "POST", ts.URL+"/v1/challenge", "", nil)
	code, r := do(t, "POST", ts.URL+"/v1/register", "", map[string]any{
		"platform": "apns", "token": "devtoken", "app_id": "eu.sijba.app", "challenge": c["challenge"],
		"meta": map[string]any{"name": "Roberts iPhone", "anything": []int{1, 2}},
	})
	if code != 201 {
		t.Fatalf("register: %d %v", code, r)
	}
	if !strings.HasPrefix(r["url"].(string), "https://push.example/p/") {
		t.Fatalf("url %v", r["url"])
	}
	return r["id"].(string), r["manage_token"].(string)
}

func TestFlow(t *testing.T) {
	ts, m, dir := setup(t, attest.Dev{}, api.Limits{})
	id, manage := register(t, ts)

	if code, _ := do(t, "POST", ts.URL+"/p/"+id, "", map[string]any{"title": "Hi", "body": "fertig"}); code != 202 {
		t.Fatalf("push: %d", code)
	}
	if len(m.Sent) != 1 || m.Sent[0].Body != "fertig" {
		t.Fatalf("sent %+v", m.Sent)
	}
	// revoke needs the manage token, and the push id itself is not enough
	if code, _ := do(t, "DELETE", ts.URL+"/p/"+id, id, nil); code != 401 {
		t.Fatalf("revoke with id: %d", code)
	}
	// nothing on disk is plaintext or reveals the id / token
	filepath.Walk(dir, func(p string, i os.FileInfo, err error) error {
		if err == nil && !i.IsDir() {
			b, _ := os.ReadFile(p)
			for _, secret := range []string{"devtoken", id, manage, "Roberts iPhone"} {
				if strings.Contains(string(b)+p, secret) {
					t.Errorf("%s leaks %q", p, secret)
				}
			}
		}
		return nil
	})
	if code, _ := do(t, "DELETE", ts.URL+"/p/"+id, manage, nil); code != 204 {
		t.Fatalf("revoke: %d", code)
	}
	if code, _ := do(t, "POST", ts.URL+"/p/"+id, "", map[string]any{"title": "x"}); code != 404 {
		t.Fatalf("after revoke: %d", code)
	}
}

func TestDeadTokenRemovesEndpoint(t *testing.T) {
	ts, m, _ := setup(t, attest.Dev{}, api.Limits{})
	id, _ := register(t, ts)
	m.Fail = provider.ErrInvalidToken
	if code, _ := do(t, "POST", ts.URL+"/p/"+id, "", map[string]any{"title": "x"}); code != 410 {
		t.Fatalf("want 410, got %d", code)
	}
	m.Fail = nil
	if code, _ := do(t, "POST", ts.URL+"/p/"+id, "", map[string]any{"title": "x"}); code != 404 {
		t.Fatalf("endpoint should be gone, got %d", code)
	}
}

func TestChallengeIsSingleUse(t *testing.T) {
	ts, _, _ := setup(t, attest.Dev{}, api.Limits{})
	_, c := do(t, "POST", ts.URL+"/v1/challenge", "", nil)
	body := map[string]any{"platform": "apns", "token": "t", "app_id": "a", "challenge": c["challenge"]}
	if code, _ := do(t, "POST", ts.URL+"/v1/register", "", body); code != 201 {
		t.Fatal(code)
	}
	if code, _ := do(t, "POST", ts.URL+"/v1/register", "", body); code != 400 {
		t.Fatalf("replayed challenge accepted: %d", code)
	}
}

func TestFailsClosedWithoutVerifier(t *testing.T) {
	ts, _, _ := setup(t, attest.Registry{"apns": attest.Apple{}}, api.Limits{})
	_, c := do(t, "POST", ts.URL+"/v1/challenge", "", nil)
	code, _ := do(t, "POST", ts.URL+"/v1/register", "", map[string]any{
		"platform": "apns", "token": "t", "app_id": "a", "challenge": c["challenge"]})
	if code != 501 {
		t.Fatalf("want 501 (not implemented), got %d", code)
	}
}

func TestPushRateLimit(t *testing.T) {
	ts, _, _ := setup(t, attest.Dev{}, api.Limits{RegisterPerHour: 100, PushPerMinute: 2})
	id, _ := register(t, ts)
	var last int
	for i := 0; i < 3; i++ {
		last, _ = do(t, "POST", ts.URL+"/p/"+id, "", map[string]any{"title": "x"})
	}
	if last != 429 {
		t.Fatalf("want 429, got %d", last)
	}
}
