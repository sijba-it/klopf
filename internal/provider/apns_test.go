package provider_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sijba-it/klopf/internal/provider"
)

func testKey(t *testing.T) []byte {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func TestAPNsRequestShapeAndInvalidToken(t *testing.T) {
	var gotPath, gotTopic, gotAuth, gotCollapse string
	var body map[string]any
	status := 200
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotTopic, gotAuth, gotCollapse = r.URL.Path, r.Header.Get("apns-topic"), r.Header.Get("authorization"), r.Header.Get("apns-collapse-id")
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &body)
		w.WriteHeader(status)
		if status != 200 {
			io.WriteString(w, `{"reason":"BadDeviceToken"}`)
		}
	}))
	defer srv.Close()
	a, err := provider.NewAPNs(testKey(t), "KEYID", "TEAMID")
	if err != nil {
		t.Fatal(err)
	}
	a.BaseURL, a.Client = srv.URL, srv.Client()
	tg := provider.Target{Platform: "apns", Token: "abc", AppID: "eu.sijba.app"}
	n := provider.Notification{Title: "T", Body: "B", CollapseID: "c1", Data: map[string]any{"channel": "x", "aps": "evil"}}
	if err := a.Send(context.Background(), tg, n); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/3/device/abc" || gotTopic != "eu.sijba.app" || gotCollapse != "c1" || !strings.HasPrefix(gotAuth, "bearer ") || strings.Count(gotAuth, ".") != 2 {
		t.Fatalf("bad request: %s %s %s %s", gotPath, gotTopic, gotCollapse, gotAuth)
	}
	if _, ok := body["aps"].(map[string]any); !ok || body["channel"] != "x" {
		t.Fatalf("payload %v", body)
	}
	status = 400
	if err := a.Send(context.Background(), tg, n); err != provider.ErrInvalidToken {
		t.Fatalf("want ErrInvalidToken, got %v", err)
	}
}
