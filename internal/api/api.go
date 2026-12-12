// Package api is the relay's HTTP surface:
//
//	POST   /v1/challenge         -> {challenge}              single-use nonce for attestation
//	POST   /v1/register          -> {id, url, manage_token}  device registers (attested)
//	POST   /p/{id}               -> 202                      a Core pushes to the device behind id
//	PATCH  /p/{id}               -> 204   (manage token)     device token refreshed by the OS
//	DELETE /p/{id}               -> 204   (manage token)     revoke
//	GET    /healthz
package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sijba-it/klopf/internal/attest"
	"github.com/sijba-it/klopf/internal/provider"
	"github.com/sijba-it/klopf/internal/store"
)

const nsEndpoints = "endpoints"

// Endpoint is the stored record. Everything beyond the fixed fields is free-form JSON.
type Endpoint struct {
	Platform   string         `json:"platform"`
	Token      string         `json:"token"`
	AppID      string         `json:"app_id"`
	Env        string         `json:"env,omitempty"`
	ManageHash string         `json:"manage_hash"`
	Created    time.Time      `json:"created"`
	LastUsed   time.Time      `json:"last_used,omitzero"`
	Attest     map[string]any `json:"attest,omitempty"`
	Meta       map[string]any `json:"meta,omitempty"`
}

type Config struct {
	PublicURL string // https://push.sijba.eu, used in the URL handed to devices
	// ClientIPHeader names the header a trusted proxy sets to the real client address
	// (e.g. CF-Connecting-IP behind Cloudflare). Empty: use the connection's address.
	// Never point this at a header the client can set itself.
	ClientIPHeader string
	AllowedAppIDs  []string // empty = any app id (then the platform keys decide who can be pushed)
	Limits         Limits
}

type Server struct {
	cfg    Config
	store  *store.Store
	prov   provider.Provider
	attest attest.Verifier
	rl     *limiter

	mu         sync.Mutex
	challenges map[string]time.Time
}

func New(cfg Config, st *store.Store, p provider.Provider, v attest.Verifier) *Server {
	if cfg.Limits == (Limits{}) {
		cfg.Limits = DefaultLimits
	}
	return &Server{cfg: cfg, store: st, prov: p, attest: v, rl: newLimiter(), challenges: map[string]time.Time{}}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })
	mux.HandleFunc("POST /v1/challenge", s.challenge)
	mux.HandleFunc("POST /v1/register", s.register)
	mux.HandleFunc("POST /p/{id}", s.push)
	mux.HandleFunc("PATCH /p/{id}", s.update)
	mux.HandleFunc("DELETE /p/{id}", s.revoke)
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func readJSON(w http.ResponseWriter, r *http.Request, max int64, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, max))
	if err := dec.Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	return true
}

func (s *Server) clientIP(r *http.Request) string {
	if h := s.cfg.ClientIPHeader; h != "" {
		if v := strings.TrimSpace(strings.Split(r.Header.Get(h), ",")[0]); v != "" {
			return v
		}
	}
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return h
}

func randToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// idName is the on-disk name of an endpoint: a hash, so the files never reveal a usable id.
func idName(id string) string { h := sha256.Sum256([]byte(id)); return hex.EncodeToString(h[:]) }

func hashToken(t string) string { return idName("manage:" + t) }

func (s *Server) challenge(w http.ResponseWriter, r *http.Request) {
	if !s.rl.allow("ip:"+s.clientIP(r), s.cfg.Limits.RegisterPerHour, time.Hour) {
		fail(w, http.StatusTooManyRequests, "rate limited")
		return
	}
	c := randToken()
	s.mu.Lock()
	for k, t := range s.challenges { // drop expired
		if time.Since(t) > 5*time.Minute {
			delete(s.challenges, k)
		}
	}
	if len(s.challenges) > 100000 {
		s.mu.Unlock()
		fail(w, http.StatusServiceUnavailable, "busy")
		return
	}
	s.challenges[c] = time.Now()
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"challenge": c})
}

func (s *Server) takeChallenge(c string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.challenges[c]
	delete(s.challenges, c)
	return ok && time.Since(t) <= 5*time.Minute
}

type registerReq struct {
	Platform  string          `json:"platform"`
	Token     string          `json:"token"`
	AppID     string          `json:"app_id"`
	Env       string          `json:"env"`
	Challenge string          `json:"challenge"`
	Attest    json.RawMessage `json:"attest"`
	Meta      map[string]any  `json:"meta"`
}

func (s *Server) appAllowed(id string) bool {
	if len(s.cfg.AllowedAppIDs) == 0 {
		return true
	}
	for _, a := range s.cfg.AllowedAppIDs {
		if a == id {
			return true
		}
	}
	return false
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	if !s.rl.allow("ip:"+s.clientIP(r), s.cfg.Limits.RegisterPerHour, time.Hour) {
		fail(w, http.StatusTooManyRequests, "rate limited")
		return
	}
	var req registerReq
	if !readJSON(w, r, 64<<10, &req) {
		return
	}
	if req.Platform == "" || req.Token == "" || req.AppID == "" || len(req.Token) > 4096 || len(req.AppID) > 256 {
		fail(w, http.StatusBadRequest, "platform, token and app_id are required")
		return
	}
	if !s.appAllowed(req.AppID) {
		fail(w, http.StatusForbidden, "app_id not served by this relay")
		return
	}
	if !s.takeChallenge(req.Challenge) {
		fail(w, http.StatusBadRequest, "unknown or expired challenge")
		return
	}
	facts, err := s.attest.Verify(r.Context(), attest.Request{
		Platform: req.Platform, AppID: req.AppID, Token: req.Token, Env: req.Env,
		Challenge: []byte(req.Challenge), Evidence: req.Attest,
	})
	if err != nil {
		if errors.Is(err, attest.ErrNotImplemented) {
			fail(w, http.StatusNotImplemented, err.Error())
			return
		}
		log.Printf("attestation failed (%s %s): %v", req.Platform, req.AppID, err)
		fail(w, http.StatusUnauthorized, "attestation failed")
		return
	}
	id, manage := randToken(), randToken()
	ep := Endpoint{
		Platform: req.Platform, Token: req.Token, AppID: req.AppID, Env: req.Env,
		ManageHash: hashToken(manage), Created: time.Now().UTC(), Attest: facts, Meta: req.Meta,
	}
	if err := s.store.Put(nsEndpoints, idName(id), ep); err != nil {
		log.Printf("store: %v", err)
		fail(w, http.StatusInternalServerError, "storage error")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{
		"id": id, "url": strings.TrimRight(s.cfg.PublicURL, "/") + "/p/" + id, "manage_token": manage,
	})
}

func (s *Server) load(w http.ResponseWriter, id string) (Endpoint, bool) {
	var ep Endpoint
	if err := s.store.Get(nsEndpoints, idName(id), &ep); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(w, http.StatusNotFound, "unknown endpoint")
		} else {
			log.Printf("store: %v", err)
			fail(w, http.StatusInternalServerError, "storage error")
		}
		return ep, false
	}
	return ep, true
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func (s *Server) authManage(w http.ResponseWriter, r *http.Request, ep Endpoint) bool {
	if t := bearer(r); t == "" || subtle.ConstantTimeCompare([]byte(hashToken(t)), []byte(ep.ManageHash)) != 1 {
		fail(w, http.StatusUnauthorized, "manage token required")
		return false
	}
	return true
}

func (s *Server) push(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.rl.allow("ep:"+id, s.cfg.Limits.PushPerMinute, time.Minute) {
		w.Header().Set("Retry-After", "60")
		fail(w, http.StatusTooManyRequests, "rate limited")
		return
	}
	var n provider.Notification
	if !readJSON(w, r, 4<<10, &n) {
		return
	}
	if len(n.Title) > 200 || len(n.Body) > 1000 || (n.Title == "" && n.Body == "") {
		fail(w, http.StatusBadRequest, "title/body empty or too long")
		return
	}
	ep, ok := s.load(w, id)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	err := s.prov.Send(ctx, provider.Target{Platform: ep.Platform, Token: ep.Token, AppID: ep.AppID, Env: ep.Env}, n)
	switch {
	case errors.Is(err, provider.ErrInvalidToken):
		_ = s.store.Delete(nsEndpoints, idName(id))
		fail(w, http.StatusGone, "device is gone; endpoint removed")
	case err != nil:
		log.Printf("push failed (%s): %v", ep.Platform, err)
		fail(w, http.StatusBadGateway, "delivery failed")
	default:
		w.WriteHeader(http.StatusAccepted)
	}
}

func (s *Server) update(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ep, ok := s.load(w, id)
	if !ok || !s.authManage(w, r, ep) {
		return
	}
	var req struct {
		Token string         `json:"token"`
		Meta  map[string]any `json:"meta"`
	}
	if !readJSON(w, r, 16<<10, &req) {
		return
	}
	if req.Token != "" {
		if len(req.Token) > 4096 {
			fail(w, http.StatusBadRequest, "token too long")
			return
		}
		ep.Token = req.Token
	}
	if req.Meta != nil {
		ep.Meta = req.Meta
	}
	if err := s.store.Put(nsEndpoints, idName(id), ep); err != nil {
		fail(w, http.StatusInternalServerError, "storage error")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ep, ok := s.load(w, id)
	if !ok || !s.authManage(w, r, ep) {
		return
	}
	if err := s.store.Delete(nsEndpoints, idName(id)); err != nil {
		fail(w, http.StatusInternalServerError, "storage error")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
