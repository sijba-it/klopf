// klopf: a small, general push gateway. Devices register themselves (attested) and get
// an opaque endpoint; whoever holds the endpoint can push to that device, nobody learns the real
// device token. File storage only, always encrypted at rest.
//
//	klopf serve        run the HTTP server (default)
//	klopf reencrypt    rewrite all files with the active key/algorithm
//	klopf genkey [kid] [alg]   print a new STORE_KEYS entry
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sijba-it/klopf/internal/api"
	"github.com/sijba-it/klopf/internal/attest"
	"github.com/sijba-it/klopf/internal/crypt"
	"github.com/sijba-it/klopf/internal/provider"
	"github.com/sijba-it/klopf/internal/store"
)

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v, err := strconv.Atoi(env(k, "")); err == nil {
		return v
	}
	return def
}

func main() {
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	if cmd == "genkey" {
		kid, alg := "k1", "aes-256-gcm"
		if len(os.Args) > 2 {
			kid = os.Args[2]
		}
		if len(os.Args) > 3 {
			alg = os.Args[3]
		}
		k, err := crypt.GenerateKey(kid, alg)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(k)
		return
	}

	ring, err := crypt.ParseKeyring(os.Getenv("STORE_KEYS"))
	if err != nil {
		log.Fatalf("STORE_KEYS: %v (create one with: klopf genkey)", err)
	}
	st, err := store.Open(env("DATA_DIR", "/data"), ring)
	if err != nil {
		log.Fatal(err)
	}

	switch cmd {
	case "reencrypt":
		n, total, err := st.Reencrypt()
		if err != nil {
			log.Fatalf("reencrypt stopped after %d/%d files: %v", n, total, err)
		}
		log.Printf("reencrypted %d of %d files with key %q", n, total, ring.ActiveID())
	case "serve":
		serve(st, ring)
	default:
		log.Fatalf("unknown command %q", cmd)
	}
}

func serve(st *store.Store, ring *crypt.Keyring) {
	if env("REENCRYPT_ON_START", "") == "1" {
		n, total, err := st.Reencrypt()
		if err != nil {
			log.Fatalf("reencrypt on start: %v", err)
		}
		log.Printf("reencrypted %d of %d files", n, total)
	}

	// providers
	prov := provider.Router{}
	if env("PROVIDER_MODE", "real") == "mock" {
		m := &provider.Mock{}
		prov["apns"], prov["fcm"] = m, m
		log.Print("WARNING: PROVIDER_MODE=mock - notifications are only logged")
	} else {
		if pem := env("APNS_KEY_P8", ""); pem != "" {
			a, err := provider.NewAPNs([]byte(pem), env("APNS_KEY_ID", ""), env("APNS_TEAM_ID", ""))
			if err != nil {
				log.Fatal(err)
			}
			prov["apns"] = a
		} else if f := env("APNS_KEY_FILE", ""); f != "" {
			b, err := os.ReadFile(f)
			if err != nil {
				log.Fatal(err)
			}
			a, err := provider.NewAPNs(b, env("APNS_KEY_ID", ""), env("APNS_TEAM_ID", ""))
			if err != nil {
				log.Fatal(err)
			}
			prov["apns"] = a
		}
		prov["fcm"] = provider.FCM{}
		if _, ok := prov["apns"]; !ok {
			log.Print("note: no APNS_KEY_P8/APNS_KEY_FILE - iOS pushes will fail")
		}
	}

	// attestation: fail closed unless dev mode is explicit
	reg := attest.Registry{"fcm": attest.Google{}}
	if team := env("APPLE_TEAM_ID", ""); team != "" {
		reg["apns"] = attest.Apple{TeamID: team}
	} else {
		log.Print("note: no APPLE_TEAM_ID - iOS registrations are refused (501) until it is set")
	}
	var ver attest.Verifier = reg
	if env("ATTEST_MODE", "enforce") == "dev" {
		ver = attest.Dev{}
		log.Print("WARNING: ATTEST_MODE=dev - any client can register. Never use in production.")
	}

	var apps []string
	for _, a := range strings.Split(env("ALLOWED_APP_IDS", ""), ",") {
		if a = strings.TrimSpace(a); a != "" {
			apps = append(apps, a)
		}
	}
	s := api.New(api.Config{
		PublicURL:      env("PUBLIC_URL", "http://localhost:8080"),
		ClientIPHeader: env("CLIENT_IP_HEADER", ""),
		AllowedAppIDs:  apps,
		Limits: api.Limits{
			RegisterPerHour: envInt("LIMIT_REGISTER_PER_HOUR", api.DefaultLimits.RegisterPerHour),
			PushPerMinute:   envInt("LIMIT_PUSH_PER_MINUTE", api.DefaultLimits.PushPerMinute),
		},
	}, st, prov, ver)

	srv := &http.Server{Addr: env("LISTEN", ":8080"), Handler: s.Handler(),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 45 * time.Second}
	go func() {
		c := make(chan os.Signal, 1)
		signal.Notify(c, syscall.SIGINT, syscall.SIGTERM)
		<-c
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	log.Printf("listening on %s (active key %q)", srv.Addr, ring.ActiveID())
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
