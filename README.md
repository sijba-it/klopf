# klopf

A small, general push-notification gateway for mobile apps. **K**lopf knocks on a device for you.

Devices register themselves (and prove they are a genuine install of your app); they get back an
**opaque endpoint URL** and hand it to whatever server wants to notify them. The server never learns
the real device token, can only reach the devices whose endpoint it was given, and the platform keys
(APNs `.p8`, FCM) live only in klopf.

- **No database** — JSON documents in files, **always encrypted at rest** (AES-256-GCM or
  XChaCha20-Poly1305; the algorithm is pluggable). Keys come from the environment.
- **Rotate keys / change algorithm** without downtime: add the new key first, run `klopf reencrypt`,
  then drop the old one. Files are bound to their path, plaintext files are refused.
- **Attestation built in** — App Attest (iOS) and Play Integrity (Android), fail-closed.
  *Status: **App Attest is implemented** (chain to Apple's root, nonce, key id, app id hash,
  counter, environment) and unit-tested against a synthetic CA — not yet against a real device.
  Play Integrity is still TODO; without a verifier for a platform, registration returns `501`
  (unless `ATTEST_MODE=dev`).*
- **Providers:** APNs (token auth, HTTP/2) works; FCM is TODO. A mock provider logs only.
- Free-form JSON everywhere it can be (`meta` on endpoints, `data` on notifications).
- Stateless apart from the data directory; one container, no other services.

## API

| | |
|---|---|
| `POST /v1/challenge` | `{challenge}` single-use nonce for attestation |
| `POST /v1/register` | `{platform, token, app_id, env?, challenge, attest, meta?}` → `{id, url, manage_token}` |
| `POST /p/{id}` | `{title, body, data?, collapse_id?, priority?, sound?}` → `202`; `410` = device gone (endpoint removed) |
| `PATCH /p/{id}` | `Bearer <manage_token>`; `{token?, meta?}` — the OS rotated the device token |
| `DELETE /p/{id}` | `Bearer <manage_token>` — revoke |
| `GET /healthz` | |

The manage token stays with the app; the URL (`/p/{id}`) is what you give to the server.
On disk the endpoint is filed under a hash of the id, so the files never reveal a usable URL.

## Run

```sh
export STORE_KEYS="$(klopf genkey k1)"          # keep this safe; first entry is the active key
docker run -p 8080:8080 -v klopf-data:/data \
  -e STORE_KEYS -e PUBLIC_URL=https://push.example.org \
  -e APNS_KEY_P8="$(cat AuthKey_XXXX.p8)" -e APNS_KEY_ID=XXXX -e APNS_TEAM_ID=YYYY \
  -e ALLOWED_APP_IDS=com.example.app \
  ghcr.io/sijba-it/klopf
```

| Env | |
|---|---|
| `STORE_KEYS` | `kid:alg:base64key,...` — first = active (writes), others decrypt-only. `klopf genkey [kid] [alg]` |
| `DATA_DIR` | default `/data` |
| `PUBLIC_URL` | base of the URLs handed to devices |
| `ALLOWED_APP_IDS` | comma list; empty = any (the platform keys still decide who can be reached) |
| `APNS_KEY_P8` / `APNS_KEY_FILE`, `APNS_KEY_ID`, `APNS_TEAM_ID` | APNs token auth |
| `APPLE_TEAM_ID` | needed for iOS attestation (app id = `TEAMID.bundleid`) |
| `CLIENT_IP_HEADER` | header a trusted proxy sets to the client address (e.g. `CF-Connecting-IP`); empty = connection address |
| `ATTEST_MODE` | `enforce` (default) or `dev` (**accepts anyone — local development only**) |
| `PROVIDER_MODE` | `real` (default) or `mock` |
| `LIMIT_REGISTER_PER_HOUR` / `LIMIT_PUSH_PER_MINUTE` | per IP / per endpoint, default 20 / 30 |
| `REENCRYPT_ON_START` | `1` to run the re-encryption on startup |

Run it behind a TLS-terminating ingress (set `CLIENT_IP_HEADER` to the header your proxy controls, else rate limits see the proxy) and as a
single replica (challenges and rate limits are in memory).

## iOS App Attest: what the app sends

1. `POST /v1/challenge` → `challenge`.
2. `DCAppAttestService.attestKey(keyId, clientDataHash: SHA256(challenge + "." + deviceToken))` —
   the device token is part of the client data, so an attestation cannot be reused for another token.
3. `POST /v1/register` with `{"platform":"apns","token":…,"app_id":"<bundle id>","env":"production"|"sandbox",
   "challenge":…,"attest":{"key_id":"<base64 keyId>","attestation":"<base64 attestation object>"}}`.
   Use `env: "sandbox"` for development builds (Apple's `appattestdevelop` environment).

The receipt is not evaluated. The attested public key is stored with the endpoint for future
assertion checks.

## Rotating the encryption key or algorithm

1. `klopf genkey k2 xchacha20-poly1305`, then `STORE_KEYS="k2:...,k1:..."` (new first).
2. `klopf reencrypt` (or `REENCRYPT_ON_START=1`). It stops loudly at the first file it cannot read.
3. Remove `k1` from `STORE_KEYS`.

## Develop

```sh
go test ./...
ATTEST_MODE=dev PROVIDER_MODE=mock STORE_KEYS="$(go run . genkey)" DATA_DIR=/tmp/klopf go run .
```

MIT, see LICENSE.
