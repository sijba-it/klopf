package attest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"
)

//go:embed apple_app_attestation_root.pem
var appleRootPEM []byte

// oidNonce is the extension Apple puts the attestation nonce in.
var oidNonce = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}

// Apple verifies iOS App Attest attestations
// (https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server).
//
// Evidence from the app: {"key_id": "<base64>", "attestation": "<base64 attestation object>"}.
// The app must have attested with clientData = Challenge + "." + deviceToken, so one attestation
// cannot be replayed for a different device token or challenge.
//
// Not checked: the receipt (optional risk metric). Stored for later assertions: the public key
// and counter (always 0 at attestation time).
type Apple struct {
	TeamID string
	// Roots overrides Apple's root (tests only).
	Roots *x509.CertPool
	// Now overrides the clock (tests only).
	Now func() time.Time
}

type appleEvidence struct {
	KeyID       string `json:"key_id"`
	Attestation string `json:"attestation"`
}

type attestationObject struct {
	Fmt     string `cbor:"fmt"`
	AttStmt struct {
		X5C     [][]byte `cbor:"x5c"`
		Receipt []byte   `cbor:"receipt"`
	} `cbor:"attStmt"`
	AuthData []byte `cbor:"authData"`
}

func appleRoots() *x509.CertPool {
	p := x509.NewCertPool()
	blk, _ := pem.Decode(appleRootPEM)
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		panic("embedded Apple root is broken: " + err.Error())
	}
	p.AddCert(c)
	return p
}

var (
	aaguidProd = append([]byte("appattest"), make([]byte, 7)...)
	aaguidDev  = []byte("appattestdevelop")
)

func (a Apple) Verify(_ context.Context, r Request) (map[string]any, error) {
	if a.TeamID == "" {
		return nil, errors.New("apple: APPLE_TEAM_ID not configured")
	}
	var ev appleEvidence
	if err := json.Unmarshal(r.Evidence, &ev); err != nil || ev.KeyID == "" || ev.Attestation == "" {
		return nil, errors.New("apple: evidence needs key_id and attestation")
	}
	keyID, err := base64.StdEncoding.DecodeString(ev.KeyID)
	if err != nil || len(keyID) != 32 {
		return nil, errors.New("apple: bad key_id")
	}
	raw, err := base64.StdEncoding.DecodeString(ev.Attestation)
	if err != nil {
		return nil, errors.New("apple: attestation is not base64")
	}
	var obj attestationObject
	dm, err := cbor.DecOptions{MaxNestedLevels: 4, MaxArrayElements: 16, MaxMapPairs: 16}.DecMode()
	if err != nil {
		return nil, err
	}
	if err := dm.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("apple: attestation object: %w", err)
	}
	if obj.Fmt != "apple-appattest" || len(obj.AttStmt.X5C) != 2 {
		return nil, errors.New("apple: unexpected attestation format")
	}

	// 1. certificate chain: credCert <- intermediate <- Apple App Attestation Root CA
	cred, err := x509.ParseCertificate(obj.AttStmt.X5C[0])
	if err != nil {
		return nil, errors.New("apple: bad credential certificate")
	}
	inter, err := x509.ParseCertificate(obj.AttStmt.X5C[1])
	if err != nil {
		return nil, errors.New("apple: bad intermediate certificate")
	}
	roots := a.Roots
	if roots == nil {
		roots = appleRoots()
	}
	ints := x509.NewCertPool()
	ints.AddCert(inter)
	now := time.Now()
	if a.Now != nil {
		now = a.Now()
	}
	if _, err := cred.Verify(x509.VerifyOptions{Roots: roots, Intermediates: ints, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return nil, fmt.Errorf("apple: certificate chain: %w", err)
	}

	// 2-3. nonce = SHA256(authData || SHA256(clientData)) must equal the certificate's extension
	clientHash := sha256.Sum256([]byte(string(r.Challenge) + "." + r.Token))
	sum := sha256.Sum256(append(append([]byte{}, obj.AuthData...), clientHash[:]...))
	var nonce []byte
	for _, e := range cred.Extensions {
		if e.Id.Equal(oidNonce) {
			var seq struct {
				Nonce []byte `asn1:"tag:1,explicit"`
			}
			if rest, err := asn1.Unmarshal(e.Value, &seq); err != nil || len(rest) != 0 {
				return nil, errors.New("apple: bad nonce extension")
			}
			nonce = seq.Nonce
		}
	}
	if subtle.ConstantTimeCompare(nonce, sum[:]) != 1 {
		return nil, errors.New("apple: nonce mismatch (wrong challenge, token or tampered)")
	}

	// 4. key id = SHA256 of the credential public key (uncompressed X9.62 point)
	pub, ok := cred.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("apple: credential key is not P-256")
	}
	point := elliptic.Marshal(pub.Curve, pub.X, pub.Y)
	kh := sha256.Sum256(point)
	if subtle.ConstantTimeCompare(kh[:], keyID) != 1 {
		return nil, errors.New("apple: key_id does not match the credential key")
	}

	// 5. authData: rpIdHash | flags | counter | aaguid | credIdLen | credId
	ad := obj.AuthData
	if len(ad) < 55 {
		return nil, errors.New("apple: authData too short")
	}
	rp := sha256.Sum256([]byte(a.TeamID + "." + r.AppID))
	if !bytes.Equal(ad[:32], rp[:]) {
		return nil, errors.New("apple: app id hash mismatch (wrong team or bundle id)")
	}
	if c := binary.BigEndian.Uint32(ad[33:37]); c != 0 {
		return nil, errors.New("apple: counter must be 0 at attestation")
	}
	want := aaguidProd
	if r.Env == "sandbox" {
		want = aaguidDev
	}
	if !bytes.Equal(ad[37:53], want) {
		return nil, errors.New("apple: environment (aaguid) mismatch")
	}
	if n := int(binary.BigEndian.Uint16(ad[53:55])); n != 32 || len(ad) < 55+n || !bytes.Equal(ad[55:55+n], keyID) {
		return nil, errors.New("apple: credential id does not match key_id")
	}

	return map[string]any{
		"mode": "app-attest", "verified": true, "key_id": ev.KeyID, "counter": 0,
		"public_key": base64.StdEncoding.EncodeToString(point), "env": r.Env,
	}, nil
}
