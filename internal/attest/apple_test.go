package attest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// A synthetic Apple: our own root and intermediate sign a credential certificate carrying the
// App Attest nonce extension, so every check can be exercised (and broken) without a device.
type fakeApple struct {
	roots *x509.CertPool
	inter *x509.Certificate
	ikey  *ecdsa.PrivateKey
}

func newFakeApple(t *testing.T) fakeApple {
	rkey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rtpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Fake Root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rder, _ := x509.CreateCertificate(rand.Reader, rtpl, rtpl, &rkey.PublicKey, rkey)
	root, _ := x509.ParseCertificate(rder)
	ikey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	itpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Fake Intermediate"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	ider, _ := x509.CreateCertificate(rand.Reader, itpl, root, &ikey.PublicKey, rkey)
	inter, _ := x509.ParseCertificate(ider)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return fakeApple{roots: pool, inter: inter, ikey: ikey}
}

type opts struct {
	team, app, challenge, token string
	counter                     uint32
	aaguid                      []byte
	nonceOverride               []byte
	keyIDOverride               []byte
}

func (f fakeApple) attest(t *testing.T, o opts) (evidence []byte, keyID []byte) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	point := elliptic.Marshal(elliptic.P256(), key.X, key.Y)
	kh := sha256.Sum256(point)
	keyID = kh[:]
	if o.keyIDOverride != nil {
		keyID = o.keyIDOverride
	}
	rp := sha256.Sum256([]byte(o.team + "." + o.app))
	ad := append([]byte{}, rp[:]...)
	ad = append(ad, 0x40)
	c := make([]byte, 4)
	binary.BigEndian.PutUint32(c, o.counter)
	ad = append(ad, c...)
	aa := o.aaguid
	if aa == nil {
		aa = aaguidProd
	}
	ad = append(ad, aa...)
	ad = append(ad, 0, 32)
	ad = append(ad, keyID...)

	ch := sha256.Sum256([]byte(o.challenge + "." + o.token))
	n := sha256.Sum256(append(append([]byte{}, ad...), ch[:]...))
	nonce := n[:]
	if o.nonceOverride != nil {
		nonce = o.nonceOverride
	}
	val, _ := asn1.Marshal(struct {
		Nonce []byte `asn1:"tag:1,explicit"`
	}{nonce})
	ctpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "cred"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: oidNonce, Value: val}}}
	cder, err := x509.CreateCertificate(rand.Reader, ctpl, f.inter, &key.PublicKey, f.ikey)
	if err != nil {
		t.Fatal(err)
	}
	var obj attestationObject
	obj.Fmt = "apple-appattest"
	obj.AttStmt.X5C = [][]byte{cder, f.inter.Raw}
	obj.AttStmt.Receipt = []byte("r")
	obj.AuthData = ad
	raw, _ := cbor.Marshal(obj)
	ev, _ := json.Marshal(appleEvidence{KeyID: base64.StdEncoding.EncodeToString(keyID),
		Attestation: base64.StdEncoding.EncodeToString(raw)})
	return ev, keyID
}

func good() opts {
	return opts{team: "TEAM123456", app: "at.example.app", challenge: "chal", token: "devtok"}
}

func (f fakeApple) verify(ev []byte, env string) (map[string]any, error) {
	a := Apple{TeamID: "TEAM123456", Roots: f.roots}
	return a.Verify(context.Background(), Request{Platform: "apns", AppID: "at.example.app",
		Token: "devtok", Env: env, Challenge: []byte("chal"), Evidence: ev})
}

func TestAppleAcceptsValidAttestation(t *testing.T) {
	f := newFakeApple(t)
	ev, _ := f.attest(t, good())
	facts, err := f.verify(ev, "production")
	if err != nil {
		t.Fatal(err)
	}
	if facts["verified"] != true || facts["public_key"] == "" {
		t.Fatalf("%v", facts)
	}
}

func TestAppleRejects(t *testing.T) {
	f := newFakeApple(t)
	cases := map[string]struct {
		mod  func(*opts)
		env  string
		want string
	}{
		"wrong challenge":    {func(o *opts) { o.challenge = "other" }, "production", "nonce mismatch"},
		"other device token": {func(o *opts) { o.token = "stolen" }, "production", "nonce mismatch"},
		"wrong bundle id":    {func(o *opts) { o.app = "evil.app" }, "production", "app id hash"},
		"wrong team":         {func(o *opts) { o.team = "OTHERTEAM1" }, "production", "app id hash"},
		"counter not zero":   {func(o *opts) { o.counter = 1 }, "production", "counter"},
		"dev build in prod":  {func(o *opts) { o.aaguid = aaguidDev }, "production", "environment"},
		"prod build as dev":  {func(o *opts) {}, "sandbox", "environment"},
		"forged nonce":       {func(o *opts) { o.nonceOverride = make([]byte, 32) }, "production", "nonce mismatch"},
		"key id mismatch":    {func(o *opts) { o.keyIDOverride = make([]byte, 32) }, "production", "key_id"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			o := good()
			c.mod(&o)
			ev, _ := f.attest(t, o)
			if _, err := f.verify(ev, c.env); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error containing %q, got %v", c.want, err)
			}
		})
	}
}

func TestAppleRejectsForeignChain(t *testing.T) {
	f, other := newFakeApple(t), newFakeApple(t)
	ev, _ := other.attest(t, good()) // attestation from a CA that is not our root
	if _, err := f.verify(ev, "production"); err == nil || !strings.Contains(err.Error(), "chain") {
		t.Fatalf("got %v", err)
	}
}

func TestAppleRejectsGarbage(t *testing.T) {
	f := newFakeApple(t)
	for _, ev := range []string{`{}`, `{"key_id":"AAAA","attestation":"AAAA"}`, `not json`} {
		if _, err := f.verify([]byte(ev), "production"); err == nil {
			t.Errorf("accepted %q", ev)
		}
	}
}

func TestEmbeddedRootParses(t *testing.T) {
	if n := len(appleRoots().Subjects()); n != 1 {
		t.Fatalf("roots: %d", n)
	}
}
