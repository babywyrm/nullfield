package httpsig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/babywyrm/nullfield/pkg/identity"
)

type mapKeyResolver map[string]crypto.PublicKey

func (m mapKeyResolver) LookupPublicKey(kid string) (crypto.PublicKey, error) {
	k, ok := m[kid]
	if !ok {
		return nil, fmt.Errorf("unknown kid %q", kid)
	}
	return k, nil
}

func TestSignAndVerifyEd25519AndECDSAP256(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	keys := mapKeyResolver{
		"ed-key": edPub,
		"ec-key": &ecPriv.PublicKey,
	}
	now := time.Unix(1797192000, 0)
	v := NewVerifier(Config{
		Keys:              keys,
		AllowedAlgorithms: []string{AlgEd25519, AlgECDSAP256SHA256},
		MaxAge:            60 * time.Second,
		ClockSkew:         5 * time.Second,
		Now:               func() time.Time { return now },
	})

	body := []byte(`{"model":"qwen3:4b","messages":[{"role":"user","content":"triage"}]}`)

	// 1. Ed25519 with Txn-Token + matching cnf.jkt
	edJKT, err := identity.JWKThumbprint(edPub)
	if err != nil {
		t.Fatal(err)
	}
	hdr := http.Header{"Txn-Token": {"eyJhbGciOiJFZERTQSJ9.test"}}
	if err := Sign(SignParams{
		Method:  "POST",
		Path:    "/v1/chat/completions",
		Headers: hdr,
		Body:    body,
		KeyID:   "ed-key",
		Signer:  edPriv,
		Created: now,
		Nonce:   "n-1",
	}); err != nil {
		t.Fatalf("Sign(ed25519): %v", err)
	}

	if ref := v.Verify(Request{
		Method:      "POST",
		Path:        "/v1/chat/completions",
		Headers:     hdr,
		Body:        body,
		ExpectedJKT: edJKT,
	}); ref != nil {
		t.Fatalf("Verify(ed25519) refused: %+v", ref)
	}

	// Replaying the same nonce must fail closed.
	if ref := v.Verify(Request{
		Method:      "POST",
		Path:        "/v1/chat/completions",
		Headers:     hdr,
		Body:        body,
		ExpectedJKT: edJKT,
	}); ref == nil || ref.ReasonClass != ReasonSignatureInvalid {
		t.Fatalf("nonce replay: got %+v, want signature_invalid", ref)
	}

	// 2. ECDSA P-256 (RFC 9421 §3.3.3 64-byte IEEE P1363 r||s)
	hdr2 := http.Header{}
	if err := Sign(SignParams{
		Method:  "POST",
		Path:    "/api/chat",
		Headers: hdr2,
		Body:    body,
		KeyID:   "ec-key",
		Signer:  ecPriv,
		Created: now,
		Nonce:   "n-2",
	}); err != nil {
		t.Fatalf("Sign(ecdsa-p256): %v", err)
	}
	if ref := v.Verify(Request{
		Method:  "POST",
		Path:    "/api/chat",
		Headers: hdr2,
		Body:    body,
	}); ref != nil {
		t.Fatalf("Verify(ecdsa-p256) refused: %+v", ref)
	}
}

func TestVerifyRefusesDigestTamperExpiredUncoveredTxnAndWrongHolderKey(t *testing.T) {
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, _, _ := ed25519.GenerateKey(rand.Reader)
	jktB, _ := identity.JWKThumbprint(pubB)

	now := time.Unix(1797192000, 0)
	v := NewVerifier(Config{
		Keys:      mapKeyResolver{"a": pubA, "b": pubB},
		MaxAge:    60 * time.Second,
		ClockSkew: 5 * time.Second,
		Now:       func() time.Time { return now },
	})
	body := []byte(`{"model":"qwen3:4b","messages":[{"role":"user","content":"hi"}]}`)

	t.Run("missing Content-Digest", func(t *testing.T) {
		ref := v.Verify(Request{Method: "POST", Path: "/v1/chat/completions", Headers: http.Header{}, Body: body})
		if ref == nil || ref.Gate != GateHTTPSig || ref.ReasonClass != ReasonDigestMissing {
			t.Fatalf("got %+v, want digest_missing", ref)
		}
	})

	t.Run("tampered body triggers digest_mismatch", func(t *testing.T) {
		h := http.Header{}
		_ = Sign(SignParams{Method: "POST", Path: "/v1/chat/completions", Headers: h, Body: body, KeyID: "a", Signer: privA, Created: now})
		ref := v.Verify(Request{Method: "POST", Path: "/v1/chat/completions", Headers: h, Body: []byte(`{"model":"gpt-5","messages":[]}`)})
		if ref == nil || ref.ReasonClass != ReasonDigestMismatch {
			t.Fatalf("got %+v, want digest_mismatch", ref)
		}
	})

	t.Run("missing Signature header triggers signature_missing", func(t *testing.T) {
		h := http.Header{"Content-Digest": {ContentDigestSHA256(body)}}
		ref := v.Verify(Request{Method: "POST", Path: "/v1/chat/completions", Headers: h, Body: body})
		if ref == nil || ref.ReasonClass != ReasonSignatureMissing {
			t.Fatalf("got %+v, want signature_missing", ref)
		}
	})

	t.Run("stale created timestamp triggers signature_expired", func(t *testing.T) {
		h := http.Header{}
		_ = Sign(SignParams{Method: "POST", Path: "/v1/chat/completions", Headers: h, Body: body, KeyID: "a", Signer: privA, Created: now.Add(-2 * time.Minute)})
		ref := v.Verify(Request{Method: "POST", Path: "/v1/chat/completions", Headers: h, Body: body})
		if ref == nil || ref.ReasonClass != ReasonSignatureExpired {
			t.Fatalf("got %+v, want signature_expired", ref)
		}
	})

	t.Run("spliced Txn-Token not covered by Signature-Input is refused", func(t *testing.T) {
		h := http.Header{}
		_ = Sign(SignParams{Method: "POST", Path: "/v1/chat/completions", Headers: h, Body: body, KeyID: "a", Signer: privA, Created: now})
		// Attacker attaches a Txn-Token after signing without covering txn-token.
		h.Set("Txn-Token", "spliced-token")
		ref := v.Verify(Request{Method: "POST", Path: "/v1/chat/completions", Headers: h, Body: body})
		if ref == nil || ref.ReasonClass != ReasonSignatureInvalid || !strings.Contains(ref.Reason, "txn-token") {
			t.Fatalf("got %+v, want signature_invalid naming txn-token", ref)
		}
	})

	t.Run("valid JWKS key whose JKT mismatches Txn-Token cnf.jkt is refused", func(t *testing.T) {
		h := http.Header{"Txn-Token": {"tok-bound-to-b"}}
		_ = Sign(SignParams{Method: "POST", Path: "/v1/chat/completions", Headers: h, Body: body, KeyID: "a", Signer: privA, Created: now})
		ref := v.Verify(Request{Method: "POST", Path: "/v1/chat/completions", Headers: h, Body: body, ExpectedJKT: jktB})
		if ref == nil || ref.ReasonClass != ReasonSignatureInvalid || !strings.Contains(ref.Reason, "cnf.jkt") {
			t.Fatalf("got %+v, want signature_invalid naming cnf.jkt", ref)
		}
	})
}
