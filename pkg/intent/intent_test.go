package intent

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/babywyrm/nullfield/pkg/identity"
)

func TestJCSCanonicalizationVectors(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "sorted_keys_and_whitespace",
			raw:  `{ "b": [ 1, true, null ], "a": "hello" }`,
			want: `{"a":"hello","b":[1,true,null]}`,
		},
		{
			name: "no_html_escaping_and_control_chars",
			raw:  `{"tag":"<script>&</script>","ctrl":"\u0000\b\t\n\f\r\"\\"}`,
			want: `{"ctrl":"\u0000\b\t\n\f\r\"\\","tag":"<script>&</script>"}`,
		},
		{
			name: "numbers_negative_zero_and_integers",
			raw:  `{"negZero":-0.0,"intFloat":42.0,"small":0.000001,"tiny":0.0000001}`,
			want: `{"intFloat":42,"negZero":0,"small":0.000001,"tiny":1e-7}`,
		},
		{
			name: "utf16_surrogate_key_order",
			// U+E000 sorts AFTER U+10000 in UTF-16 code units (0xE000 vs 0xD800 0xDC00),
			// whereas UTF-8 byte order puts U+E000 (EE 80 80) before U+10000 (F0 90 80 80).
			raw:  "{\"\uE000\":1,\"\U00010000\":2}",
			want: "{\"\U00010000\":2,\"\uE000\":1}",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CanonicalizeJSON([]byte(tc.raw))
			if err != nil {
				t.Fatalf("CanonicalizeJSON error: %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("got  %s\nwant %s", got, tc.want)
			}
		})
	}

	// Empty / nil map and "{}" must hash identically.
	hNil, err := ArgsHash(nil)
	if err != nil {
		t.Fatal(err)
	}
	hEmptyJSON, err := ArgsHashJSON([]byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if hNil != hEmptyJSON {
		t.Fatalf("nil args hash %q != empty object hash %q", hNil, hEmptyJSON)
	}
}

func TestMintAndVerifyIntentEdDSAAndSlotReplay(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := NewSigner(SignerConfig{
		KeyID:      "intent-ed-1",
		Issuer:     "https://aigw.nullfield.internal",
		PrivateKey: priv,
		TTL:        30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	jwksSrv := httptest.NewServer(signer.JWKSHandler())
	defer jwksSrv.Close()

	hEcho1, _ := ArgsHash(map[string]any{"b": 2, "a": "one"})
	hDelete, _ := ArgsHash(map[string]any{"repo": "acme/widgets"})

	now := time.Now().Truncate(time.Second)
	tok, err := signer.Mint(MintParams{
		Audience: "cluster.local",
		RunID:    "run-42",
		Workload: "spiffe://cluster.local/ns/agents/sa/worker",
		Model:    "qwen3:4b",
		// Duplicate echo({"a":"one","b":2}) x2 + delete_repo x1
		Intents: []ProposedTool{
			{Tool: "echo", ArgsSHA256: hEcho1},
			{Tool: "echo", ArgsSHA256: hEcho1},
			{Tool: "delete_repo", ArgsSHA256: hDelete},
		},
		Now: now,
	})
	if err != nil {
		t.Fatalf("Mint error: %v", err)
	}

	v := NewVerifier(VerifierConfig{
		JWKSURI:     jwksSrv.URL,
		Audience:    "cluster.local",
		Issuer:      "https://aigw.nullfield.internal",
		MaxLifetime: time.Minute,
		Delegates: []identity.RunTokenDelegate{{
			Workload: "spiffe://cluster.local/ns/agents/sa/mcp-router",
			For:      []string{"spiffe://cluster.local/ns/agents/sa/*"},
		}},
		Now: func() time.Time { return now.Add(2 * time.Second) },
	})

	// 1. Missing token -> intent_missing
	if _, ref := v.Verify(CheckParams{
		Token:           "",
		CallerPrincipal: "spiffe://cluster.local/ns/agents/sa/worker",
		RunID:           "run-42",
		Tool:            "echo",
		Arguments:       map[string]any{"a": "one", "b": 2},
	}); ref == nil || ref.Gate != GateIntent || ref.ReasonClass != ReasonIntentMissing {
		t.Fatalf("missing token = %+v, want intent_missing", ref)
	}

	// 2. Wrong caller workload -> intent_unbound
	if _, ref := v.Verify(CheckParams{
		Token:           tok,
		CallerPrincipal: "spiffe://cluster.local/ns/agents/sa/intruder",
		RunID:           "run-42",
		Tool:            "echo",
		Arguments:       map[string]any{"a": "one", "b": 2},
	}); ref == nil || ref.ReasonClass != ReasonIntentUnbound {
		t.Fatalf("wrong caller = %+v, want intent_unbound", ref)
	}

	// 3. Wrong RunID -> intent_unbound
	if _, ref := v.Verify(CheckParams{
		Token:           tok,
		CallerPrincipal: "spiffe://cluster.local/ns/agents/sa/worker",
		RunID:           "run-other",
		Tool:            "echo",
		Arguments:       map[string]any{"a": "one", "b": 2},
	}); ref == nil || ref.ReasonClass != ReasonIntentUnbound {
		t.Fatalf("wrong run = %+v, want intent_unbound", ref)
	}

	// 4. Modified tool arguments -> intent_mismatch (does NOT burn valid slots!)
	if _, ref := v.Verify(CheckParams{
		Token:           tok,
		CallerPrincipal: "spiffe://cluster.local/ns/agents/sa/worker",
		RunID:           "run-42",
		Tool:            "echo",
		Arguments:       map[string]any{"a": "TAMPERED", "b": 2},
	}); ref == nil || ref.ReasonClass != ReasonIntentMismatch {
		t.Fatalf("tampered args = %+v, want intent_mismatch", ref)
	}

	// 5. Slot 0 spent -> OK (reordered map keys still canonicalize identically)
	got, ref := v.Verify(CheckParams{
		Token:           tok,
		CallerPrincipal: "spiffe://cluster.local/ns/agents/sa/worker",
		RunID:           "run-42",
		Tool:            "echo",
		Arguments:       map[string]any{"a": "one", "b": float64(2)},
	})
	if ref != nil {
		t.Fatalf("first echo slot failed: %+v", ref)
	}
	if got.Model != "qwen3:4b" || got.Issuer != "https://aigw.nullfield.internal" || got.ID == "" {
		t.Fatalf("unexpected Intent metadata: %+v", got)
	}

	// 6. Slot 1 spent via listed delegate -> OK
	gotDel, ref := v.Verify(CheckParams{
		Token:           tok,
		CallerPrincipal: "spiffe://cluster.local/ns/agents/sa/mcp-router",
		RunID:           "run-42",
		Tool:            "echo",
		Arguments:       map[string]any{"b": 2, "a": "one"},
	})
	if ref != nil || gotDel.Presenter != "spiffe://cluster.local/ns/agents/sa/mcp-router" {
		t.Fatalf("delegated second echo slot: got=%+v ref=%+v", gotDel, ref)
	}

	// 7. Third echo call exceeds the 2 proposed echo slots -> intent_replayed!
	if _, ref := v.Verify(CheckParams{
		Token:           tok,
		CallerPrincipal: "spiffe://cluster.local/ns/agents/sa/worker",
		RunID:           "run-42",
		Tool:            "echo",
		Arguments:       map[string]any{"a": "one", "b": 2},
	}); ref == nil || ref.ReasonClass != ReasonIntentReplayed {
		t.Fatalf("third echo slot = %+v, want intent_replayed", ref)
	}

	// 8. Unspent delete_repo slot in the same batch still works once!
	if _, ref := v.Verify(CheckParams{
		Token:           tok,
		CallerPrincipal: "spiffe://cluster.local/ns/agents/sa/worker",
		RunID:           "run-42",
		Tool:            "delete_repo",
		Arguments:       map[string]any{"repo": "acme/widgets"},
	}); ref != nil {
		t.Fatalf("delete_repo slot failed: %+v", ref)
	}
}

func TestMintAndVerifyES256AndRejectAccessTokenType(t *testing.T) {
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signer, err := NewSigner(SignerConfig{
		KeyID:      "intent-ec-1",
		Issuer:     "https://proxy.nullfield.internal",
		PrivateKey: ecPriv,
		TTL:        30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	jwksSrv := httptest.NewServer(signer.JWKSHandler())
	defer jwksSrv.Close()

	h, _ := ArgsHash(map[string]any{"q": "status"})
	tok, err := signer.Mint(MintParams{
		Audience: "cluster.local",
		Model:    "claude-sonnet-4-6",
		Intents:  []ProposedTool{{Tool: "search", ArgsSHA256: h}},
	})
	if err != nil {
		t.Fatal(err)
	}

	var jwksDoc struct {
		Keys []map[string]any `json:"keys"`
	}
	if b, err := signer.JWKSJSON(); err != nil || json.Unmarshal(b, &jwksDoc) != nil || len(jwksDoc.Keys) != 1 {
		t.Fatalf("unexpected JWKS: %s err=%v", b, err)
	}

	v := NewVerifier(VerifierConfig{
		JWKSURI:     jwksSrv.URL,
		Audience:    "cluster.local",
		Issuer:      "https://proxy.nullfield.internal",
		MaxLifetime: time.Minute,
	})
	if _, ref := v.Verify(CheckParams{
		Token:     tok,
		Tool:      "search",
		Arguments: map[string]any{"q": "status"},
	}); ref != nil {
		t.Fatalf("ES256 intent verify failed: %+v", ref)
	}

	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(edPriv)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if parsed, err := ParseSignerKeyPEM(pemBytes); err != nil || parsed == nil {
		t.Fatalf("ParseSignerKeyPEM(Ed25519) = %v, %v", parsed, err)
	}
}

func TestVerifyRejectsUnboundWorkloadAndRunDowngrades(t *testing.T) {
	signer, err := NewSigner(SignerConfig{
		KeyID:  "intent-bind-1",
		Issuer: "https://extproc.nullfield.internal",
		TTL:    time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	jwksSrv := httptest.NewServer(signer.JWKSHandler())
	defer jwksSrv.Close()

	v := NewVerifier(VerifierConfig{
		JWKSURI:     jwksSrv.URL,
		Audience:    "cluster.local",
		Issuer:      "https://extproc.nullfield.internal",
		MaxLifetime: 2 * time.Minute,
	})

	h, _ := ArgsHash(map[string]any{"repo": "acme/widgets"})

	// 1. Token minted WITHOUT req_wl presented by an attested caller MUST fail intent_unbound.
	unboundWLTok, err := signer.Mint(MintParams{
		Audience: "cluster.local",
		Model:    "qwen3:4b",
		Intents:  []ProposedTool{{Tool: "echo", ArgsSHA256: h}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ref := v.Verify(CheckParams{
		Token:           unboundWLTok,
		CallerPrincipal: "spiffe://cluster.local/ns/agents/sa/worker",
		Tool:            "echo",
		Arguments:       map[string]any{"repo": "acme/widgets"},
	}); ref == nil || ref.ReasonClass != ReasonIntentUnbound {
		t.Fatalf("unbound req_wl for attested caller = %+v, want intent_unbound", ref)
	}

	// 2. Token minted WITH txn="run-99" presented without RunID (Txn-Token stripped) MUST fail intent_unbound.
	runBoundTok, err := signer.Mint(MintParams{
		Audience: "cluster.local",
		Workload: "spiffe://cluster.local/ns/agents/sa/worker",
		RunID:    "run-99",
		Model:    "qwen3:4b",
		Intents:  []ProposedTool{{Tool: "echo", ArgsSHA256: h}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ref := v.Verify(CheckParams{
		Token:           runBoundTok,
		CallerPrincipal: "spiffe://cluster.local/ns/agents/sa/worker",
		RunID:           "",
		Tool:            "echo",
		Arguments:       map[string]any{"repo": "acme/widgets"},
	}); ref == nil || ref.ReasonClass != ReasonIntentUnbound {
		t.Fatalf("stripped RunID for run-bound Txn-Intent = %+v, want intent_unbound", ref)
	}

	// 3. Token minted WITHOUT txn presented inside an active run ("run-99") MUST fail intent_unbound.
	noRunTok, err := signer.Mint(MintParams{
		Audience: "cluster.local",
		Workload: "spiffe://cluster.local/ns/agents/sa/worker",
		Model:    "qwen3:4b",
		Intents:  []ProposedTool{{Tool: "echo", ArgsSHA256: h}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ref := v.Verify(CheckParams{
		Token:           noRunTok,
		CallerPrincipal: "spiffe://cluster.local/ns/agents/sa/worker",
		RunID:           "run-99",
		Tool:            "echo",
		Arguments:       map[string]any{"repo": "acme/widgets"},
	}); ref == nil || ref.ReasonClass != ReasonIntentUnbound {
		t.Fatalf("unbound txn inside active run = %+v, want intent_unbound", ref)
	}
}


