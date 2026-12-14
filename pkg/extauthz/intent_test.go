package extauthz

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/grpc/codes"

	v1alpha1 "github.com/babywyrm/nullfield/api/v1alpha1"
	"github.com/babywyrm/nullfield/pkg/circuit"
	"github.com/babywyrm/nullfield/pkg/gates"
	"github.com/babywyrm/nullfield/pkg/httpsig"
	"github.com/babywyrm/nullfield/pkg/identity"
	"github.com/babywyrm/nullfield/pkg/intent"
	"github.com/babywyrm/nullfield/pkg/policy"
)

func TestExtAuthzVerifiesTxnIntentExposesCELModelAndPreventsReplay(t *testing.T) {
	signer, err := intent.NewSigner(intent.SignerConfig{
		KeyID:  "intent-k1",
		Issuer: "https://aigw.nullfield.internal",
		TTL:    time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	jwksSrv := httptest.NewServer(signer.JWKSHandler())
	defer jwksSrv.Close()

	aud := &sliceEmitter{}
	srv := NewServer(Config{
		Mode: ModeEnforce,
		Engine: policy.NewRuleEngine([]v1alpha1.Rule{
			{
				ID:            "allow-signed-intent-qwen",
				Action:        v1alpha1.ActionAllow,
				MCPMethod:     "tools/call",
				ToolNames:     []string{"echo"},
				RequireIntent: true,
				CELExpression: `has(request.intent) && request.intent.model == "qwen3:4b"`,
			},
			{Action: v1alpha1.ActionDeny},
		}),
		Gates: gates.Gates{Rates: gates.NewRates()},
		IntentTokens: intent.NewVerifier(intent.VerifierConfig{
			JWKSURI:     jwksSrv.URL,
			Audience:    "cluster.local",
			Issuer:      "https://aigw.nullfield.internal",
			MaxLifetime: 2 * time.Minute,
		}),
		IntentTokenOptional: true,
		Audit:               aud,
	})

	caller := "spiffe://cluster.local/ns/nullfield-mesh-demo/sa/mesh-demo-client"
	goodBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"repo":"acme/widgets"}}}`)

	// 1. Missing Txn-Intent on a rule with requireIntent: true -> denied (gate=intent, intent_missing).
	rMiss, _ := srv.Check(context.Background(), makeCheck(caller, "POST", "mcp-echo", "/mcp", http.Header{}, goodBody))
	if rMiss.GetStatus().GetCode() == int32(codes.OK) || aud.last().Gate != intent.GateIntent || aud.last().ReasonClass != intent.ReasonIntentMissing {
		t.Fatalf("missing intent: status=%v last=%+v", rMiss.GetStatus(), aud.last())
	}

	// Mint intent for echo({"repo":"acme/widgets"}) from model qwen3:4b.
	argHash, _ := intent.ArgsHash(map[string]any{"repo": "acme/widgets"})
	tok, err := signer.Mint(intent.MintParams{
		Audience: "cluster.local",
		Workload: caller,
		Model:    "qwen3:4b",
		Intents:  []intent.ProposedTool{{Tool: "echo", ArgsSHA256: argHash}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 2. Modified arguments -> denied (intent_mismatch) without spending slot.
	tamperedBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"repo":"acme/payroll"}}}`)
	rTamper, _ := srv.Check(context.Background(), makeCheck(caller, "POST", "mcp-echo", "/mcp",
		http.Header{intent.HeaderIntent: {tok}}, tamperedBody))
	if rTamper.GetStatus().GetCode() == int32(codes.OK) || aud.last().ReasonClass != intent.ReasonIntentMismatch {
		t.Fatalf("tampered args: status=%v last=%+v", rTamper.GetStatus(), aud.last())
	}

	// 3. Exact matching call -> OK, strips txn-intent header.
	rOK, _ := srv.Check(context.Background(), makeCheck(caller, "POST", "mcp-echo", "/mcp",
		http.Header{intent.HeaderIntent: {tok}}, goodBody))
	if rOK.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("valid Txn-Intent refused: last=%+v", aud.last())
	}
	if !slices.Contains(rOK.GetOkResponse().GetHeadersToRemove(), "txn-intent") {
		t.Fatalf("HeadersToRemove = %v, missing txn-intent", rOK.GetOkResponse().GetHeadersToRemove())
	}

	// 4. Replay of the spent Txn-Intent -> denied (intent_replayed).
	rReplay, _ := srv.Check(context.Background(), makeCheck(caller, "POST", "mcp-echo", "/mcp",
		http.Header{intent.HeaderIntent: {tok}}, goodBody))
	if rReplay.GetStatus().GetCode() == int32(codes.OK) || aud.last().ReasonClass != intent.ReasonIntentReplayed {
		t.Fatalf("replayed Txn-Intent: status=%v last=%+v", rReplay.GetStatus(), aud.last())
	}
}

func TestPoPRunTokenCannotBypassHTTPSigByStrippingSignatureHeaders(t *testing.T) {
	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	jkt, _ := identity.JWKThumbprint(edPub)

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA", "kid": "run-rsa", "alg": "RS256", "use": "sig",
					"n": base64.RawURLEncoding.EncodeToString(rsaPriv.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaPriv.E)).Bytes()),
				},
				{
					"kty": "OKP", "crv": "Ed25519", "kid": "pop-ed", "alg": "EdDSA", "use": "sig",
					"x": base64.RawURLEncoding.EncodeToString(edPub),
				},
			},
		})
	}))
	defer jwksSrv.Close()

	caller := "spiffe://cluster.local/ns/agents/sa/worker"
	now := time.Now()
	rt := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"aud":    "cluster.local",
		"iat":    now.Unix(),
		"exp":    now.Add(5 * time.Minute).Unix(),
		"txn":    "run-pop-strip",
		"sub":    "alice",
		"req_wl": caller,
		"cnf":    map[string]any{"jkt": jkt},
	})
	rt.Header["typ"] = "txntoken+jwt"
	rt.Header["kid"] = "run-rsa"
	rawRunTok, err := rt.SignedString(rsaPriv)
	if err != nil {
		t.Fatal(err)
	}

	aud := &sliceEmitter{}
	srv := NewServer(Config{
		Mode:   ModeEnforce,
		Engine: policy.NewRuleEngine([]v1alpha1.Rule{{Action: v1alpha1.ActionAllow}}),
		Gates:  gates.Gates{Rates: gates.NewRates()},
		RunTokens: identity.NewRunTokenVerifier(identity.RunTokenConfig{
			JWKSURI: jwksSrv.URL, Audience: "cluster.local", MaxLifetime: 15 * time.Minute,
		}),
		HTTPSig: httpsig.NewVerifier(httpsig.Config{
			Keys: httpsig.NewJWKSKeyResolver(jwksSrv.URL),
		}),
		// Deliberately false (rollout mode): bearer tokens pass, but a PoP token
		// carrying cnf.jkt MUST still prove possession!
		HTTPSigRequired: false,
		Audit:           aud,
	})

	body := []byte(`{"model":"qwen3:4b","messages":[{"role":"user","content":"hi"}]}`)
	resp, _ := srv.Check(context.Background(), makeCheck(caller, "POST", "llm-gw", "/v1/chat/completions",
		http.Header{identity.RunTokenHeader: {rawRunTok}}, body))
	if resp.GetStatus().GetCode() == int32(codes.OK) || aud.last().Gate != httpsig.GateHTTPSig {
		t.Fatalf("PoP token without Signature header was allowed: status=%v last=%+v", resp.GetStatus(), aud.last())
	}
}

func TestCircuitTripWithoutIdentityOrAttestationDoesNotPanic(t *testing.T) {
	br := circuit.New(1, time.Hour)
	br.Record("run-orphan")
	aud := &sliceEmitter{}
	srv := NewServer(Config{
		Mode:   ModeEnforce,
		Engine: policy.NewRuleEngine([]v1alpha1.Rule{{Action: v1alpha1.ActionAllow}}),
		Gates:  gates.Gates{Breaker: br, Rates: gates.NewRates()},
		Audit:  aud,
	})
	dec := srv.decide(context.Background(), &Translated{
		Policy: policy.Request{
			Target:   "mcp-echo",
			ToolName: "echo",
			Run:      &identity.Run{ID: "run-orphan"},
		},
	})
	// Second check ensures FirstTrip ran on the first call without panicking on nil Identity/Attestation.
	if dec.Allowed || dec.Gate != gates.GateCircuit || aud.last().Type != "circuit.tripped" {
		t.Fatalf("expected GateCircuit + circuit.tripped without panic, got dec=%+v last=%+v", dec, aud.last())
	}
}
