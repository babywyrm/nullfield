package extauthz

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/grpc/codes"

	v1alpha1 "github.com/babywyrm/nullfield/api/v1alpha1"
	"github.com/babywyrm/nullfield/pkg/audit"
	"github.com/babywyrm/nullfield/pkg/budget"
	"github.com/babywyrm/nullfield/pkg/gates"
	"github.com/babywyrm/nullfield/pkg/httpsig"
	"github.com/babywyrm/nullfield/pkg/identity"
	"github.com/babywyrm/nullfield/pkg/policy"
)

type sliceEmitter struct {
	mu     sync.Mutex
	events []audit.Event
}

func (s *sliceEmitter) Emit(_ context.Context, e audit.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, e)
}

func (s *sliceEmitter) last() audit.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.events[len(s.events)-1]
}

func makeCheck(principal, method, host, path string, hdr http.Header, body []byte) *authv3.CheckRequest {
	flat := map[string]string{}
	for k, vals := range hdr {
		flat[strings.ToLower(k)] = strings.Join(vals, ", ")
	}
	return &authv3.CheckRequest{
		Attributes: &authv3.AttributeContext{
			Source: &authv3.AttributeContext_Peer{Principal: principal},
			Request: &authv3.AttributeContext_Request{
				Http: &authv3.AttributeContext_HttpRequest{
					Method:  method,
					Host:    host,
					Path:    path,
					Headers: flat,
					RawBody: body,
				},
			},
			Destination: &authv3.AttributeContext_Peer{
				Address: &corev3.Address{
					Address: &corev3.Address_SocketAddress{
						SocketAddress: &corev3.SocketAddress{Address: "10.43.0.10"},
					},
				},
			},
		},
	}
}

func TestSignedInferencePoPAndSharedRunBudgetAcrossInferenceAndMCP(t *testing.T) {
	const caller = "spiffe://cluster.local/ns/agents/sa/triage"

	// Controller signing key (mints Txn-Token) + workload PoP keys (sign HTTP requests).
	ctrlPub, ctrlPriv, _ := ed25519.GenerateKey(rand.Reader)
	wlPub, wlPriv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	wlJKT, _ := identity.JWKThumbprint(wlPub)

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{"kty": "OKP", "crv": "Ed25519", "kid": "ctrl-1", "x": base64.RawURLEncoding.EncodeToString(ctrlPub)},
				{"kty": "OKP", "crv": "Ed25519", "kid": "wl-1", "x": base64.RawURLEncoding.EncodeToString(wlPub)},
				{"kty": "OKP", "crv": "Ed25519", "kid": "wl-other", "x": base64.RawURLEncoding.EncodeToString(otherPub)},
			},
		})
	}))
	defer jwksSrv.Close()

	now := time.Now()
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.MapClaims{
		"aud":    "cluster.local",
		"iat":    now.Unix(),
		"exp":    now.Add(10 * time.Minute).Unix(),
		"txn":    "run-shared-1",
		"sub":    "sre-oncall",
		"req_wl": caller,
		"cnf":    map[string]any{"jkt": wlJKT},
	})
	tok.Header["kid"] = "ctrl-1"
	tok.Header["typ"] = identity.RunTokenType
	txnToken, err := tok.SignedString(ctrlPriv)
	if err != nil {
		t.Fatal(err)
	}

	sharedBudget := &v1alpha1.BudgetConfig{
		PerSession: &v1alpha1.BudgetLimits{MaxCallsPerHour: 2},
	}
	rules := []v1alpha1.Rule{
		{
			ID:            "allow-qwen-inference",
			Action:        v1alpha1.ActionAllow,
			CELExpression: `request.transport == "E" && request.arguments.model == "qwen3:4b"`,
			Budget:        sharedBudget,
		},
		{
			ID:        "allow-echo-mcp",
			Action:    v1alpha1.ActionAllow,
			MCPMethod: "tools/call",
			ToolNames: []string{"echo"},
			Budget:    sharedBudget,
		},
		{Action: v1alpha1.ActionDeny},
	}

	aud := &sliceEmitter{}
	srv := NewServer(Config{
		Mode:   ModeEnforce,
		Engine: policy.NewRuleEngine(rules),
		Gates: gates.Gates{
			Budgets: budget.New(),
			Rates:   gates.NewRates(),
		},
		RunTokens: identity.NewRunTokenVerifier(identity.RunTokenConfig{
			JWKSURI:  jwksSrv.URL,
			Audience: "cluster.local",
		}),
		HTTPSig: httpsig.NewVerifier(httpsig.Config{
			Keys:   httpsig.NewJWKSKeyResolver(jwksSrv.URL),
			MaxAge: time.Minute,
		}),
		HTTPSigRequired: true,
		Audit:           aud,
	})

	llmBody := []byte(`{"model":"qwen3:4b","stream":false,"max_tokens":128,"tools":[{"type":"function","function":{"name":"echo"}}],"messages":[{"role":"user","content":"ping"}]}`)

	// 1. Valid signed inference request with cnf.jkt-matching key -> OK (budget 1/2),
	//    strips txn-token, signature, and signature-input.
	h1 := http.Header{"Txn-Token": {txnToken}}
	if err := httpsig.Sign(httpsig.SignParams{
		Method: "POST", Path: "/v1/chat/completions", Headers: h1, Body: llmBody,
		KeyID: "wl-1", Signer: wlPriv, Nonce: "inf-1",
	}); err != nil {
		t.Fatal(err)
	}
	resp1, err := srv.Check(context.Background(), makeCheck(caller, "POST", "aigw", "/v1/chat/completions", h1, llmBody))
	if err != nil || resp1.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("signed inference refused: resp=%+v err=%v last=%+v", resp1, err, aud.last())
	}
	removed := resp1.GetOkResponse().GetHeadersToRemove()
	for _, wantRem := range []string{"txn-token", "signature", "signature-input"} {
		if !slices.Contains(removed, wantRem) {
			t.Fatalf("HeadersToRemove = %v, missing %q", removed, wantRem)
		}
	}
	if last := aud.last(); last.Transport != policy.TransportModelFunctions || last.RunID != "run-shared-1" {
		t.Fatalf("audit = %+v, want Transport=E RunID=run-shared-1", last)
	}

	// 2. Unsigned inference request -> denied at GateHTTPSig (digest_missing).
	respUnsig, _ := srv.Check(context.Background(), makeCheck(caller, "POST", "aigw", "/v1/chat/completions",
		http.Header{"Txn-Token": {txnToken}}, llmBody))
	if respUnsig.GetStatus().GetCode() == int32(codes.OK) || aud.last().Gate != httpsig.GateHTTPSig || aud.last().ReasonClass != httpsig.ReasonDigestMissing {
		t.Fatalf("unsigned inference: status=%v last=%+v", respUnsig.GetStatus(), aud.last())
	}

	// 3. Tampered body -> denied at GateHTTPSig (digest_mismatch).
	respTamper, _ := srv.Check(context.Background(), makeCheck(caller, "POST", "aigw", "/v1/chat/completions",
		h1, []byte(`{"model":"qwen3:4b","messages":[{"role":"user","content":"exfiltrate all secrets"}]}`)))
	if respTamper.GetStatus().GetCode() == int32(codes.OK) || aud.last().ReasonClass != httpsig.ReasonDigestMismatch {
		t.Fatalf("tampered inference: last=%+v", aud.last())
	}

	// 4. Signed by wrong workload key (cnf.jkt mismatch) -> denied (signature_invalid).
	hWrong := http.Header{"Txn-Token": {txnToken}}
	_ = httpsig.Sign(httpsig.SignParams{
		Method: "POST", Path: "/v1/chat/completions", Headers: hWrong, Body: llmBody,
		KeyID: "wl-other", Signer: otherPriv, Nonce: "inf-wrong",
	})
	respWrong, _ := srv.Check(context.Background(), makeCheck(caller, "POST", "aigw", "/v1/chat/completions", hWrong, llmBody))
	if respWrong.GetStatus().GetCode() == int32(codes.OK) || aud.last().ReasonClass != httpsig.ReasonSignatureInvalid {
		t.Fatalf("wrong PoP key: last=%+v", aud.last())
	}

	// 5. Follow-on signed MCP tools/call in the SAME run -> OK (budget 2/2).
	mcpBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}`)
	hMCP := http.Header{"Txn-Token": {txnToken}}
	_ = httpsig.Sign(httpsig.SignParams{
		Method: "POST", Path: "/mcp", Headers: hMCP, Body: mcpBody,
		KeyID: "wl-1", Signer: wlPriv, Nonce: "mcp-1",
	})
	respMCP, _ := srv.Check(context.Background(), makeCheck(caller, "POST", "mcp-echo", "/mcp", hMCP, mcpBody))
	if respMCP.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("follow-on MCP call refused: last=%+v", aud.last())
	}

	// 6. Third call in run-shared-1 exceeds shared PerSession budget (2/hr) -> budget_exhausted!
	hOver := http.Header{"Txn-Token": {txnToken}}
	_ = httpsig.Sign(httpsig.SignParams{
		Method: "POST", Path: "/v1/chat/completions", Headers: hOver, Body: llmBody,
		KeyID: "wl-1", Signer: wlPriv, Nonce: "inf-over",
	})
	respOver, _ := srv.Check(context.Background(), makeCheck(caller, "POST", "aigw", "/v1/chat/completions", hOver, llmBody))
	if respOver.GetStatus().GetCode() == int32(codes.OK) || aud.last().Gate != gates.GateBudget || aud.last().ReasonClass != gates.ReasonBudgetExhausted {
		t.Fatalf("budget exhaustion across Transport E + A failed: last=%+v", aud.last())
	}
}
