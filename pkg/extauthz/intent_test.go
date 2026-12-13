package extauthz

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	v1alpha1 "github.com/babywyrm/nullfield/api/v1alpha1"
	"github.com/babywyrm/nullfield/pkg/gates"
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
