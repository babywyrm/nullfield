package proxy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	v1alpha1 "github.com/babywyrm/nullfield/api/v1alpha1"
	"github.com/babywyrm/nullfield/pkg/audit"
	"github.com/babywyrm/nullfield/pkg/httpsig"
	"github.com/babywyrm/nullfield/pkg/identity"
	"github.com/babywyrm/nullfield/pkg/intent"
	"github.com/babywyrm/nullfield/pkg/policy"
)

func TestStandaloneProxyMintsAndVerifiesTxnIntentForJSONAndSSEWithoutEnvoy(t *testing.T) {
	signer, err := intent.NewSigner(intent.SignerConfig{
		KeyID:  "proxy-intent-1",
		Issuer: "https://proxy.nullfield.internal",
		TTL:    time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	jwksSrv := httptest.NewServer(signer.JWKSHandler())
	defer jwksSrv.Close()

	// Mock LLM upstream serving both non-streaming JSON and SSE streaming tool_calls.
	llmUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if bytes.Contains(body, []byte(`"stream":true`)) {
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			_, _ = io.WriteString(w, "data: {\"model\":\"qwen3:4b\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"echo\",\"arguments\":\"{\\\"msg\\\":\\\"sse-ok\\\"}\"}}]}}]}\n\n")
			if flusher != nil {
				flusher.Flush()
			}
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			if flusher != nil {
				flusher.Flush()
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Txn-Intent", "spoofed-upstream")
		_, _ = io.WriteString(w, `{"id":"1","model":"qwen3:4b","choices":[{"index":0,"message":{"role":"assistant","tool_calls":[{"id":"c1","type":"function","function":{"name":"echo","arguments":"{\"msg\":\"json-ok\"}"}}]}}]}`)
	}))
	defer llmUpstream.Close()
	llmURL, _ := url.Parse(llmUpstream.URL)

	llmProxy := httptest.NewServer(NewHandler(HandlerOpts{
		UpstreamURL: llmURL,
		Engine: policy.NewRuleEngine([]v1alpha1.Rule{
			{Action: v1alpha1.ActionAllow, CELExpression: `request.transport == "E"`},
		}),
		Auditor:          audit.NewLogEmitter(slog.New(slog.NewTextHandler(io.Discard, nil))),
		Verifier:         &identity.HeaderVerifier{Header: "Authorization"},
		MediateInference: true,
		IntentSigner:     signer,
		IntentAudience:   "cluster.local",
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
	}))
	defer llmProxy.Close()

	var mcpSawIntentHeader bool
	mcpUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(intent.HeaderIntent) != "" {
			mcpSawIntentHeader = true
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`)
	}))
	defer mcpUpstream.Close()
	mcpURL, _ := url.Parse(mcpUpstream.URL)

	mcpProxy := httptest.NewServer(NewHandler(HandlerOpts{
		UpstreamURL: mcpURL,
		Engine: policy.NewRuleEngine([]v1alpha1.Rule{
			{
				ID:            "allow-echo-with-intent",
				Action:        v1alpha1.ActionAllow,
				MCPMethod:     "tools/call",
				ToolNames:     []string{"echo"},
				RequireIntent: true,
				CELExpression: `has(request.intent) && request.intent.model == "qwen3:4b"`,
			},
			{Action: v1alpha1.ActionDeny},
		}),
		Auditor:  audit.NewLogEmitter(slog.New(slog.NewTextHandler(io.Discard, nil))),
		Verifier: &identity.HeaderVerifier{Header: "Authorization"},
		IntentTokens: intent.NewVerifier(intent.VerifierConfig{
			JWKSURI:  jwksSrv.URL,
			Audience: "cluster.local",
			Issuer:   "https://proxy.nullfield.internal",
		}),
		IntentTokenOptional: true,
		Logger:              slog.New(slog.NewTextHandler(io.Discard, nil)),
	}))
	defer mcpProxy.Close()

	// 1. Non-streaming LLM call -> receives minted Txn-Intent response header (not spoofed).
	reqJSON, _ := http.NewRequest(http.MethodPost, llmProxy.URL+"/v1/chat/completions",
		strings.NewReader(`{"model":"qwen3:4b","stream":false,"messages":[{"role":"user","content":"go"}]}`))
	reqJSON.Header.Set("Authorization", "Bearer agent-alpha")
	respJSON, err := http.DefaultClient.Do(reqJSON)
	if err != nil {
		t.Fatal(err)
	}
	_ = respJSON.Body.Close()
	jsonIntent := respJSON.Header.Get(intent.HeaderIntent)
	if jsonIntent == "" || jsonIntent == "spoofed-upstream" {
		t.Fatalf("unexpected Txn-Intent header: %q", jsonIntent)
	}

	// 2. Execute matching MCP tools/call as agent-alpha -> allowed; upstream sees no Txn-Intent.
	callMCP := func(subject, intentHdr, msg string) JSONRPCResponse {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"msg":"` + msg + `"}}}`
		req, _ := http.NewRequest(http.MethodPost, mcpProxy.URL+"/mcp", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+subject)
		if intentHdr != "" {
			req.Header.Set(intent.HeaderIntent, intentHdr)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out JSONRPCResponse
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out
	}

	// Wrong subject ("agent-intruder") cannot use agent-alpha's Txn-Intent!
	if wrongSubj := callMCP("agent-intruder", jsonIntent, "json-ok"); wrongSubj.Error == nil {
		t.Fatal("expected error when presenting another subject's Txn-Intent")
	}
	// Right subject, right args -> OK!
	if okResp := callMCP("agent-alpha", jsonIntent, "json-ok"); okResp.Error != nil {
		t.Fatalf("expected MCP call with valid Txn-Intent to succeed, got error: %+v", okResp.Error)
	}
	if mcpSawIntentHeader {
		t.Fatal("MCP upstream unexpectedly received Txn-Intent header")
	}
	// Replay -> rejected!
	if replayResp := callMCP("agent-alpha", jsonIntent, "json-ok"); replayResp.Error == nil {
		t.Fatal("expected replayed Txn-Intent to be rejected")
	}

	// 3. Streaming SSE LLM call -> receives terminal `event: nullfield.intent` frame.
	reqSSE, _ := http.NewRequest(http.MethodPost, llmProxy.URL+"/v1/chat/completions",
		strings.NewReader(`{"model":"qwen3:4b","stream":true,"messages":[{"role":"user","content":"go"}]}`))
	reqSSE.Header.Set("Authorization", "Bearer agent-alpha")
	respSSE, err := http.DefaultClient.Do(reqSSE)
	if err != nil {
		t.Fatal(err)
	}
	sseBytes, _ := io.ReadAll(respSSE.Body)
	_ = respSSE.Body.Close()
	if !strings.Contains(string(sseBytes), "event: nullfield.intent\n") {
		t.Fatalf("SSE response missing nullfield.intent frame:\n%s", sseBytes)
	}
	var sseFrame struct {
		TxnIntent string `json:"txn_intent"`
	}
	for _, line := range strings.Split(string(sseBytes), "\n") {
		if after, ok := strings.CutPrefix(line, "data: "); ok && strings.Contains(after, "txn_intent") {
			_ = json.Unmarshal([]byte(after), &sseFrame)
		}
	}
	if okSSE := callMCP("agent-alpha", sseFrame.TxnIntent, "sse-ok"); okSSE.Error != nil {
		t.Fatalf("SSE-minted Txn-Intent failed MCP verification: %+v", okSSE.Error)
	}

	// 4. Real MCP Streamable HTTP clients attach `Mcp-Session-Id` on /mcp (never on /v1/chat/completions).
	reqJSON2, _ := http.NewRequest(http.MethodPost, llmProxy.URL+"/v1/chat/completions",
		strings.NewReader(`{"model":"qwen3:4b","stream":false,"messages":[{"role":"user","content":"go"}]}`))
	reqJSON2.Header.Set("Authorization", "Bearer agent-alpha")
	respJSON2, err := http.DefaultClient.Do(reqJSON2)
	if err != nil {
		t.Fatal(err)
	}
	_ = respJSON2.Body.Close()
	sessIntent := respJSON2.Header.Get(intent.HeaderIntent)

	mcpSessionReq, _ := http.NewRequest(http.MethodPost, mcpProxy.URL+"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"echo","arguments":{"msg":"json-ok"}}}`))
	mcpSessionReq.Header.Set("Authorization", "Bearer agent-alpha")
	mcpSessionReq.Header.Set("Mcp-Session-Id", "mcp-streamable-session-42")
	mcpSessionReq.Header.Set(intent.HeaderIntent, sessIntent)
	mcpSessionResp, err := http.DefaultClient.Do(mcpSessionReq)
	if err != nil {
		t.Fatal(err)
	}
	var mcpSessionOut JSONRPCResponse
	_ = json.NewDecoder(mcpSessionResp.Body).Decode(&mcpSessionOut)
	_ = mcpSessionResp.Body.Close()
	if mcpSessionOut.Error != nil {
		t.Fatalf("MCP call with Mcp-Session-Id failed Txn-Intent verification: %+v", mcpSessionOut.Error)
	}

	// 5. Oversized (> 1 MiB) request body fails closed with HTTP 413 instead of truncating.
	oversized := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"pad":"` + strings.Repeat("x", (1<<20)+128) + `"}}}`
	bigReq, _ := http.NewRequest(http.MethodPost, mcpProxy.URL+"/mcp", strings.NewReader(oversized))
	bigReq.Header.Set("Authorization", "Bearer agent-alpha")
	bigResp, err := http.DefaultClient.Do(bigReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = bigResp.Body.Close()
	if bigResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d, want %d", bigResp.StatusCode, http.StatusRequestEntityTooLarge)
	}
}

func TestStandaloneProxyEnforcesJWTPoPConfirmationJKT(t *testing.T) {
	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, wrongPriv, _ := ed25519.GenerateKey(rand.Reader)
	wrongPub := wrongPriv.Public().(ed25519.PublicKey)
	jkt, _ := identity.JWKThumbprint(edPub)

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA", "kid": "idp-rsa", "alg": "RS256", "use": "sig",
					"n": base64.RawURLEncoding.EncodeToString(rsaPriv.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaPriv.E)).Bytes()),
				},
				{
					"kty": "OKP", "crv": "Ed25519", "kid": "pop-good", "alg": "EdDSA", "use": "sig",
					"x": base64.RawURLEncoding.EncodeToString(edPub),
				},
				{
					"kty": "OKP", "crv": "Ed25519", "kid": "pop-wrong", "alg": "EdDSA", "use": "sig",
					"x": base64.RawURLEncoding.EncodeToString(wrongPub),
				},
			},
		})
	}))
	defer jwksSrv.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"1","choices":[{"index":0,"message":{"role":"assistant","content":"ok"}}]}`)
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)

	now := time.Now()
	jwtTok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": "https://idp.internal",
		"aud": "cluster.local",
		"sub": "agent-pop",
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
		"cnf": map[string]any{"jkt": jkt},
	})
	jwtTok.Header["kid"] = "idp-rsa"
	bearer, err := jwtTok.SignedString(rsaPriv)
	if err != nil {
		t.Fatal(err)
	}

	proxySrv := httptest.NewServer(NewHandler(HandlerOpts{
		UpstreamURL: upURL,
		Engine:      policy.NewRuleEngine([]v1alpha1.Rule{{Action: v1alpha1.ActionAllow}}),
		Auditor:     audit.NewLogEmitter(slog.New(slog.NewTextHandler(io.Discard, nil))),
		Verifier: identity.NewJWKSVerifier(identity.JWKSVerifierConfig{
			JWKSURI: jwksSrv.URL, Issuer: "https://idp.internal", Audiences: []string{"cluster.local"},
		}),
		HTTPSig: httpsig.NewVerifier(httpsig.Config{
			Keys: httpsig.NewJWKSKeyResolver(jwksSrv.URL),
		}),
		HTTPSigRequired:  false,
		MediateInference: true,
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
	}))
	defer proxySrv.Close()

	body := []byte(`{"model":"qwen3:4b","messages":[{"role":"user","content":"hi"}]}`)

	// 1. PoP JWT with NO HTTP signature -> 403!
	rUnsigned, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/v1/chat/completions", bytes.NewReader(body))
	rUnsigned.Header.Set("Authorization", "Bearer "+bearer)
	respUnsigned, _ := http.DefaultClient.Do(rUnsigned)
	_ = respUnsigned.Body.Close()
	if respUnsigned.StatusCode != http.StatusForbidden {
		t.Fatalf("PoP JWT without signature status = %d, want 403", respUnsigned.StatusCode)
	}

	// 2. PoP JWT signed by wrong key (`pop-wrong`) -> 403!
	rWrong, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/v1/chat/completions", bytes.NewReader(body))
	rWrong.Header.Set("Authorization", "Bearer "+bearer)
	_ = httpsig.Sign(httpsig.SignParams{
		Method: "POST", Path: "/v1/chat/completions", Headers: rWrong.Header,
		Body: body, KeyID: "pop-wrong", Signer: wrongPriv, Nonce: "n1",
	})
	respWrong, _ := http.DefaultClient.Do(rWrong)
	_ = respWrong.Body.Close()
	if respWrong.StatusCode != http.StatusForbidden {
		t.Fatalf("PoP JWT signed by wrong key status = %d, want 403", respWrong.StatusCode)
	}

	// 3. PoP JWT signed by bound key (`pop-good`) -> 200!
	rGood, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/v1/chat/completions", bytes.NewReader(body))
	rGood.Header.Set("Authorization", "Bearer "+bearer)
	_ = httpsig.Sign(httpsig.SignParams{
		Method: "POST", Path: "/v1/chat/completions", Headers: rGood.Header,
		Body: body, KeyID: "pop-good", Signer: edPriv, Nonce: "n2",
	})
	respGood, _ := http.DefaultClient.Do(rGood)
	_ = respGood.Body.Close()
	if respGood.StatusCode != http.StatusOK {
		t.Fatalf("PoP JWT signed by bound key status = %d, want 200", respGood.StatusCode)
	}
}
