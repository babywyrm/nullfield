package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	v1alpha1 "github.com/babywyrm/nullfield/api/v1alpha1"
	"github.com/babywyrm/nullfield/pkg/audit"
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
}
