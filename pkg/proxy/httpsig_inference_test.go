package proxy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	v1alpha1 "github.com/babywyrm/nullfield/api/v1alpha1"
	"github.com/babywyrm/nullfield/pkg/audit"
	"github.com/babywyrm/nullfield/pkg/httpsig"
	"github.com/babywyrm/nullfield/pkg/identity"
	"github.com/babywyrm/nullfield/pkg/policy"
)

func TestStandaloneProxyMediatesSignedInferenceWithoutEnvoyOrMesh(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "OKP", "crv": "Ed25519", "kid": "agent-1",
				"x": base64.RawURLEncoding.EncodeToString(pub),
			}},
		})
	}))
	defer jwksSrv.Close()

	var upstreamSawSig bool
	ollamaMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Signature") != "" || r.Header.Get("Signature-Input") != "" {
			upstreamSawSig = true
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-1","model":"qwen3:4b","choices":[]}`))
	}))
	defer ollamaMock.Close()
	upURL, _ := url.Parse(ollamaMock.URL)

	h := NewHandler(HandlerOpts{
		UpstreamURL: upURL,
		Engine: policy.NewRuleEngine([]v1alpha1.Rule{
			{
				ID:            "allow-qwen",
				Action:        v1alpha1.ActionAllow,
				CELExpression: `request.transport == "E" && request.arguments.model == "qwen3:4b"`,
			},
			{Action: v1alpha1.ActionDeny},
		}),
		Auditor:  audit.NewLogEmitter(slog.New(slog.NewTextHandler(io.Discard, nil))),
		Verifier: &identity.NoopVerifier{},
		HTTPSig: httpsig.NewVerifier(httpsig.Config{
			Keys:   httpsig.NewJWKSKeyResolver(jwksSrv.URL),
			MaxAge: time.Minute,
		}),
		HTTPSigRequired:  true,
		MediateInference: true,
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	qwenBody := []byte(`{"model":"qwen3:4b","messages":[{"role":"user","content":"hello"}]}`)

	// 1. Unsigned call -> 403
	r1, err := http.Post(proxySrv.URL+"/v1/chat/completions", "application/json", bytes.NewReader(qwenBody))
	if err != nil {
		t.Fatal(err)
	}
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusForbidden {
		t.Fatalf("unsigned proxy inference status = %d, want 403", r1.StatusCode)
	}

	// 2. Signed call for disallowed model -> 403
	badModel := []byte(`{"model":"unapproved:70b","messages":[{"role":"user","content":"hello"}]}`)
	reqBad, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/v1/chat/completions", bytes.NewReader(badModel))
	_ = httpsig.Sign(httpsig.SignParams{
		Method: "POST", Path: "/v1/chat/completions", Headers: reqBad.Header, Body: badModel,
		KeyID: "agent-1", Signer: priv, Nonce: "p-bad",
	})
	r2, err := http.DefaultClient.Do(reqBad)
	if err != nil {
		t.Fatal(err)
	}
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusForbidden {
		t.Fatalf("disallowed model status = %d, want 403", r2.StatusCode)
	}

	// 3. Valid signed call for qwen3:4b -> 200 and strips Signature headers upstream.
	reqOK, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/v1/chat/completions", bytes.NewReader(qwenBody))
	_ = httpsig.Sign(httpsig.SignParams{
		Method: "POST", Path: "/v1/chat/completions", Headers: reqOK.Header, Body: qwenBody,
		KeyID: "agent-1", Signer: priv, Nonce: "p-ok",
	})
	r3, err := http.DefaultClient.Do(reqOK)
	if err != nil {
		t.Fatal(err)
	}
	_ = r3.Body.Close()
	if r3.StatusCode != http.StatusOK {
		t.Fatalf("valid signed inference status = %d, want 200", r3.StatusCode)
	}
	if upstreamSawSig {
		t.Fatal("proxy leaked Signature/Signature-Input headers to upstream")
	}
}
