package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/babywyrm/nullfield/pkg/intent"
)

func TestExtProcHTTPMuxServesJWKSHealthAndMetrics(t *testing.T) {
	signer, err := intent.NewSigner(intent.SignerConfig{
		KeyID:  "mux-k1",
		Issuer: "https://extproc.nullfield.internal",
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := newHTTPMux(signer)

	for _, path := range []string{"/healthz", "/readyz", "/.well-known/jwks.json", "/metrics"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, rec.Code)
		}
	}

	jwksRec := httptest.NewRecorder()
	mux.ServeHTTP(jwksRec, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	if !strings.Contains(jwksRec.Body.String(), `"mux-k1"`) {
		t.Fatalf("JWKS missing mux-k1: %s", jwksRec.Body.String())
	}
}
