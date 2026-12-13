package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthv1 "google.golang.org/grpc/health/grpc_health_v1"

	v1alpha1 "github.com/babywyrm/nullfield/api/v1alpha1"
	"github.com/babywyrm/nullfield/pkg/posture"
)

func TestBuildGatesRegistry(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	spec := &v1alpha1.NullfieldPolicySpec{}

	t.Run("unset runs no registry gate", func(t *testing.T) {
		t.Setenv("NULLFIELD_REGISTRY_PATH", "") // restores the caller's value after
		os.Unsetenv("NULLFIELD_REGISTRY_PATH")
		g, err := buildGates(spec, logger)
		if err != nil || g.Registry != nil {
			t.Fatalf("registry %v, err %v; want neither", g.Registry, err)
		}
		if g.Rates == nil {
			t.Fatal("no rate counter, so every rule with maxCallsPerMinute would refuse")
		}
	})

	t.Run("set but unreadable refuses to start", func(t *testing.T) {
		t.Setenv("NULLFIELD_REGISTRY_PATH", filepath.Join(t.TempDir(), "missing.yaml"))
		if _, err := buildGates(spec, logger); err == nil {
			t.Fatal("started without the registry it was given")
		}
	})

	t.Run("set and readable loads it", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "tools.yaml")
		os.WriteFile(path, []byte("apiVersion: nullfield.io/v1alpha1\nkind: ToolRegistry\ntools:\n  - name: echo\n"), 0o600)
		t.Setenv("NULLFIELD_REGISTRY_PATH", path)
		g, err := buildGates(spec, logger)
		if err != nil {
			t.Fatal(err)
		}
		if !g.Registry.IsRegistered("echo") {
			t.Fatal("echo not registered")
		}
	})
}

func TestAPolicyRunTokenBlockBuildsAVerifier(t *testing.T) {
	if v := runTokens(&v1alpha1.NullfieldPolicySpec{}); v != nil {
		t.Fatal("a verifier with no runToken block")
	}
	spec := &v1alpha1.NullfieldPolicySpec{RunToken: &v1alpha1.RunTokenConfig{
		JWKSURI: "http://controller/jwks", Audience: "cluster.local", MaxLifetime: "15m",
	}}
	if runTokens(spec) == nil {
		t.Fatal("a runToken block was dropped: every call would go unverified")
	}
}

func TestTheBreakerRunsOnlyWithRunTokensAndDeclaredLimits(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	rt := &v1alpha1.RunTokenConfig{JWKSURI: "http://controller/jwks", Audience: "cluster.local"}
	limits := v1alpha1.CircuitBreaker{MaxToolCallsPerSession: 50}
	t.Setenv("NULLFIELD_REGISTRY_PATH", "")
	os.Unsetenv("NULLFIELD_REGISTRY_PATH")

	for name, tc := range map[string]struct {
		spec v1alpha1.NullfieldPolicySpec
		want bool
	}{
		// Without run tokens there is no session on the mesh to key it on.
		"limits, no run tokens": {v1alpha1.NullfieldPolicySpec{CircuitBreaker: limits}, false},
		// The environment default ends a session at 5m, which would cut off a
		// long run nobody asked to limit.
		"run tokens, no limits": {v1alpha1.NullfieldPolicySpec{RunToken: rt}, false},
		"run tokens and limits": {v1alpha1.NullfieldPolicySpec{RunToken: rt, CircuitBreaker: limits}, true},
	} {
		t.Run(name, func(t *testing.T) {
			g, err := buildGates(&tc.spec, logger)
			if err != nil {
				t.Fatal(err)
			}
			if got := g.Breaker != nil; got != tc.want {
				t.Fatalf("breaker built = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestEnforceModeRefusesAPolicyWithScopeOrInspectionItCannotPerform(t *testing.T) {
	write := func(rules string) string {
		p := filepath.Join(t.TempDir(), "policy.yaml")
		doc := "apiVersion: nullfield.io/v1alpha1\nkind: NullfieldPolicy\nmetadata:\n  name: t\nspec:\n  rules:\n" + rules
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	scoped := write("    - action: SCOPE\n      scope:\n        request:\n          stripArguments: [secret]\n")
	inspected := write("    - action: ALLOW\n      inspection:\n        enabled: true\n        detectCredentials: true\n")

	for name, path := range map[string]string{"scope": scoped, "inspection": inspected} {
		t.Run(name, func(t *testing.T) {
			if _, err := loadSpecForMode(path, "enforce"); err == nil {
				t.Fatalf("enforce mode loaded a %s policy it cannot perform over ext_authz", name)
			}
			// Observe mode still loads it so an operator can shadow-test what
			// would have been scoped.
			if _, err := loadSpecForMode(path, "observe"); err != nil {
				t.Fatalf("observe mode refused %s: %v", name, err)
			}
		})
	}
}

func TestPostureMirrorHoldsHealthNotServingUntilSnapshotSyncs(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	g, err := buildGates(&v1alpha1.NullfieldPolicySpec{}, logger)
	if err != nil {
		t.Fatal(err)
	}
	if g.Posture == nil {
		t.Fatal("buildGates left Posture nil")
	}

	// Allocate port first without serving yet, proving health stays NOT_SERVING
	// before initial snapshot completes.
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := lis.Addr().String()
	_ = lis.Close()

	healthSrv := health.NewServer()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := startPostureMirror(ctx, addr, g.Posture, healthSrv, posture.ClientOptions{
		Insecure:       true,
		InitialBackoff: 20 * time.Millisecond,
		Logger:         logger,
	}, logger); err != nil {
		t.Fatalf("startPostureMirror: %v", err)
	}

	chk, err := healthSrv.Check(ctx, &healthv1.HealthCheckRequest{})
	if err != nil || chk.Status != healthv1.HealthCheckResponse_NOT_SERVING {
		t.Fatalf("health before controller snapshot = %v (err=%v), want NOT_SERVING", chk, err)
	}

	// Now bring controller up with an existing taint and verify ext_authz syncs
	// the taint BEFORE flipping health to SERVING.
	ctrlStore := posture.NewStore()
	ctrlStore.Taint(posture.Record{
		Key:       posture.PrincipalKey("spiffe://cluster.local/ns/agents/sa/tainted"),
		Principal: "spiffe://cluster.local/ns/agents/sa/tainted",
		Reason:    "pre-existing taint",
		TaintedAt: time.Now(),
		ExpiresAt: time.Now().Add(5 * time.Minute),
	})
	lis2, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer lis2.Close()
	srv := grpc.NewServer()
	posture.RegisterServer(srv, ctrlStore)
	go srv.Serve(lis2)
	defer srv.Stop()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, _ := healthSrv.Check(ctx, &healthv1.HealthCheckRequest{})
		if c != nil && c.Status == healthv1.HealthCheckResponse_SERVING {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	chk, _ = healthSrv.Check(ctx, &healthv1.HealthCheckRequest{})
	if chk == nil || chk.Status != healthv1.HealthCheckResponse_SERVING {
		t.Fatalf("health after controller snapshot = %v, want SERVING", chk)
	}
	if _, tainted := g.Posture.Check("spiffe://cluster.local/ns/agents/sa/tainted", ""); !tainted {
		t.Fatal("SERVING flipped before pre-existing taint reached g.Posture")
	}
}

func TestExtAuthzMetricsMuxExposesPrometheusAndTracksReadiness(t *testing.T) {
	healthSrv := health.NewServer()
	healthSrv.SetServingStatus("", healthv1.HealthCheckResponse_NOT_SERVING)
	mux := newMetricsMux(healthSrv)

	r1 := httptest.NewRecorder()
	mux.ServeHTTP(r1, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if r1.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz when NOT_SERVING = %d, want 503", r1.Code)
	}

	healthSrv.SetServingStatus("", healthv1.HealthCheckResponse_SERVING)
	r2 := httptest.NewRecorder()
	mux.ServeHTTP(r2, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if r2.Code != http.StatusOK {
		t.Fatalf("/readyz when SERVING = %d, want 200", r2.Code)
	}

	m := httptest.NewRecorder()
	mux.ServeHTTP(m, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if m.Code != http.StatusOK || !strings.Contains(m.Body.String(), "nullfield_") {
		t.Fatalf("/metrics status=%d, missing nullfield_ metrics", m.Code)
	}
}

func TestHTTPSignaturesBuilderFromSpec(t *testing.T) {
	if got := httpSignatures(&v1alpha1.NullfieldPolicySpec{}); got != nil {
		t.Fatalf("nil HTTPSignature returned non-nil verifier: %v", got)
	}
	v := httpSignatures(&v1alpha1.NullfieldPolicySpec{
		HTTPSignature: &v1alpha1.HTTPSignatureConfig{
			JWKSURI:   "http://issuer.local/.well-known/jwks.json",
			Required:  true,
			MaxAge:    "2m",
			ClockSkew: "5s",
		},
	})
	if v == nil {
		t.Fatal("expected non-nil httpsig.Verifier")
	}
}


