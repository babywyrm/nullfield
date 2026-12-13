// Command nullfield-extproc runs Envoy's ExternalProcessor v3 service to mint
// signed Txn-Intent JWS receipts over model-emitted tool calls and publishes
// the corresponding JWKS plus Prometheus metrics over HTTP.
package main

import (
	"context"
	"crypto"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthv1 "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/babywyrm/nullfield/pkg/extproc"
	"github.com/babywyrm/nullfield/pkg/identity"
	"github.com/babywyrm/nullfield/pkg/intent"
	"github.com/babywyrm/nullfield/pkg/policy"
)

var version = "dev"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	grpcAddr := envOr("NULLFIELD_EXTPROC_LISTEN_ADDR", ":9193")
	httpAddr := envOr("NULLFIELD_EXTPROC_HTTP_ADDR", ":9194")
	issuer := envOr("NULLFIELD_INTENT_ISSUER", "https://extproc.nullfield.internal")
	audience := envOr("NULLFIELD_INTENT_AUDIENCE", "cluster.local")
	keyID := os.Getenv("NULLFIELD_INTENT_KID")
	ttlStr := envOr("NULLFIELD_INTENT_TTL", "60s")

	ttl, err := time.ParseDuration(ttlStr)
	if err != nil || ttl <= 0 {
		logger.Error("invalid NULLFIELD_INTENT_TTL", "value", ttlStr, "error", err)
		os.Exit(1)
	}

	var privKey crypto.Signer
	if keyPath := os.Getenv("NULLFIELD_INTENT_KEY_FILE"); keyPath != "" {
		pemBytes, err := os.ReadFile(keyPath)
		if err != nil {
			logger.Error("read NULLFIELD_INTENT_KEY_FILE", "path", keyPath, "error", err)
			os.Exit(1)
		}
		privKey, err = intent.ParseSignerKeyPEM(pemBytes)
		if err != nil {
			logger.Error("parse NULLFIELD_INTENT_KEY_FILE", "path", keyPath, "error", err)
			os.Exit(1)
		}
	}

	signer, err := intent.NewSigner(intent.SignerConfig{
		KeyID:      keyID,
		Issuer:     issuer,
		PrivateKey: privKey,
		TTL:        ttl,
	})
	if err != nil {
		logger.Error("intent signer init", "error", err)
		os.Exit(1)
	}

	var rt *identity.RunTokenVerifier
	if policyPath := os.Getenv("NULLFIELD_POLICY_PATH"); policyPath != "" {
		spec, err := policy.LoadSpecFromFile(policyPath)
		if err != nil {
			logger.Error("load policy for runToken verification", "path", policyPath, "error", err)
			os.Exit(1)
		}
		if spec.RunToken != nil {
			maxLife, _ := time.ParseDuration(spec.RunToken.MaxLifetime)
			skew, _ := time.ParseDuration(spec.RunToken.ClockSkew)
			delegates := make([]identity.RunTokenDelegate, len(spec.RunToken.Delegates))
			for i, d := range spec.RunToken.Delegates {
				delegates[i] = identity.RunTokenDelegate{Workload: d.Workload, For: d.For}
			}
			rt = identity.NewRunTokenVerifier(identity.RunTokenConfig{
				JWKSURI:     spec.RunToken.JWKSURI,
				Audience:    spec.RunToken.Audience,
				Issuer:      spec.RunToken.Issuer,
				MaxLifetime: maxLife,
				ClockSkew:   skew,
				Delegates:   delegates,
			})
			logger.Info("extproc verifying Txn-Token on RequestHeaders", "audience", spec.RunToken.Audience)
		}
	}

	lis, err := net.Listen("tcp", grpcAddr)
	if err != nil {
		logger.Error("listen grpc", "addr", grpcAddr, "error", err)
		os.Exit(1)
	}

	grpcSrv := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcSrv, extproc.NewServer(extproc.Config{
		Signer:    signer,
		Audience:  audience,
		RunTokens: rt,
		Logger:    logger,
	}))
	healthSrv := health.NewServer()
	healthSrv.SetServingStatus("", healthv1.HealthCheckResponse_SERVING)
	healthv1.RegisterHealthServer(grpcSrv, healthSrv)

	httpSrv := &http.Server{
		Addr:              httpAddr,
		Handler:           newHTTPMux(signer),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		logger.Info("nullfield ext_proc HTTP (JWKS + metrics) listening", "addr", httpAddr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("http server", "error", err)
		}
	}()

	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		logger.Info("shutting down")
		healthSrv.SetServingStatus("", healthv1.HealthCheckResponse_NOT_SERVING)
		sc, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = httpSrv.Shutdown(sc)
		cancel()
		grpcSrv.GracefulStop()
	}()

	logger.Info("nullfield ext_proc listening", "addr", grpcAddr, "issuer", issuer, "audience", audience, "version", version)
	if err := grpcSrv.Serve(lis); err != nil {
		logger.Error("serve grpc", "error", err)
		os.Exit(1)
	}
}

func newHTTPMux(signer *intent.Signer) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.Handle("/.well-known/jwks.json", signer.JWKSHandler())
	mux.Handle("/metrics", promhttp.Handler())
	return mux
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
