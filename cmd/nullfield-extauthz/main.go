// Command nullfield-extauthz answers Envoy external authorization checks using
// nullfield's policy engine. The mesh intercepts; this decides.
//
// It is a separate binary from the proxy on purpose: the proxy terminates and
// forwards traffic, this only ever answers questions about it. Keeping them
// apart means a fault in the decision service cannot drop a request it was never
// carrying.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthv1 "google.golang.org/grpc/health/grpc_health_v1"

	v1alpha1 "github.com/babywyrm/nullfield/api/v1alpha1"
	"github.com/babywyrm/nullfield/internal/config"
	"github.com/babywyrm/nullfield/pkg/anomaly"
	"github.com/babywyrm/nullfield/pkg/audit"
	"github.com/babywyrm/nullfield/pkg/budget"
	"github.com/babywyrm/nullfield/pkg/circuit"
	"github.com/babywyrm/nullfield/pkg/extauthz"
	"github.com/babywyrm/nullfield/pkg/gates"
	"github.com/babywyrm/nullfield/pkg/httpsig"
	"github.com/babywyrm/nullfield/pkg/identity"
	"github.com/babywyrm/nullfield/pkg/intent"
	"github.com/babywyrm/nullfield/pkg/kube"
	"github.com/babywyrm/nullfield/pkg/operations"
	"github.com/babywyrm/nullfield/pkg/policy"
	"github.com/babywyrm/nullfield/pkg/posture"
	"github.com/babywyrm/nullfield/pkg/registry"
	"github.com/babywyrm/nullfield/pkg/signals"
	"github.com/babywyrm/nullfield/pkg/tetragon"
)

var version = "dev"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	cfg, err := config.Load()
	if err != nil {
		logger.Error("configuration", "error", err)
		os.Exit(1)
	}

	mode := extauthz.Mode(cfg.ExtAuthzMode)
	if !mode.Valid() {
		// Loud, because silently observing when an operator asked to enforce is
		// a security failure, and silently enforcing is an availability one.
		logger.Warn("unrecognised ext_authz mode, defaulting to observe",
			"configured", cfg.ExtAuthzMode,
			"valid", []string{string(extauthz.ModeNoOp), string(extauthz.ModeObserve), string(extauthz.ModeEnforce)})
	}

	spec, err := loadSpecForMode(cfg.PolicyPath, mode)
	if err != nil {
		logger.Error("policy engine", "error", err)
		os.Exit(1)
	}
	g, err := buildGates(spec, logger)
	if err != nil {
		logger.Error("gates", "error", err)
		os.Exit(1)
	}

	// ponytail: Sweep only drops runs past twice maxSessionDuration, so a
	// calls-only limit keeps one small entry per run until restart. Bound it
	// by token expiry if run volume makes that matter.
	go func() {
		for range time.Tick(time.Minute) {
			if g.Breaker != nil {
				g.Breaker.Sweep()
			}
			if g.Posture != nil {
				g.Posture.Sweep()
			}
		}
	}()

	rt := runTokens(spec)
	var forwardTo []string
	if rt != nil {
		forwardTo = spec.RunToken.ForwardTo
		logger.Info("run tokens verified",
			"audience", spec.RunToken.Audience,
			"optional", spec.RunToken.Optional,
			"forwardTo", forwardTo)
	}
	hs := httpSignatures(spec)
	var sigForwardTo []string
	if hs != nil {
		sigForwardTo = spec.HTTPSignature.ForwardTo
		logger.Info("http signatures verified",
			"jwksUri", spec.HTTPSignature.JWKSURI,
			"required", spec.HTTPSignature.Required,
			"forwardTo", sigForwardTo)
	}
	it := intentTokens(spec)
	var intentForwardTo []string
	if it != nil {
		intentForwardTo = spec.IntentToken.ForwardTo
		logger.Info("intent tokens verified",
			"jwksUri", spec.IntentToken.JWKSURI,
			"audience", spec.IntentToken.Audience,
			"optional", spec.IntentToken.Optional,
			"forwardTo", intentForwardTo)
	}
	var ops *operations.Map
	if dir := os.Getenv("NULLFIELD_OPERATIONS_DIR"); dir != "" {
		if ops, err = operations.LoadDir(dir); err != nil {
			logger.Error("operation maps", "error", err)
			os.Exit(1)
		}
		logger.Info("loaded operation maps", "dir", dir)
	}
	emitters := []audit.Emitter{audit.NewLogEmitter(logger), audit.NewMetricsEmitter()}
	if endpoint := os.Getenv("NULLFIELD_AUDIT_ENDPOINT"); endpoint != "" {
		shutdown, err := audit.InitOTLP(context.Background(), endpoint, logger)
		if err != nil {
			logger.Error("OTLP export", "endpoint", endpoint, "error", err)
			os.Exit(1)
		}
		defer shutdown(context.Background())
		emitters = append(emitters, audit.NewOTLPEmitter())
	}

	sinks, err := signals.FromEnv(logger, signals.Options{
		Emits:        []audit.EventType{audit.EventCircuitTripped, audit.EventArbiterDecision, audit.EventAnomalyVelocity, audit.EventHostTainted},
		DefaultTypes: []audit.EventType{audit.EventCircuitTripped, audit.EventHostTainted},
		KubeEvents:   true,
	})
	if err != nil {
		logger.Error("signals", "error", err)
		os.Exit(1)
	}
	emitters = append(emitters, sinks...)
	multiAudit := audit.NewMultiEmitter(emitters...)
	engine := policy.NewRuleEngine(spec.Rules)

	rootCtx, rootCancel := context.WithCancel(context.Background())
	defer rootCancel()

	server := extauthz.NewServer(extauthz.Config{
		Mode:              mode,
		Engine:            engine,
		Gates:             g,
		RunTokens:         rt,
		RunTokenOptional:  rt != nil && spec.RunToken.Optional,
		RunTokenForwardTo: forwardTo,
		HTTPSig:             hs,
		HTTPSigRequired:     hs != nil && spec.HTTPSignature.Required,
		HTTPSigForwardTo:    sigForwardTo,
		IntentTokens:        it,
		IntentTokenOptional: it != nil && spec.IntentToken.Optional,
		IntentForwardTo:     intentForwardTo,
		Operations:          ops,
		LookupAddr:        net.DefaultResolver.LookupAddr,
		Audit:             multiAudit,
		Logger:            logger,
		LogPeer:           os.Getenv("NULLFIELD_EXTAUTHZ_LOG_PEER") == "true",
	})

	listener, err := net.Listen("tcp", cfg.ExtAuthzListenAddr)
	if err != nil {
		logger.Error("listen", "addr", cfg.ExtAuthzListenAddr, "error", err)
		os.Exit(1)
	}

	grpcServer := grpc.NewServer()
	authv3.RegisterAuthorizationServer(grpcServer, server)

	// The standard gRPC health service, so Kubernetes can use a grpc probe. A
	// tcpSocket probe would report a listening socket as healthy even if the
	// Authorization service failed to register, which is the one failure that
	// matters here.
	healthSrv := health.NewServer()
	healthSrv.SetServingStatus("", healthv1.HealthCheckResponse_SERVING)
	healthv1.RegisterHealthServer(grpcServer, healthSrv)

	ctrlAddr := os.Getenv("NULLFIELD_POSTURE_CONTROLLER_ADDR")
	if ctrlAddr == "" {
		ctrlAddr = cfg.ControllerAddr
	}
	var ctrlOpts posture.ClientOptions
	if ctrlAddr != "" {
		ctrlOpts, err = posture.ClientOptionsFromEnv("NULLFIELD_CONTROLLER", logger)
		if err != nil {
			logger.Error("controller TLS", "error", err)
			os.Exit(1)
		}
		if err := startPostureMirror(rootCtx, ctrlAddr, g.Posture, healthSrv, ctrlOpts, logger); err != nil {
			logger.Error("posture mirror", "addr", ctrlAddr, "error", err)
			os.Exit(1)
		}
	}

	if tetragonAddr := os.Getenv("NULLFIELD_TETRAGON_ADDR"); tetragonAddr != "" {
		if err := startTetragonConsumer(rootCtx, tetragonAddr, mode, engine, g, multiAudit, ctrlAddr, ctrlOpts, logger); err != nil {
			logger.Error("tetragon consumer", "addr", tetragonAddr, "error", err)
			os.Exit(1)
		}
	}

	metricsAddr := os.Getenv("NULLFIELD_EXTAUTHZ_METRICS_ADDR")
	if metricsAddr == "" {
		metricsAddr = ":9192"
	}
	var metricsSrv *http.Server
	if metricsAddr != "off" && metricsAddr != "none" {
		metricsSrv = &http.Server{
			Addr:              metricsAddr,
			Handler:           newMetricsMux(healthSrv),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			logger.Info("nullfield ext_authz metrics listening", "addr", metricsAddr)
			if err := metricsSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				logger.Error("metrics server", "error", err)
			}
		}()
	}

	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		logger.Info("shutting down")
		rootCancel()
		healthSrv.SetServingStatus("", healthv1.HealthCheckResponse_NOT_SERVING)
		if metricsSrv != nil {
			sc, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = metricsSrv.Shutdown(sc)
			cancel()
		}
		grpcServer.GracefulStop()
	}()

	logger.Info("nullfield ext_authz listening",
		"addr", cfg.ExtAuthzListenAddr,
		"mode", server.Mode(),
		"policy", cfg.PolicyPath,
		"version", version)

	if err := grpcServer.Serve(listener); err != nil {
		logger.Error("serve", "error", err)
		os.Exit(1)
	}
}

// loadSpec loads the same policy file the proxy loads, through the same call
// cmd/nullfield makes.
//
// Hot reload via policy.NewHotLoader is deliberately not wired here. The proxy
// wraps its engine so swaps stay transparent to in-flight requests; doing that
// correctly for a second entrypoint is its own change, and shipping it untested
// alongside a new front door would tangle two failure modes together.
func loadSpecForMode(path string, mode extauthz.Mode) (*v1alpha1.NullfieldPolicySpec, error) {
	if path == "" {
		return nil, fmt.Errorf("no policy path configured")
	}
	spec, err := policy.LoadSpecFromFile(path)
	if err != nil {
		return nil, fmt.Errorf("load policy from %s: %w", path, err)
	}
	if mode == extauthz.ModeEnforce {
		for i, r := range spec.Rules {
			if r.Action == v1alpha1.ActionScope || r.Scope != nil {
				return nil, fmt.Errorf("policy: rule %d uses SCOPE, which nullfield-extauthz cannot enforce (ext_authz cannot mutate bodies or read responses; use the proxy or observe mode)", i)
			}
			if r.Inspection != nil && r.Inspection.Enabled {
				return nil, fmt.Errorf("policy: rule %d enables response inspection, which nullfield-extauthz cannot enforce (ext_authz sees requests only; use the proxy or observe mode)", i)
			}
		}
	}
	return spec, nil
}

// runTokens builds the run token verifier the policy asks for, or nil.
// LoadSpecFromFile has already refused a block missing its keys or trust
// domain, or with an unparseable duration.
func runTokens(spec *v1alpha1.NullfieldPolicySpec) *identity.RunTokenVerifier {
	rt := spec.RunToken
	if rt == nil {
		return nil
	}
	maxLifetime, _ := time.ParseDuration(rt.MaxLifetime)
	clockSkew, _ := time.ParseDuration(rt.ClockSkew)
	delegates := make([]identity.RunTokenDelegate, len(rt.Delegates))
	for i, d := range rt.Delegates {
		delegates[i] = identity.RunTokenDelegate{Workload: d.Workload, For: d.For}
	}
	return identity.NewRunTokenVerifier(identity.RunTokenConfig{
		JWKSURI: rt.JWKSURI, Audience: rt.Audience, Issuer: rt.Issuer,
		MaxLifetime: maxLifetime, ClockSkew: clockSkew,
		Delegates: delegates,
	})
}

func httpSignatures(spec *v1alpha1.NullfieldPolicySpec) *httpsig.Verifier {
	hs := spec.HTTPSignature
	if hs == nil {
		return nil
	}
	maxAge, _ := time.ParseDuration(hs.MaxAge)
	clockSkew, _ := time.ParseDuration(hs.ClockSkew)
	return httpsig.NewVerifier(httpsig.Config{
		Keys:              httpsig.NewJWKSKeyResolver(hs.JWKSURI),
		AllowedAlgorithms: hs.Algorithms,
		MaxAge:            maxAge,
		ClockSkew:         clockSkew,
	})
}

func intentTokens(spec *v1alpha1.NullfieldPolicySpec) *intent.Verifier {
	it := spec.IntentToken
	if it == nil {
		return nil
	}
	maxLifetime, _ := time.ParseDuration(it.MaxLifetime)
	clockSkew, _ := time.ParseDuration(it.ClockSkew)
	delegates := make([]identity.RunTokenDelegate, len(it.Delegates))
	for i, d := range it.Delegates {
		delegates[i] = identity.RunTokenDelegate{Workload: d.Workload, For: d.For}
	}
	return intent.NewVerifier(intent.VerifierConfig{
		JWKSURI:     it.JWKSURI,
		Audience:    it.Audience,
		Issuer:      it.Issuer,
		MaxLifetime: maxLifetime,
		ClockSkew:   clockSkew,
		Delegates:   delegates,
	})
}

// buildGates builds the gates the proxy runs, from the same policy.
//
// The circuit breaker is keyed on a session, and the mesh's only session is a
// run token's run ID, so it runs only with run tokens. It also needs limits
// the policy declares: the environment default ends a session after 5m,
// which would cut off a long run nobody asked to limit.
func buildGates(spec *v1alpha1.NullfieldPolicySpec, logger *slog.Logger) (gates.Gates, error) {
	g := gates.Gates{
		Rates:   gates.NewRates(),
		Posture: posture.NewStore(),
	}

	if cb := spec.CircuitBreaker; spec.RunToken != nil && (cb.MaxToolCallsPerSession > 0 || cb.MaxSessionDuration > 0) {
		g.Breaker = circuit.New(cb.MaxToolCallsPerSession, cb.MaxSessionDuration)
		logger.Info("circuit breaker per run",
			"maxCallsPerRun", cb.MaxToolCallsPerSession, "maxRunDuration", cb.MaxSessionDuration)
	}

	// Only when set explicitly. config.Load defaults the path, and an arbiter
	// deployed without a registry must not start refusing every tool because a
	// file it was never given is missing. One it was given and cannot read is a
	// refusal to start, not a quietly absent gate.
	if path, ok := os.LookupEnv("NULLFIELD_REGISTRY_PATH"); ok {
		g.Registry = registry.New()
		if err := g.Registry.LoadFromFile(path); err != nil {
			return g, fmt.Errorf("load tool registry from %s: %w", path, err)
		}
		logger.Info("loaded tool registry", "path", path, "tools", len(g.Registry.All()))
	}

	for _, r := range spec.Rules {
		if r.Budget != nil {
			g.Budgets = budget.New()
			logger.Info("budget tracking enabled")
			break
		}
	}

	if a := spec.Anomaly; a != nil && a.Enabled && a.Velocity != nil {
		action := anomaly.AlertActionLog
		if a.Velocity.AlertAction == "DENY" {
			action = anomaly.AlertActionDeny
		}
		g.Velocity = anomaly.NewVelocityTracker(anomaly.VelocityConfig{
			Threshold: a.Velocity.Threshold, AlertAction: action,
		})
		logger.Info("anomaly detection enabled",
			"velocityThreshold", a.Velocity.Threshold, "alertAction", a.Velocity.AlertAction)
	}
	return g, nil
}

// startPostureMirror keeps the gRPC health check NOT_SERVING until the initial
// WatchTaints snapshot completes, so a newly scheduled ext_authz replica on a
// multi-node cluster never admits calls for an already-tainted principal.
func startPostureMirror(
	ctx context.Context,
	ctrlAddr string,
	store *posture.Store,
	healthSrv *health.Server,
	opts posture.ClientOptions,
	logger *slog.Logger,
) error {
	healthSrv.SetServingStatus("", healthv1.HealthCheckResponse_NOT_SERVING)
	mirror, err := posture.NewMirror(ctrlAddr, store, opts)
	if err != nil {
		return err
	}
	go mirror.Run(ctx)
	go func() {
		if err := mirror.WaitReady(ctx); err != nil {
			return
		}
		healthSrv.SetServingStatus("", healthv1.HealthCheckResponse_SERVING)
		logger.Info("posture mirror initial snapshot synced; serving", "controller", ctrlAddr)
	}()
	return nil
}

func startTetragonConsumer(
	ctx context.Context,
	addr string,
	extMode extauthz.Mode,
	engine policy.Engine,
	g gates.Gates,
	auditEmitter audit.Emitter,
	ctrlAddr string,
	ctrlOpts posture.ClientOptions,
	logger *slog.Logger,
) error {
	tlsCfg, err := posture.LoadMTLSConfig(
		os.Getenv("NULLFIELD_TETRAGON_TLS_CERT"),
		os.Getenv("NULLFIELD_TETRAGON_TLS_KEY"),
		os.Getenv("NULLFIELD_TETRAGON_TLS_CA"),
		os.Getenv("NULLFIELD_TETRAGON_TLS_SERVER_NAME"),
	)
	if err != nil {
		return err
	}
	if err := tetragon.ValidateAddr(addr, tlsCfg); err != nil {
		return err
	}

	tetMode := tetragon.ModeObserve
	switch os.Getenv("NULLFIELD_TETRAGON_MODE") {
	case string(tetragon.ModeEnforce):
		tetMode = tetragon.ModeEnforce
	case string(tetragon.ModeObserve):
		tetMode = tetragon.ModeObserve
	case "":
		if extMode == extauthz.ModeEnforce {
			tetMode = tetragon.ModeEnforce
		}
	default:
		logger.Warn("unrecognised NULLFIELD_TETRAGON_MODE, defaulting to observe",
			"configured", os.Getenv("NULLFIELD_TETRAGON_MODE"))
	}

	taintTTL := posture.DefaultTTL
	if raw := os.Getenv("NULLFIELD_TAINT_TTL"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("invalid NULLFIELD_TAINT_TTL %q: %w", raw, err)
		}
		taintTTL = d
	}

	trustDomain := os.Getenv("NULLFIELD_TRUST_DOMAIN")
	if trustDomain == "" {
		trustDomain = "cluster.local"
	}
	var resolver tetragon.Resolver
	if kcfg, err := kube.InCluster(); err == nil {
		if kc, err := kube.New(kcfg); err == nil {
			resolver = tetragon.NewPodResolver(kc, trustDomain)
		} else {
			logger.Warn("in-cluster kube client init failed; Tetragon pod SA resolution disabled", "error", err)
		}
	} else {
		logger.Warn("in-cluster kube config unavailable; Tetragon pod SA resolution disabled", "error", err)
	}

	var onTaint func(context.Context, posture.Record)
	if ctrlAddr != "" {
		rep, err := posture.NewReporter(ctrlAddr, ctrlOpts)
		if err != nil {
			return err
		}
		go func() {
			<-ctx.Done()
			_ = rep.Close()
		}()
		onTaint = func(c context.Context, r posture.Record) {
			rc, cancel := context.WithTimeout(c, 3*time.Second)
			defer cancel()
			if err := rep.ReportTaint(rc, r); err != nil {
				logger.Warn("report taint to controller failed", "key", r.Key, "error", err)
			}
		}
	}

	consumer := tetragon.NewConsumer(tetragon.Config{
		Mode:            tetMode,
		Engine:          engine,
		Gates:           g,
		Posture:         g.Posture,
		TaintTTL:        taintTTL,
		Resolver:        resolver,
		Audit:           auditEmitter,
		Logger:          logger,
		AllowNamespaces: splitCSV(os.Getenv("NULLFIELD_TETRAGON_ALLOW_NAMESPACES")),
		DenyNamespaces:  splitCSV(os.Getenv("NULLFIELD_TETRAGON_DENY_NAMESPACES")),
		OnTaint:         onTaint,
	})
	logger.Info("tetragon posture consumer enabled",
		"addr", addr, "mode", tetMode, "taintTTL", taintTTL, "trustDomain", trustDomain)
	go func() {
		if err := consumer.Run(ctx, addr, tlsCfg); err != nil {
			logger.Error("tetragon consumer stopped", "error", err)
		}
	}()
	return nil
}

func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func newMetricsMux(healthSrv *health.Server) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		chk, err := healthSrv.Check(r.Context(), &healthv1.HealthCheckRequest{})
		if err != nil || chk.GetStatus() != healthv1.HealthCheckResponse_SERVING {
			http.Error(w, "not serving", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.Handle("/metrics", promhttp.Handler())
	return mux
}
