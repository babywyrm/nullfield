// Command nullfield-tetragon consumes Cilium Tetragon's node-local GetEvents
// Unix socket on multi-node clusters (EKS, GKE, AKS, k3s), evaluates host
// events through nullfield's policy engine, emits signed signals and Kubernetes
// Events, and reports taints to nullfield-controller so every nullfield-extauthz
// replica fails closed across all nodes.
package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/babywyrm/nullfield/internal/healthprobe"
	"github.com/babywyrm/nullfield/pkg/anomaly"
	"github.com/babywyrm/nullfield/pkg/audit"
	"github.com/babywyrm/nullfield/pkg/gates"
	"github.com/babywyrm/nullfield/pkg/kube"
	"github.com/babywyrm/nullfield/pkg/policy"
	"github.com/babywyrm/nullfield/pkg/posture"
	"github.com/babywyrm/nullfield/pkg/signals"
	"github.com/babywyrm/nullfield/pkg/tetragon"
)

var version = "dev"

func main() {
	if healthprobe.Requested(os.Args[1:]) {
		healthprobe.Run(os.Getenv("NULLFIELD_TETRAGON_HEALTH_ADDR"), "9192")
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	addr := envOr("NULLFIELD_TETRAGON_ADDR", "unix:///var/run/tetragon/tetragon.sock")
	policyPath := envOr("NULLFIELD_POLICY_PATH", "/etc/nullfield/policy.yaml")
	healthAddr := envOr("NULLFIELD_TETRAGON_HEALTH_ADDR", ":9192")
	ctrlAddr := envOr("NULLFIELD_POSTURE_CONTROLLER_ADDR", os.Getenv("NULLFIELD_CONTROLLER_ADDR"))
	trustDomain := envOr("NULLFIELD_TRUST_DOMAIN", "cluster.local")

	mode := tetragon.ModeObserve
	switch envOr("NULLFIELD_TETRAGON_MODE", "observe") {
	case string(tetragon.ModeEnforce):
		mode = tetragon.ModeEnforce
	case string(tetragon.ModeObserve):
		mode = tetragon.ModeObserve
	default:
		logger.Warn("unrecognised NULLFIELD_TETRAGON_MODE, defaulting to observe",
			"configured", os.Getenv("NULLFIELD_TETRAGON_MODE"))
	}

	tlsCfg, err := posture.LoadMTLSConfig(
		os.Getenv("NULLFIELD_TETRAGON_TLS_CERT"),
		os.Getenv("NULLFIELD_TETRAGON_TLS_KEY"),
		os.Getenv("NULLFIELD_TETRAGON_TLS_CA"),
		os.Getenv("NULLFIELD_TETRAGON_TLS_SERVER_NAME"),
	)
	if err != nil {
		logger.Error("tetragon TLS", "error", err)
		os.Exit(1)
	}
	if err := tetragon.ValidateAddr(addr, tlsCfg); err != nil {
		logger.Error("tetragon address", "error", err)
		os.Exit(1)
	}

	spec, err := policy.LoadSpecFromFile(policyPath)
	if err != nil {
		logger.Error("policy", "path", policyPath, "error", err)
		os.Exit(1)
	}

	taintTTL := posture.DefaultTTL
	if raw := os.Getenv("NULLFIELD_TAINT_TTL"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			logger.Error("invalid NULLFIELD_TAINT_TTL", "value", raw, "error", err)
			os.Exit(1)
		}
		taintTTL = d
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
		Emits:        []audit.EventType{audit.EventHostTainted, audit.EventArbiterDecision, audit.EventAnomalyVelocity},
		DefaultTypes: []audit.EventType{audit.EventHostTainted},
		KubeEvents:   true,
	})
	if err != nil {
		logger.Error("signals", "error", err)
		os.Exit(1)
	}
	emitters = append(emitters, sinks...)

	localStore := posture.NewStore()
	g := gates.Gates{
		Rates:   gates.NewRates(),
		Posture: localStore,
	}
	if a := spec.Anomaly; a != nil && a.Enabled && a.Velocity != nil {
		action := anomaly.AlertActionLog
		if a.Velocity.AlertAction == "DENY" {
			action = anomaly.AlertActionDeny
		}
		g.Velocity = anomaly.NewVelocityTracker(anomaly.VelocityConfig{
			Threshold: a.Velocity.Threshold, AlertAction: action,
		})
	}

	var resolver tetragon.Resolver
	if kcfg, err := kube.InCluster(); err == nil {
		if kc, err := kube.New(kcfg); err == nil {
			resolver = tetragon.NewPodResolver(kc, trustDomain)
		} else {
			logger.Warn("in-cluster kube client init failed; pod SA resolution disabled", "error", err)
		}
	} else {
		logger.Warn("in-cluster kube config unavailable; pod SA resolution disabled", "error", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	var onTaint func(context.Context, posture.Record)
	if ctrlAddr != "" {
		ctrlOpts, err := posture.ClientOptionsFromEnv("NULLFIELD_CONTROLLER", logger)
		if err != nil {
			logger.Error("controller TLS", "error", err)
			os.Exit(1)
		}
		var closeCtrl func()
		onTaint, closeCtrl, err = connectControllerPosture(ctx, ctrlAddr, localStore, ctrlOpts, logger)
		if err != nil {
			logger.Error("controller posture sync", "addr", ctrlAddr, "error", err)
			os.Exit(1)
		}
		defer closeCtrl()
	} else if mode == tetragon.ModeEnforce {
		logger.Warn("enforce mode without NULLFIELD_CONTROLLER_ADDR; taints stay local to this process")
	}

	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				localStore.Sweep()
			}
		}
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.Handle("/metrics", promhttp.Handler())
	healthSrv := &http.Server{Addr: healthAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := healthSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("health server", "error", err)
		}
	}()
	defer func() {
		sc, scCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer scCancel()
		_ = healthSrv.Shutdown(sc)
	}()

	consumer := tetragon.NewConsumer(tetragon.Config{
		Mode:            mode,
		Engine:          policy.NewRuleEngine(spec.Rules),
		Gates:           g,
		Posture:         localStore,
		TaintTTL:        taintTTL,
		Resolver:        resolver,
		Audit:           audit.NewMultiEmitter(emitters...),
		Logger:          logger,
		AllowNamespaces: splitCSV(os.Getenv("NULLFIELD_TETRAGON_ALLOW_NAMESPACES")),
		DenyNamespaces:  splitCSV(os.Getenv("NULLFIELD_TETRAGON_DENY_NAMESPACES")),
		OnTaint:         onTaint,
	})

	logger.Info("nullfield-tetragon starting",
		"addr", addr, "mode", mode, "controller", ctrlAddr, "version", version)
	if err := consumer.Run(ctx, addr, tlsCfg); err != nil {
		logger.Error("tetragon consumer", "error", err)
		os.Exit(1)
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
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

// connectControllerPosture pairs ReportTaint with a WatchTaints Mirror onto
// localStore so operator clears via /admin/posture/{key} also clear node-local
// deduplication state, allowing subsequent violations inside the original TTL
// to re-taint immediately.
func connectControllerPosture(
	ctx context.Context,
	ctrlAddr string,
	localStore *posture.Store,
	opts posture.ClientOptions,
	logger *slog.Logger,
) (func(context.Context, posture.Record), func(), error) {
	rep, err := posture.NewReporter(ctrlAddr, opts)
	if err != nil {
		return nil, nil, err
	}
	mirror, err := posture.NewMirror(ctrlAddr, localStore, opts)
	if err != nil {
		_ = rep.Close()
		return nil, nil, err
	}
	go mirror.Run(ctx)
	onTaint := func(c context.Context, r posture.Record) {
		rc, cancel := context.WithTimeout(c, 3*time.Second)
		defer cancel()
		if err := rep.ReportTaint(rc, r); err != nil {
			logger.Warn("report taint failed", "key", r.Key, "error", err)
		}
	}
	return onTaint, func() { _ = rep.Close() }, nil
}
