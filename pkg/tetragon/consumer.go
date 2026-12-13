package tetragon

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"google.golang.org/grpc/credentials"

	"github.com/babywyrm/nullfield/internal/tetragonpb"
	"github.com/babywyrm/nullfield/pkg/audit"
	"github.com/babywyrm/nullfield/pkg/gates"
	"github.com/babywyrm/nullfield/pkg/identity"
	"github.com/babywyrm/nullfield/pkg/policy"
	"github.com/babywyrm/nullfield/pkg/posture"
)

type Mode string

const (
	ModeObserve Mode = "observe"
	ModeEnforce Mode = "enforce"
)

// DefaultDenyNamespaces excludes control-plane namespaces inside Tetragon's
// daemon filter before events traverse the socket.
var DefaultDenyNamespaces = []string{
	"kube-system",
	"istio-system",
	"gatekeeper-system",
	"envoy-gateway-system",
	"envoy-ai-gateway-system",
}

// ValidateAddr enforces the spec invariant that Tetragon's gRPC socket never
// connects over unauthenticated TCP. FineGuidanceSensors serves AddTracingPolicy
// and DeleteTracingPolicy on the same port as GetEvents.
func ValidateAddr(addr string, tlsCfg *tls.Config) error {
	a := strings.TrimSpace(addr)
	if a == "" {
		return errors.New("tetragon: empty gRPC address")
	}
	if strings.HasPrefix(a, "unix://") || strings.HasPrefix(a, "unix:") {
		return nil
	}
	if tlsCfg == nil || len(tlsCfg.Certificates) == 0 || tlsCfg.RootCAs == nil {
		return fmt.Errorf("tetragon: refusing non-unix address %q without mutual TLS (FineGuidanceSensors exposes AddTracingPolicy on the same server; use unix:///var/run/tetragon/tetragon.sock or mutual TLS)", addr)
	}
	return nil
}

// Config wires a Consumer onto nullfield's policy engine, gates, posture store,
// and audit emitters.
type Config struct {
	Mode            Mode
	Engine          policy.Engine
	Gates           gates.Gates
	Posture         *posture.Store
	TaintTTL        time.Duration
	Resolver        Resolver
	Audit           audit.Emitter
	Logger          *slog.Logger
	AllowNamespaces []string
	DenyNamespaces  []string
	// OnTaint is invoked whenever enforce mode writes a taint record, allowing
	// node-local DaemonSet agents to forward taints to nullfield-controller.
	OnTaint func(ctx context.Context, r posture.Record)
}

type Consumer struct {
	mode     Mode
	engine   policy.Engine
	gates    gates.Gates
	posture  *posture.Store
	taintTTL time.Duration
	resolver Resolver
	audit    audit.Emitter
	logger   *slog.Logger
	req      *tetragonpb.GetEventsRequest
	onTaint  func(ctx context.Context, r posture.Record)
}

func NewConsumer(cfg Config) *Consumer {
	mode := cfg.Mode
	if mode != ModeEnforce {
		mode = ModeObserve
	}
	ttl := cfg.TaintTTL
	if ttl <= 0 {
		ttl = posture.DefaultTTL
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	denyNS := cfg.DenyNamespaces
	if len(denyNS) == 0 {
		denyNS = DefaultDenyNamespaces
	}

	req := &tetragonpb.GetEventsRequest{
		DenyList: []tetragonpb.Filter{{Namespace: denyNS}},
	}
	if len(cfg.AllowNamespaces) > 0 {
		req.AllowList = []tetragonpb.Filter{{
			Namespace: cfg.AllowNamespaces,
			EventSet:  []tetragonpb.EventType{tetragonpb.EventTypeProcessExec, tetragonpb.EventTypeProcessKprobe},
		}}
	} else {
		req.AllowList = []tetragonpb.Filter{{
			EventSet: []tetragonpb.EventType{tetragonpb.EventTypeProcessExec, tetragonpb.EventTypeProcessKprobe},
		}}
	}

	store := cfg.Posture
	if store == nil {
		store = posture.NewStore()
	}

	return &Consumer{
		mode:     mode,
		engine:   cfg.Engine,
		gates:    cfg.Gates,
		posture:  store,
		taintTTL: ttl,
		resolver: cfg.Resolver,
		audit:    cfg.Audit,
		logger:   logger,
		req:      req,
		onTaint:  cfg.OnTaint,
	}
}

// Run streams events from addr until ctx is cancelled, reconnecting with
// bounded backoff when Tetragon restarts.
func (c *Consumer) Run(ctx context.Context, addr string, tlsCfg *tls.Config) error {
	if err := ValidateAddr(addr, tlsCfg); err != nil {
		return err
	}
	backoff := 500 * time.Millisecond
	for {
		start := time.Now()
		err := c.RunOnce(ctx, addr, tlsCfg)
		if ctx.Err() != nil {
			return nil
		}
		if time.Since(start) > 10*time.Second {
			backoff = 500 * time.Millisecond
		}
		c.logger.Warn("tetragon stream disconnected; reconnecting", "addr", addr, "error", err, "backoff", backoff)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		if backoff < 15*time.Second {
			backoff *= 2
		}
	}
}

// RunOnce opens a single GetEvents stream and processes events until EOF or error.
func (c *Consumer) RunOnce(ctx context.Context, addr string, tlsCfg *tls.Config) error {
	if err := ValidateAddr(addr, tlsCfg); err != nil {
		return err
	}
	var creds credentials.TransportCredentials
	if tlsCfg != nil {
		creds = credentials.NewTLS(tlsCfg)
	}
	return tetragonpb.StreamEvents(ctx, addr, creds, c.req, func(resp *tetragonpb.GetEventsResponse) error {
		c.HandleResponse(ctx, resp)
		return nil
	})
}

func (c *Consumer) HandleResponse(ctx context.Context, resp *tetragonpb.GetEventsResponse) {
	ev, ok := TranslateResponse(resp)
	if !ok {
		return
	}
	c.HandleEvent(ctx, ev)
}

func (c *Consumer) HandleEvent(ctx context.Context, ev *TranslatedEvent) {
	if ev == nil || c.engine == nil {
		return
	}

	var (
		principal string
		attester  = identity.AttesterNone
		assurance = "NONE"
	)
	if c.resolver != nil {
		if att, ok := c.resolver.Resolve(ctx, ev.Namespace, ev.PodName, ev.PodUID); ok {
			principal = att.Principal
			attester = att.Attester
			assurance = "ATTESTED"
			ev.Request.Identity = &identity.Identity{
				Subject:   att.Principal,
				SessionID: ev.RunID,
				Provider:  att.Attester,
				Type:      identity.IdentityAutonomous,
			}
		}
	}

	decision := c.engine.Evaluate(ctx, ev.Request)
	if decision.Allowed {
		call := gates.Call{Subject: principal, Session: ev.RunID}
		if r, warning := c.gates.Charge(call, decision); r != nil {
			decision.Allowed = false
			decision.Gate = r.Gate
			decision.ReasonClass = r.ReasonClass
			decision.Reason = r.Reason
		} else if warning != nil && c.audit != nil {
			c.audit.Emit(ctx, audit.Event{
				Type:              audit.EventAnomalyVelocity,
				Target:            ev.Request.Target,
				Action:            ev.Request.Operation,
				Transport:         ev.Request.Transport,
				Gate:              warning.Gate,
				ReasonClass:       warning.ReasonClass,
				Reason:            warning.Reason,
				WorkloadPrincipal: principal,
				Attester:          attester,
				Assurance:         assurance,
				RunID:             ev.RunID,
				SessionID:         ev.RunID,
			})
		}
	}

	var counterfactual string
	if c.mode == ModeObserve && !decision.Allowed {
		counterfactual = "DENY"
	}

	if c.audit != nil {
		c.audit.Emit(ctx, audit.Event{
			Type:              audit.EventArbiterDecision,
			Target:            ev.Request.Target,
			Action:            ev.Request.Operation,
			Transport:         ev.Request.Transport,
			Gate:              decision.Gate,
			ReasonClass:       decision.ReasonClass,
			RuleID:            decision.RuleID,
			Reason:            decision.Reason,
			Labels:            decision.Labels,
			Counterfactual:    counterfactual,
			WorkloadPrincipal: principal,
			Attester:          attester,
			Assurance:         assurance,
			RunID:             ev.RunID,
			SessionID:         ev.RunID,
		})
	}

	if decision.Allowed || c.mode != ModeEnforce {
		return
	}

	now := time.Now()
	exp := now.Add(c.taintTTL)
	reason := decision.Reason
	if reason == "" {
		reason = fmt.Sprintf("%s %s denied by host policy", ev.Request.Operation, ev.Request.Target)
	}

	newlyTainted := false
	recordTaint := func(key string) {
		if key == "" {
			return
		}
		rec := posture.Record{
			Key:       key,
			Principal: principal,
			RunID:     ev.RunID,
			PodUID:    ev.PodUID,
			RuleID:    decision.RuleID,
			Reason:    reason,
			TaintedAt: now,
			ExpiresAt: exp,
		}
		if c.posture.Taint(rec) {
			newlyTainted = true
			if c.onTaint != nil {
				c.onTaint(ctx, rec)
			}
		}
	}

	if ev.RunID != "" {
		recordTaint(posture.RunKey(ev.RunID))
	}
	if principal != "" {
		recordTaint(posture.PrincipalKey(principal))
	}

	if newlyTainted && c.audit != nil {
		c.audit.Emit(ctx, audit.Event{
			Type:              audit.EventHostTainted,
			Target:            ev.Request.Target,
			Action:            ev.Request.Operation,
			Transport:         ev.Request.Transport,
			Gate:              gates.GatePosture,
			ReasonClass:       gates.ReasonHostTainted,
			RuleID:            decision.RuleID,
			Reason:            reason,
			Labels:            decision.Labels,
			WorkloadPrincipal: principal,
			Attester:          attester,
			Assurance:         assurance,
			RunID:             ev.RunID,
			SessionID:         ev.RunID,
		})
	}
}
