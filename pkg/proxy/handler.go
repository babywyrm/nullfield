package proxy

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	v1alpha1 "github.com/babywyrm/nullfield/api/v1alpha1"
	"github.com/babywyrm/nullfield/pkg/anomaly"
	"github.com/babywyrm/nullfield/pkg/audit"
	"github.com/babywyrm/nullfield/pkg/budget"
	"github.com/babywyrm/nullfield/pkg/circuit"
	"github.com/babywyrm/nullfield/pkg/credentials"
	"github.com/babywyrm/nullfield/pkg/gates"
	"github.com/babywyrm/nullfield/pkg/hold"
	"github.com/babywyrm/nullfield/pkg/httpsig"
	"github.com/babywyrm/nullfield/pkg/identity"
	"github.com/babywyrm/nullfield/pkg/inference"
	"github.com/babywyrm/nullfield/pkg/inspection"
	"github.com/babywyrm/nullfield/pkg/intent"
	"github.com/babywyrm/nullfield/pkg/policy"
	"github.com/babywyrm/nullfield/pkg/registry"
	"github.com/babywyrm/nullfield/pkg/scope"
)

// Handler is the main reverse proxy handler that intercepts MCP and inference traffic.
type Handler struct {
	upstream            *httputil.ReverseProxy
	upstreamAddr        string
	engine              policy.Engine
	auditor             audit.Emitter
	verifier            identity.Verifier
	integrity           *identity.IntegrityChecker
	httpSig             *httpsig.Verifier
	httpSigRequired     bool
	intentTokens        *intent.Verifier
	intentTokenOptional bool
	intentSigner        *intent.Signer
	intentAudience      string
	mediateInference    bool
	gates               gates.Gates
	holds               *hold.Manager
	credentials         *credentials.MultiProvider
	inspector           *inspection.Inspector
	logger              *slog.Logger
}

type HandlerOpts struct {
	UpstreamURL         *url.URL
	Engine              policy.Engine
	Auditor             audit.Emitter
	Verifier            identity.Verifier
	Integrity           *identity.IntegrityChecker
	HTTPSig             *httpsig.Verifier
	HTTPSigRequired     bool
	IntentTokens        *intent.Verifier
	IntentTokenOptional bool
	IntentSigner        *intent.Signer
	IntentAudience      string
	MediateInference    bool
	Velocity            *anomaly.VelocityTracker
	Budgets             *budget.Tracker
	Holds               *hold.Manager
	Registry            *registry.Registry
	Breaker             *circuit.Breaker
	Credentials         *credentials.MultiProvider
	Inspector           *inspection.Inspector
	Logger              *slog.Logger
}

func NewHandler(opts HandlerOpts) *Handler {
	proxy := httputil.NewSingleHostReverseProxy(opts.UpstreamURL)
	return &Handler{
		upstream:            proxy,
		upstreamAddr:        opts.UpstreamURL.Host,
		engine:              opts.Engine,
		auditor:             opts.Auditor,
		verifier:            opts.Verifier,
		integrity:           opts.Integrity,
		httpSig:             opts.HTTPSig,
		httpSigRequired:     opts.HTTPSigRequired,
		intentTokens:        opts.IntentTokens,
		intentTokenOptional: opts.IntentTokenOptional,
		intentSigner:        opts.IntentSigner,
		intentAudience:      opts.IntentAudience,
		mediateInference:    opts.MediateInference,
		gates: gates.Gates{Registry: opts.Registry, Breaker: opts.Breaker,
			Budgets: opts.Budgets, Velocity: opts.Velocity, Rates: gates.NewRates()},
		holds:       opts.Holds,
		credentials: opts.Credentials,
		inspector:   opts.Inspector,
		logger:      opts.Logger,
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1)) // 1 MiB cap
	if err != nil {
		h.writeJSONRPCError(w, nil, ErrCodeParse, "failed to read request body")
		return
	}
	if len(body) > 1<<20 {
		writeHTTPJSONError(w, http.StatusRequestEntityTooLarge, "request body exceeds 1 MiB limit")
		return
	}
	setRequestBody(r, body)

	ctx := r.Context()

	var sigJKT string
	if h.httpSig != nil {
		hasSigHeaders := r.Header.Get(httpsig.HeaderSignature) != "" ||
			r.Header.Get(httpsig.HeaderSignatureInput) != "" ||
			r.Header.Get(httpsig.HeaderContentDigest) != ""
		if h.httpSigRequired || hasSigHeaders {
			var ref *gates.Refusal
			sigJKT, ref = h.httpSig.VerifyWithThumbprint(httpsig.Request{
				Method:    r.Method,
				Authority: r.Host,
				Path:      r.URL.RequestURI(),
				Headers:   r.Header,
				Body:      body,
			})
			if ref != nil {
				h.auditor.Emit(ctx, audit.Event{
					Type:           audit.EventArbiterDecision,
					Target:         r.Host,
					Method:         strings.TrimSpace(r.Method + " " + r.URL.RequestURI()),
					Gate:           ref.Gate,
					ReasonClass:    ref.ReasonClass,
					Reason:         ref.Reason,
					Counterfactual: "NONE",
				})
				writeHTTPJSONError(w, http.StatusForbidden, ref.Reason)
				return
			}
			r.Header.Del(httpsig.HeaderSignature)
			r.Header.Del(httpsig.HeaderSignatureInput)
		}
	}

	var req JSONRPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		// Not JSON-RPC — pass through as non-MCP traffic.
		if h.intentTokens != nil {
			r.Header.Del(intent.HeaderIntent)
		}
		setRequestBody(r, body)
		h.upstream.ServeHTTP(w, r)
		return
	}

	if req.Method == "" && (h.mediateInference || h.httpSig != nil) {
		if inv, ok := inference.Parse(r.Method, r.URL.RequestURI(), string(body)); ok {
			h.handleInference(ctx, w, r, body, inv, sigJKT)
			return
		}
	}

	id, err := h.verifier.Verify(r)
	if err != nil {
		h.logger.WarnContext(ctx, "identity verification failed", "error", err, "method", req.Method)
		h.auditor.Emit(ctx, audit.Event{
			Type:   audit.EventIdentityFailed,
			Method: req.Method,
			Error:  err.Error(),
		})
		h.writeJSONRPCError(w, req.ID, ErrCodeIdentityFailed, "identity verification failed")
		return
	}
	if h.integrity != nil {
		if err := h.integrity.Check(id); err != nil {
			h.logger.WarnContext(ctx, "integrity check failed", "error", err, "method", req.Method)
			h.auditor.Emit(ctx, audit.Event{
				Type:   audit.EventIdentityFailed,
				Method: req.Method,
				Error:  err.Error(),
			})
			h.writeJSONRPCError(w, req.ID, ErrCodeIdentityFailed, "integrity check failed: "+err.Error())
			return
		}
	}
	if ref := checkPoPThumbprint(id, sigJKT); ref != nil {
		h.auditor.Emit(ctx, eventWithIdentity(audit.Event{
			Type:           audit.EventArbiterDecision,
			Transport:      policy.TransportMCP,
			Target:         r.Host,
			Method:         req.Method,
			Gate:           ref.Gate,
			ReasonClass:    ref.ReasonClass,
			Reason:         ref.Reason,
			Counterfactual: "NONE",
		}, id))
		writeHTTPJSONError(w, http.StatusForbidden, ref.Reason)
		return
	}

	ctx = identity.WithIdentity(ctx, id)

	if req.Method == MethodToolsCall {
		h.handleToolsCall(ctx, w, r, &req, body, id)
		return
	}

	// Non-tools/call MCP methods — audit and forward.
	if h.intentTokens != nil {
		r.Header.Del(intent.HeaderIntent)
	}
	h.auditor.Emit(ctx, audit.Event{
		Type:     audit.EventMCPRequest,
		Method:   req.Method,
		Identity: id.Subject,
	})
	setRequestBody(r, body)
	h.upstream.ServeHTTP(w, r)
}

func (h *Handler) handleToolsCall(ctx context.Context, w http.ResponseWriter, r *http.Request, req *JSONRPCRequest, body []byte, id *identity.Identity) {
	tc, err := ParseToolsCall(req)
	if err != nil {
		h.writeJSONRPCError(w, req.ID, ErrCodeInvalidPar, err.Error())
		return
	}

	call := gates.Call{Tool: tc.Name, Subject: id.Subject, Session: id.SessionID}
	if r := h.gates.Admit(call); r != nil {
		h.auditor.Emit(ctx, eventWithIdentity(gateEvent(h.gates, call.Session, r, req.Method, tc.Name), id))
		code, msg := gateError(r, tc.Name)
		h.writeJSONRPCError(w, req.ID, code, msg)
		return
	}

	var polIntent *policy.Intent
	if h.intentTokens != nil {
		rawIntent := r.Header.Get(intent.HeaderIntent)
		r.Header.Del(intent.HeaderIntent)
		if !h.intentTokenOptional || rawIntent != "" {
			verified, ref := h.intentTokens.Verify(intent.CheckParams{
				Token:           rawIntent,
				CallerPrincipal: id.Subject,
				RunID:           runIDForIntent(r, id),
				Tool:            tc.Name,
				Arguments:       tc.Arguments,
			})
			if ref != nil {
				h.auditor.Emit(ctx, eventWithIdentity(audit.Event{
					Type:           audit.EventArbiterDecision,
					Transport:      policy.TransportMCP,
					Method:         req.Method,
					ToolName:       tc.Name,
					Gate:           ref.Gate,
					ReasonClass:    ref.ReasonClass,
					Reason:         ref.Reason,
					Counterfactual: "NONE",
				}, id))
				h.auditor.Emit(ctx, eventWithIdentity(audit.Event{
					Type:        audit.EventToolDenied,
					Method:      req.Method,
					ToolName:    tc.Name,
					Gate:        ref.Gate,
					ReasonClass: ref.ReasonClass,
					Reason:      ref.Reason,
				}, id))
				h.writeJSONRPCError(w, req.ID, ErrCodePolicyDenied, ref.Reason)
				return
			}
			polIntent = &policy.Intent{
				ID:       verified.ID,
				Issuer:   verified.Issuer,
				Model:    verified.Model,
				RunID:    verified.RunID,
				Workload: verified.Workload,
			}
		}
	}

	decision := h.engine.Evaluate(ctx, policy.Request{
		Method:    req.Method,
		ToolName:  tc.Name,
		Arguments: tc.Arguments,
		Identity:  id,
		Intent:    polIntent,
	})

	if decision.Held && h.holds != nil && decision.MatchedRule != nil && decision.MatchedRule.Hold != nil {
		holdCfg := decision.MatchedRule.Hold
		timeout := 5 * time.Minute
		if holdCfg.Timeout != "" {
			if parsed, err := time.ParseDuration(holdCfg.Timeout); err == nil {
				timeout = parsed
			}
		}

		holdID, ch := h.holds.Hold(tc.Name, tc.Arguments, id.Subject, id.SessionID, decision.Reason, timeout)

		h.logger.InfoContext(ctx, "request held for approval",
			"holdId", holdID, "tool", tc.Name, "identity", id.Subject, "timeout", timeout)

		h.auditor.Emit(ctx, eventWithDecision(audit.Event{
			Type:     audit.EventHoldCreated,
			Method:   req.Method,
			ToolName: tc.Name,
			Reason:   fmt.Sprintf("held: %s (id=%s, timeout=%s)", decision.Reason, holdID, timeout),
		}, decision, id))

		resolution := <-ch

		if !resolution.Approved {
			h.auditor.Emit(ctx, eventWithDecision(audit.Event{
				Type:        audit.EventToolDenied,
				Method:      req.Method,
				ToolName:    tc.Name,
				Gate:        "hold",
				ReasonClass: holdReasonClass(resolution.By),
				Reason:      fmt.Sprintf("hold %s: denied by %s", holdID, resolution.By),
			}, decision, id))
			if resolution.By == "timeout" {
				h.writeJSONRPCError(w, req.ID, ErrCodeHoldTimeout, "hold timed out without approval")
			} else {
				h.writeJSONRPCError(w, req.ID, ErrCodePolicyDenied, "hold denied by "+resolution.By)
			}
			return
		}

		h.logger.InfoContext(ctx, "hold approved", "holdId", holdID, "approvedBy", resolution.By)
		h.auditor.Emit(ctx, eventWithDecision(audit.Event{
			Type:     audit.EventHoldApproved,
			Method:   req.Method,
			ToolName: tc.Name,
			Reason:   fmt.Sprintf("hold %s: approved by %s", holdID, resolution.By),
		}, decision, id))
		// Fall through to budget check and forwarding.
	} else if !decision.Allowed {
		h.auditor.Emit(ctx, eventWithDecision(audit.Event{
			Type:     audit.EventToolDenied,
			Method:   req.Method,
			ToolName: tc.Name,
			Reason:   decision.Reason,
		}, decision, id))
		h.writeJSONRPCError(w, req.ID, ErrCodePolicyDenied, "denied by policy: "+decision.Reason)
		return
	}

	// SCOPE — modify request arguments if the matched rule has scope config.
	var scopeResponseCfg *v1alpha1.ScopeResponseConfig
	if decision.Scoped && decision.MatchedRule != nil && decision.MatchedRule.Scope != nil {
		scopeCfg := decision.MatchedRule.Scope
		var mods scope.Modifications

		if scopeCfg.Request != nil {
			var modifiedArgs map[string]any
			modifiedArgs, mods = scope.ModifyRequest(tc.Arguments, scopeCfg.Request)

			// Credential injection — resolve external secrets and inject as arguments.
			if h.credentials != nil && len(scopeCfg.Request.InjectCredentials) > 0 {
				for _, cred := range scopeCfg.Request.InjectCredentials {
					val, err := h.credentials.FetchFrom(ctx, cred.From, cred.SecretRef)
					if err != nil {
						h.logger.WarnContext(ctx, "credential fetch failed",
							"from", cred.From, "ref", cred.SecretRef, "error", err)
						h.writeJSONRPCError(w, req.ID, ErrCodeScopeViolation, "scope: credential injection failed")
						return
					}
					key := cred.InjectAs
					if key == "" {
						key = cred.SecretRef
					}
					modifiedArgs[key] = val
					mods.InjectedArgs = append(mods.InjectedArgs, key)
				}
			}

			tc.Arguments = modifiedArgs

			newBody, err := scope.RebuildRequestBody(body, modifiedArgs)
			if err != nil {
				h.writeJSONRPCError(w, req.ID, ErrCodeScopeViolation, "scope: failed to rebuild request")
				return
			}
			body = newBody
		}

		if scopeCfg.Response != nil {
			scopeResponseCfg = scopeCfg.Response
		}

		h.auditor.Emit(ctx, eventWithDecision(audit.Event{
			Type:     audit.EventScopeModified,
			Method:   req.Method,
			ToolName: tc.Name,
			Reason:   fmt.Sprintf("stripped=%v injected=%v", mods.StrippedArgs, mods.InjectedArgs),
		}, decision, id))
	}

	refusal, warning := h.gates.Charge(call, decision)
	if refusal != nil {
		h.auditor.Emit(ctx, eventWithDecision(gateEvent(h.gates, call.Session, refusal, req.Method, tc.Name), decision, id))
		code, msg := gateError(refusal, tc.Name)
		h.writeJSONRPCError(w, req.ID, code, msg)
		return
	}
	if warning != nil {
		h.auditor.Emit(ctx, eventWithDecision(gateEvent(h.gates, call.Session, warning, req.Method, tc.Name), decision, id))
	}

	h.auditor.Emit(ctx, eventWithDecision(audit.Event{
		Type:     audit.EventToolAllowed,
		Method:   req.Method,
		ToolName: tc.Name,
		Args:     tc.Arguments,
	}, decision, id))

	setRequestBody(r, body)

	needsIntercept := (scopeResponseCfg != nil && len(scopeResponseCfg.RedactPatterns) > 0) ||
		h.needsInspection(decision)

	if needsIntercept {
		resp, err := http.Post("http://"+h.upstreamAddr+r.URL.Path, "application/json", io.NopCloser(bytes.NewReader(body)))
		if err != nil {
			h.writeJSONRPCError(w, req.ID, ErrCodeInternal, "upstream request failed")
			return
		}
		defer resp.Body.Close()

		respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			h.writeJSONRPCError(w, req.ID, ErrCodeInternal, "failed to read upstream response")
			return
		}

		if scopeResponseCfg != nil && len(scopeResponseCfg.RedactPatterns) > 0 {
			var count int
			respBody, count = scope.ModifyResponse(respBody, scopeResponseCfg)
			if count > 0 {
				h.auditor.Emit(ctx, eventWithDecision(audit.Event{
					Type:     audit.EventScopeModified,
					Method:   req.Method,
					ToolName: tc.Name,
					Reason:   fmt.Sprintf("response: %d patterns redacted", count),
				}, decision, id))
			}
		}

		if blocked, respBody2 := h.inspectResponse(ctx, req, tc, id, decision, respBody); blocked {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			w.Write(respBody2)
			return
		} else if respBody2 != nil {
			respBody = respBody2
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		w.Write(respBody)
	} else {
		h.upstream.ServeHTTP(w, r)
	}
}

func (h *Handler) needsInspection(decision policy.Decision) bool {
	if h.inspector == nil {
		return false
	}
	if decision.MatchedRule == nil || decision.MatchedRule.Inspection == nil {
		return false
	}
	return decision.MatchedRule.Inspection.Enabled
}

func (h *Handler) inspectResponse(
	ctx context.Context,
	req *JSONRPCRequest,
	tc *ToolsCallParams,
	id *identity.Identity,
	decision policy.Decision,
	respBody []byte,
) (blocked bool, result []byte) {
	if h.inspector == nil || decision.MatchedRule == nil || decision.MatchedRule.Inspection == nil {
		return false, nil
	}
	icfg := decision.MatchedRule.Inspection
	if !icfg.Enabled {
		return false, nil
	}

	findings := h.inspector.Inspect(string(respBody))
	if len(findings) == 0 {
		return false, nil
	}

	h.auditor.Emit(ctx, eventWithDecision(audit.Event{
		Type:        audit.EventInspectionFinding,
		Method:      req.Method,
		ToolName:    tc.Name,
		Gate:        "inspection",
		ReasonClass: "inspection_finding",
		Reason:      fmt.Sprintf("%d findings: %s", len(findings), inspection.Summarize(findings)),
	}, decision, id))

	action := icfg.OnFinding
	if action == "" {
		action = "REDACT"
	}

	switch action {
	case "DENY":
		errResp := NewErrorResponse(req.ID, ErrCodeInspectionBlock,
			fmt.Sprintf("response blocked: %d sensitive findings detected", len(findings)))
		b, _ := json.Marshal(errResp)
		return true, b
	case "REDACT":
		redacted, count := h.inspector.Redact(string(respBody), "[REDACTED]")
		if count > 0 {
			h.auditor.Emit(ctx, eventWithDecision(audit.Event{
				Type:        audit.EventInspectionRedact,
				Method:      req.Method,
				ToolName:    tc.Name,
				Gate:        "inspection",
				ReasonClass: "inspection_redact",
				Reason:      fmt.Sprintf("redacted %d sensitive patterns", count),
			}, decision, id))
		}
		return false, []byte(redacted)
	default:
		return false, nil
	}
}

// responseRecorder captures the upstream response for post-processing (SCOPE redaction).
type responseRecorder struct {
	http.ResponseWriter
	statusCode    int
	body          *bytes.Buffer
	headerWritten bool
}

func (r *responseRecorder) WriteHeader(code int) {
	r.statusCode = code
	r.headerWritten = true
}

func (r *responseRecorder) Write(b []byte) (int, error) {
	if !r.headerWritten {
		r.statusCode = http.StatusOK
		r.headerWritten = true
	}
	return r.body.Write(b)
}

// setRequestBody replaces the request body and keeps its length metadata in
// step. ReverseProxy trusts ContentLength over the reader it is handed, so a
// body rewritten by SCOPE to a different size made it abort the request with
// "ContentLength=N with Body length M" and return 502 with an empty body.
func setRequestBody(r *http.Request, body []byte) {
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.Header.Set("Content-Length", strconv.Itoa(len(body)))
}

// gateEvent is the audit event for a gate's refusal or warning. A session's
// first circuit refusal is its trip; later ones are ordinary denials, so a
// trip alerts and signals once.
func gateEvent(g gates.Gates, session string, r *gates.Refusal, method, tool string) audit.Event {
	e := audit.Event{Type: audit.EventToolDenied, Method: method, ToolName: tool,
		Gate: r.Gate, ReasonClass: r.ReasonClass, Reason: r.Reason}
	switch r.Gate {
	case gates.GateCircuit:
		if g.Breaker != nil && g.Breaker.FirstTrip(session) {
			e.Type = audit.EventCircuitTripped
		}
	case gates.GateAnomaly:
		e.Type = audit.EventAnomalyVelocity
	}
	return e
}

// gateError is the JSON-RPC error a client gets for a gate's refusal.
func gateError(r *gates.Refusal, tool string) (int, string) {
	switch {
	case r.Gate == gates.GateRegistry:
		return ErrCodeToolUnknown, r.Reason + ": " + tool
	case r.Gate == gates.GateCircuit:
		return ErrCodeCircuitOpen, r.Reason
	case r.ReasonClass == gates.ReasonBudgetUnattributable, r.ReasonClass == gates.ReasonRateUnattributable:
		// Waiting will not help, so this is not a rate limit.
		return ErrCodePolicyDenied, r.Reason
	}
	return ErrCodeRateLimited, r.Reason
}

func (h *Handler) writeJSONRPCError(w http.ResponseWriter, id any, code int, message string) {
	resp := NewErrorResponse(id, code, message)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK) // JSON-RPC errors are 200 at the HTTP layer
	json.NewEncoder(w).Encode(resp)
}

func (h *Handler) handleInference(ctx context.Context, w http.ResponseWriter, r *http.Request, body []byte, inv inference.Invocation, sigJKT string) {
	op := strings.TrimSpace(r.Method + " " + r.URL.RequestURI())
	var id *identity.Identity
	if h.verifier != nil {
		var err error
		id, err = h.verifier.Verify(r)
		if err != nil {
			h.auditor.Emit(ctx, audit.Event{
				Type:   audit.EventIdentityFailed,
				Method: op,
				Error:  err.Error(),
			})
			writeHTTPJSONError(w, http.StatusForbidden, "identity verification failed")
			return
		}
		if h.integrity != nil {
			if err := h.integrity.Check(id); err != nil {
				h.auditor.Emit(ctx, audit.Event{
					Type:   audit.EventIdentityFailed,
					Method: op,
					Error:  err.Error(),
				})
				writeHTTPJSONError(w, http.StatusForbidden, "integrity check failed: "+err.Error())
				return
			}
		}
		ctx = identity.WithIdentity(ctx, id)
	} else {
		id = &identity.Identity{}
	}
	if ref := checkPoPThumbprint(id, sigJKT); ref != nil {
		h.auditor.Emit(ctx, eventWithIdentity(audit.Event{
			Type:           audit.EventArbiterDecision,
			Transport:      policy.TransportModelFunctions,
			Target:         r.Host,
			Method:         op,
			Gate:           ref.Gate,
			ReasonClass:    ref.ReasonClass,
			Reason:         ref.Reason,
			Counterfactual: "NONE",
		}, id))
		writeHTTPJSONError(w, http.StatusForbidden, ref.Reason)
		return
	}

	call := gates.Call{Subject: id.Subject, Session: id.SessionID}
	if ref := h.gates.Admit(call); ref != nil {
		h.auditor.Emit(ctx, eventWithIdentity(audit.Event{
			Type:           audit.EventArbiterDecision,
			Transport:      policy.TransportModelFunctions,
			Target:         r.Host,
			Method:         op,
			Gate:           ref.Gate,
			ReasonClass:    ref.ReasonClass,
			Reason:         ref.Reason,
			Counterfactual: "NONE",
		}, id))
		writeHTTPJSONError(w, http.StatusForbidden, ref.Reason)
		return
	}

	decision := h.engine.Evaluate(ctx, policy.Request{
		Transport: policy.TransportModelFunctions,
		Target:    r.Host,
		Operation: op,
		Arguments: inv.Arguments(),
		Identity:  id,
	})
	if !decision.Allowed {
		h.auditor.Emit(ctx, eventWithIdentity(audit.Event{
			Type:           audit.EventArbiterDecision,
			Transport:      policy.TransportModelFunctions,
			Target:         r.Host,
			Method:         op,
			Gate:           decision.Gate,
			ReasonClass:    decision.ReasonClass,
			RuleID:         decision.RuleID,
			Reason:         decision.Reason,
			Labels:         decision.Labels,
			Counterfactual: "NONE",
		}, id))
		writeHTTPJSONError(w, http.StatusForbidden, "policy denied: "+decision.Reason)
		return
	}
	ref, warning := h.gates.Charge(call, decision)
	if ref != nil {
		h.auditor.Emit(ctx, eventWithIdentity(audit.Event{
			Type:           audit.EventArbiterDecision,
			Transport:      policy.TransportModelFunctions,
			Target:         r.Host,
			Method:         op,
			Gate:           ref.Gate,
			ReasonClass:    ref.ReasonClass,
			RuleID:         decision.RuleID,
			Reason:         ref.Reason,
			Counterfactual: "NONE",
		}, id))
		writeHTTPJSONError(w, http.StatusTooManyRequests, ref.Reason)
		return
	}
	if warning != nil {
		h.auditor.Emit(ctx, eventWithIdentity(audit.Event{
			Type:        audit.EventAnomalyVelocity,
			Target:      r.Host,
			Gate:        warning.Gate,
			ReasonClass: warning.ReasonClass,
			Reason:      warning.Reason,
		}, id))
	}

	h.auditor.Emit(ctx, eventWithIdentity(audit.Event{
		Type:           audit.EventArbiterDecision,
		Transport:      policy.TransportModelFunctions,
		Target:         r.Host,
		Method:         op,
		Gate:           decision.Gate,
		ReasonClass:    decision.ReasonClass,
		RuleID:         decision.RuleID,
		Reason:         decision.Reason,
		Labels:         decision.Labels,
		Counterfactual: "NONE",
	}, id))
	setRequestBody(r, body)
	if h.intentSigner != nil {
		iw := newIntentResponseWriter(w, h.intentSigner, h.intentAudience, id.Subject, runIDForIntent(r, id), h.logger)
		h.upstream.ServeHTTP(iw, r)
		iw.Finalize()
		return
	}
	h.upstream.ServeHTTP(w, r)
}

func checkPoPThumbprint(id *identity.Identity, sigJKT string) *gates.Refusal {
	if id == nil {
		return nil
	}
	wantJKT := identity.ConfirmationJKTFromClaims(id.Claims)
	if wantJKT == "" {
		return nil
	}
	if sigJKT == "" {
		return &gates.Refusal{
			Gate:        httpsig.GateHTTPSig,
			ReasonClass: httpsig.ReasonSignatureMissing,
			Reason:      "token carries cnf.jkt proof-of-possession requirement but request is unsigned",
		}
	}
	if subtle.ConstantTimeCompare([]byte(sigJKT), []byte(wantJKT)) != 1 {
		return &gates.Refusal{
			Gate:        httpsig.GateHTTPSig,
			ReasonClass: httpsig.ReasonSignatureInvalid,
			Reason:      "signing key thumbprint does not match token cnf.jkt",
		}
	}
	return nil
}

// runIDForIntent extracts a cross-hop run identifier (`txn` claim on the
// verified JWT or inbound Txn-Token header) rather than Mcp-Session-Id, which
// MCP Streamable HTTP attaches only on /mcp and never on LLM endpoints.
func runIDForIntent(r *http.Request, id *identity.Identity) string {
	if id != nil && id.Claims != nil {
		if txn, ok := id.Claims["txn"].(string); ok && txn != "" {
			return txn
		}
	}
	raw := strings.TrimSpace(r.Header.Get(identity.RunTokenHeader))
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Txn string `json:"txn"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return ""
	}
	return claims.Txn
}

type intentResponseMode int

const (
	intentModeUndecided intentResponseMode = iota
	intentModePassthrough
	intentModeBuffered
	intentModeSSE
)

type intentResponseWriter struct {
	dst        http.ResponseWriter
	hdr        http.Header
	statusCode int
	mode       intentResponseMode
	buf        bytes.Buffer
	bufCapped  bool
	sse        *inference.SSEAccumulator
	minted     bool

	signer   *intent.Signer
	audience string
	workload string
	runID    string
	logger   *slog.Logger
}

func newIntentResponseWriter(dst http.ResponseWriter, signer *intent.Signer, audience, workload, runID string, logger *slog.Logger) *intentResponseWriter {
	return &intentResponseWriter{
		dst:        dst,
		hdr:        make(http.Header),
		statusCode: http.StatusOK,
		signer:     signer,
		audience:   audience,
		workload:   workload,
		runID:      runID,
		logger:     logger,
	}
}

func (iw *intentResponseWriter) Header() http.Header { return iw.hdr }

func (iw *intentResponseWriter) WriteHeader(code int) {
	if iw.mode != intentModeUndecided {
		return
	}
	iw.statusCode = code
	iw.hdr.Del(intent.HeaderIntent)
	ct := strings.ToLower(iw.hdr.Get("Content-Type"))
	switch {
	case code >= 200 && code < 300 && strings.Contains(ct, "text/event-stream"):
		iw.mode = intentModeSSE
		iw.sse = inference.NewSSEAccumulator()
		iw.hdr.Del("Content-Length")
		copyHeaders(iw.dst.Header(), iw.hdr)
		iw.dst.WriteHeader(code)
	case code >= 200 && code < 300 && strings.Contains(ct, "json"):
		iw.mode = intentModeBuffered
	default:
		iw.mode = intentModePassthrough
		copyHeaders(iw.dst.Header(), iw.hdr)
		iw.dst.WriteHeader(code)
	}
}

func (iw *intentResponseWriter) Write(b []byte) (int, error) {
	if iw.mode == intentModeUndecided {
		iw.WriteHeader(http.StatusOK)
	}
	switch iw.mode {
	case intentModeBuffered:
		if iw.buf.Len()+len(b) > 4<<20 {
			iw.bufCapped = true
		} else {
			iw.buf.Write(b)
		}
		return len(b), nil
	case intentModeSSE:
		origLen := len(b)
		if !iw.minted && iw.sse != nil && iw.sse.Write(b) {
			iw.minted = true
			model, calls := iw.sse.Finish()
			if len(calls) > 0 {
				if tok, err := iw.mintCalls(model, calls); err == nil {
					audit.RecordIntentReceipt("proxy", "sse", "minted")
					b = inference.InjectSSEIntent(b, tok)
				} else {
					audit.RecordIntentReceipt("proxy", "sse", "error")
				}
			}
		}
		if _, err := iw.dst.Write(b); err != nil {
			return 0, err
		}
		if flusher, ok := iw.dst.(http.Flusher); ok {
			flusher.Flush()
		}
		return origLen, nil
	default:
		return iw.dst.Write(b)
	}
}

func (iw *intentResponseWriter) Flush() {
	if iw.mode == intentModeSSE || iw.mode == intentModePassthrough {
		if flusher, ok := iw.dst.(http.Flusher); ok {
			flusher.Flush()
		}
	}
}

func (iw *intentResponseWriter) Finalize() {
	if iw.mode == intentModeUndecided {
		iw.WriteHeader(http.StatusOK)
	}
	if iw.mode == intentModeSSE && !iw.minted && iw.sse != nil {
		iw.minted = true
		model, calls := iw.sse.Finish()
		if len(calls) > 0 {
			if tok, err := iw.mintCalls(model, calls); err == nil {
				audit.RecordIntentReceipt("proxy", "sse", "minted")
				_, _ = iw.dst.Write(inference.InjectSSEIntent(nil, tok))
				iw.Flush()
			} else {
				audit.RecordIntentReceipt("proxy", "sse", "error")
			}
		}
		return
	}
	if iw.mode != intentModeBuffered {
		return
	}
	if !iw.bufCapped {
		if model, calls, ok := inference.ParseResponseTools(iw.buf.Bytes()); ok && len(calls) > 0 {
			if tok, err := iw.mintCalls(model, calls); err == nil {
				audit.RecordIntentReceipt("proxy", "header", "minted")
				iw.hdr.Set(intent.HeaderIntent, tok)
			} else {
				audit.RecordIntentReceipt("proxy", "header", "error")
			}
		}
	}
	iw.hdr.Set("Content-Length", strconv.Itoa(iw.buf.Len()))
	copyHeaders(iw.dst.Header(), iw.hdr)
	iw.dst.WriteHeader(iw.statusCode)
	_, _ = iw.dst.Write(iw.buf.Bytes())
}

func (iw *intentResponseWriter) mintCalls(model string, calls []inference.ToolCall) (string, error) {
	names := make([]string, len(calls))
	args := make([][]byte, len(calls))
	for i, c := range calls {
		names[i] = c.Name
		args[i] = c.ArgumentsJSON
	}
	proposals, err := intent.ProposalsFromToolCalls(names, args)
	if err != nil {
		return "", err
	}
	return iw.signer.Mint(intent.MintParams{
		Audience: iw.audience,
		RunID:    iw.runID,
		Workload: iw.workload,
		Model:    model,
		Intents:  proposals,
	})
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		dst[k] = append([]string(nil), vals...)
	}
}

func writeHTTPJSONError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}
