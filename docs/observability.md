# Observability Guide

How to monitor nullfield: Prometheus metrics, structured audit logs, and anomaly detection alerts.

---

## Prometheus Metrics

Every nullfield binary exposes Prometheus metrics over HTTP at `/metrics`. Always enabled by default, zero-cost if nobody scrapes.

| Binary                                                     | Default Endpoint                                  | Override Env Var                                     | Health & Readiness                                                                                                 |
| ---------------------------------------------------------- | ------------------------------------------------- | ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `nullfield` (proxy / sidecar)                              | `:9091/metrics`                                   | `NULLFIELD_ADMIN_ADDR`                               | `/healthz`, `/readyz`                                                                                              |
| `nullfield-controller`                                     | `:9091/metrics`                                   | `NULLFIELD_HEALTH_ADDR`                              | `/healthz`, `/readyz`                                                                                              |
| `nullfield-extauthz` (mesh / gateway arbiter)              | `:9192/metrics`                                   | `NULLFIELD_EXTAUTHZ_METRICS_ADDR` (`off` to disable) | `/healthz`, `/readyz` (returns `503` while gRPC health is `NOT_SERVING`, e.g. prior to initial `WatchTaints` sync) |
| `nullfield-extproc` (Envoy `ext_proc` `Txn-Intent` signer) | `:9194/metrics`                                   | `NULLFIELD_EXTPROC_HTTP_ADDR`                        | `/.well-known/jwks.json`, `/healthz`, `/readyz`                                                                    |
| `nullfield-tetragon` (node eBPF consumer)                  | `:9192/metrics`                                   | `NULLFIELD_HEALTH_ADDR`                              | `/healthz`, `/readyz`                                                                                              |
| Cilium Tetragon (`kube-system`)                            | `:2112/metrics` (`tetragon.kube-system.svc:2112`) | Helm `tetragon.prometheus.enabled=true`              | `tetragon_events_total`, `tetragon_policy_events_total`                                                            |

### Available metrics

| Metric                              | Type    | Labels                                                  | Description                                                                                                       |
| ----------------------------------- | ------- | ------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `nullfield_tool_calls_total`        | counter | tool, action, gate, reason_class                        | Proxy MCP tool call decisions (allowed/denied)                                                                    |
| `nullfield_arbiter_decisions_total` | counter | transport, gate, reason_class, counterfactual, attester | `ext_authz`, `tetragon`, `Transport E` inference, and `GateIntent` verdicts across bounded low-cardinality labels |
| `nullfield_intent_receipts_total`   | counter | surface, delivery, outcome                              | `Txn-Intent` JWS minting attempts across `extproc` and standalone `proxy` (`header` / `sse`, `minted` / `error`)  |
| `nullfield_requests_total`          | counter | method                                                  | All MCP requests by method                                                                                        |
| `nullfield_identity_failures_total` | counter | —                                                       | Identity verification failures                                                                                    |
| `nullfield_circuit_trips_total`     | counter | —                                                       | Circuit breaker trips                                                                                             |
| `nullfield_anomaly_alerts_total`    | counter | type                                                    | Anomaly and posture alerts (`velocity`, `host_tainted`)                                                           |

### Scrape config

Add to your Prometheus config:

```yaml
scrape_configs:
  - job_name: nullfield
    metrics_path: /metrics
    static_configs:
      - targets: ["nullfield-admin:9091"]
```

On Kubernetes with a ServiceMonitor:

```yaml
apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata:
  name: nullfield
spec:
  selector:
    matchLabels:
      app: brain-gateway
  endpoints:
    - port: nullfield-admin
      path: /metrics
      interval: 15s
```

### Useful PromQL queries

```promql
# Tool call rate (allowed vs denied)
sum by (action) (rate(nullfield_tool_calls_total[5m]))

# Top denied tools
topk(5, sum by (tool) (rate(nullfield_tool_calls_total{action="denied"}[5m])))

# Denials by enforcement gate
sum by (gate, reason_class) (rate(nullfield_tool_calls_total{action="denied"}[5m]))

# Identity failure rate
rate(nullfield_identity_failures_total[5m])

# Anomaly alert rate (velocity + host_tainted)
sum by (type) (rate(nullfield_anomaly_alerts_total[5m]))

# Arbiter & inference decisions by transport (A=MCP, D=host exec, E=LLM inference) and gate
sum by (transport, gate, reason_class) (rate(nullfield_arbiter_decisions_total[5m]))

# Cilium Tetragon kernel event rate by workload
sum by (namespace, workload, event_type) (rate(tetragon_events_total[5m]))
```

---

## Structured Audit Logs

Every decision emits a JSON log line to stdout with these fields:

```json
{
  "time": "2026-04-18T20:28:43Z",
  "level": "INFO",
  "msg": "audit",
  "event_type": "tool.denied",
  "method": "tools/call",
  "tool": "secrets.leak_config",
  "identity": "dev-user",
  "gate": "policy",
  "reason_class": "policy_denied",
  "rule_id": "deny-secret-exfil",
  "payload": "{...}"
}
```

The top-level log fields are intentionally compact. The `payload` contains the full audit event, including `session_id`, `target`, `gate`, `reason_class`, `rule_index`, `rule_id`, `policy_ref`, `registry_ref`, `route`, and bounded operator-defined `labels` when available. Prometheus keeps only low-cardinality labels; use logs, OTLP, or controller events for high-cardinality details such as identity/session and policy references.

### Event types

| Event              | When                                                                                                                                  |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------- |
| `mcp.request`      | Non-tools/call MCP method (initialize, tools/list, ping)                                                                              |
| `tool.allowed`     | Tool call passed all gates and was forwarded                                                                                          |
| `tool.denied`      | Tool call blocked (registry, policy, or circuit breaker)                                                                              |
| `identity.failed`  | Identity verification or integrity check failed                                                                                       |
| `circuit.tripped`  | Session exceeded call count or duration limit. The proxy emits it per refused call; ext_authz once per run, as a [signal](signals.md) |
| `anomaly.velocity` | Tool call velocity exceeded threshold                                                                                                 |
| `anomaly.sequence` | Suspicious tool call sequence detected                                                                                                |
| `identity.drift`   | Claims (scopes/groups) changed mid-session                                                                                            |
| `host.tainted`     | Workload or run posture tainted by a `Transport B/C/D` host rule via `nullfield-tetragon`                                             |
| `arbiter.decision` | A decision reached by `ext_authz`, `nullfield-tetragon`, or `Transport E` inference mediation, including observe-mode counterfactuals |

### Seeing it live

`scripts/observe-mesh.sh` collects the views that answer questions prose cannot:
whether the Lua filter really precedes `ext_authz` in the chain, whether
identity is really arriving, and what was really decided.

```bash
./scripts/observe-mesh.sh            # every view
./scripts/observe-mesh.sh chain      # filter order on the waypoint
./scripts/observe-mesh.sh decisions  # recent decisions with provenance
NS=zerotrust ./scripts/observe-mesh.sh
```

Waypoint pods are distroless, so there is no `curl` inside them. Envoy's admin
interface is reached with `pilot-agent request GET <path>` instead, which is the
single most useful thing to know when debugging one.

## Decision provenance (`ext_authz` mode)

An `arbiter.decision` event answers a question the proxy events do not need to: **how much is this attribution worth?** In proxy mode the identity comes from a token the caller presented. As a decision service it comes from the mesh, and the audit trail has to record which mechanism answered — otherwise "we know who did this" means several materially different things that all look alike after the fact.

```json
{
  "type": "arbiter.decision",
  "method": "tools/call",
  "tool_name": "secrets.leak_config",
  "target": "mcp-server",
  "transport": "A",
  "gate": "policy",
  "reason_class": "policy_denied",
  "reason": "denied by rule for tool: secrets.leak_config",
  "workload_principal": "spiffe://cluster.local/ns/agents/sa/job-runner",
  "attester": "mesh-header",
  "assurance": "ATTESTED",
  "counterfactual": "DENY"
}
```

| Field                | Meaning                                                                                                                                  |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `workload_principal` | The caller as the mesh reports it, recorded verbatim even when it could not be parsed                                                    |
| `attester`           | Which mechanism established it: `mesh-spiffe` (peer certificate), `mesh-header` (waypoint-published, see below), or `none`               |
| `assurance`          | `MEDIUM` when the workload also held a run token bound to it, `ATTESTED` when only a workload identity was established, `NONE` otherwise |
| `action`             | The [operation map](operation-maps.md)'s name for the call, such as `repos.delete`                                                       |
| `run_id`             | The `txn` claim of a verified run token; also written to `session_id`. See [run tokens](identity-policy.md#run-tokens-ext_authz)         |
| `identity`           | The run token's `sub`, the principal the run acts for                                                                                    |
| `transport`          | Traffic class: `A` MCP, `B` wire API, `C` in-process SDK, `D` subprocess, `E` model functions                                            |
| `counterfactual`     | What enforcement would have done. Present when the decision was **not** applied                                                          |

`attester` is not cosmetic. `mesh-spiffe` means the identity was read from a peer certificate, which depends on TLS. `mesh-header` means a waypoint republished it into a request header, which depends on that filter stripping any client-supplied value first — a property of deployed config rather than cryptography. Same identity, weaker binding. See [Identity-Aware Policy](identity-policy.md#workload-attestation).

An empty `workload_principal` with `attester: none` is the signal that the EnvoyFilter is missing or the caller is outside the mesh. Set `NULLFIELD_EXTAUTHZ_LOG_PEER=true` to log the raw source attributes and header names of every check, which distinguishes "no principal arrived", "one arrived in a shape we do not parse", and "the caller is genuinely external".

### Reading observe-mode results

`counterfactual` is the point of running in observe. It records the decision that *would* have been enforced while the request was allowed through, so a shadow deployment produces evidence rather than outages:

```bash
# What would have been blocked, had this been enforcing?
kubectl -n <ns> logs deploy/nullfield-extauthz \
  | grep arbiter.decision \
  | grep '"counterfactual":"DENY"'

# Requests refused because the body exceeded the ext_authz buffer.
# Still attributed to a caller: this is where someone would place arguments
# they wanted the arbiter not to read.
kubectl -n <ns> logs deploy/nullfield-extauthz \
  | grep '"reason_class":"body_truncated"'
```

A `counterfactual` on an *applied* decision would be a bug — it would read as though enforcement had been shadowed when it had not.

### Filtering audit logs

```bash
# All denials
kubectl -n camazotz logs -l app=brain-gateway -c nullfield | grep "tool.denied"

# Identity failures
kubectl -n camazotz logs -l app=brain-gateway -c nullfield | grep "identity.failed"

# Anomaly alerts
kubectl -n camazotz logs -l app=brain-gateway -c nullfield | grep "anomaly"
```

---

## Anomaly Detection

### Velocity tracking

Detects abnormal tool call rates per identity. Enable in the policy:

```yaml
anomaly:
  enabled: true
  velocity:
    threshold: 30       # calls per minute per identity
    alertAction: LOG    # LOG = alert but allow, DENY = block
```

When a velocity alert fires, the audit log shows:

```json
{
  "event_type": "anomaly.velocity",
  "tool": "cost.invoke_llm",
  "identity": "runaway-agent",
  "reason": "velocity 45/min exceeds threshold 30"
}
```

And the `nullfield_anomaly_alerts_total{type="velocity"}` Prometheus counter increments.

### Session binding (integrity)

Detects mid-session identity changes. Enable in the policy:

```yaml
integrity:
  enabled: true
  bindToSession: true
```

### Replay detection (integrity)

Detects reused JWT tokens. Enable in the policy:

```yaml
integrity:
  enabled: true
  detectReplay: true
```

---

## OTLP Trace Export

nullfield can emit OpenTelemetry spans for every decision. Each audit event becomes a span with attributes for event type, tool, identity, session, gate, reason class, rule id, policy/registry refs, route, and reason. Opt-in via environment variable:

```bash
NULLFIELD_AUDIT_ENDPOINT=otel-collector.observability:4317
```

When configured, the tracer creates spans named `nullfield.<event_type>` (e.g. `nullfield.tool.allowed`, `nullfield.tool.denied`) with error status set automatically for denials, identity failures, and circuit trips.

Works with any OTLP-compatible collector (Jaeger, Tempo, Datadog, Honeycomb, etc.).

---

## Not wired yet: sequence and claims-drift detection

Both detectors exist as packages — `pkg/anomaly/sequence.go` matches ordered
tool-call patterns per session, `pkg/identity/drift.go` notices scopes or
groups changing mid-session — but no front door runs either. A policy that sets
`anomaly.sequences` is refused when it loads rather than accepted and ignored,
and there is no policy field for drift detection.

---

## Controller Metrics

The nullfield-controller exposes its own `/metrics` endpoint on `:9091` with controller-specific counters:

| Metric                                     | Type    | Description                                          |
| ------------------------------------------ | ------- | ---------------------------------------------------- |
| `nullfield_controller_holds_total`         | counter | Hold operations by outcome (approved/denied/timeout) |
| `nullfield_controller_budget_checks_total` | counter | Budget check requests from sidecars                  |
| `nullfield_controller_events_total`        | counter | Audit events received from sidecars                  |
| `nullfield_controller_alerts_total`        | counter | Webhook/Slack alerts dispatched                      |
| `nullfield_controller_sidecars_registered` | gauge   | Currently registered sidecars                        |

---

## Cluster-Level Observability Stack

Pre-built resources in `deploy/operations/` (standalone) and `deploy/helm/nullfield/templates/` (Helm chart):

| File                                                   | Purpose                                                                                        | Requires            |
| ------------------------------------------------------ | ---------------------------------------------------------------------------------------------- | ------------------- |
| `servicemonitor.yaml`                                  | Prometheus scrape config for nullfield sidecars and controller                                 | Prometheus Operator |
| `alertmanager-rules.yaml` / `prometheusrule.yaml`      | 5 alert rules (high deny rate, identity failures, circuit trips, anomalies, budget exhaustion) | Prometheus Operator |
| `grafana-dashboard.json` / `grafana-dashboard-cm.yaml` | 8-panel dashboard covering all nullfield metrics                                               | Grafana             |

The Helm chart includes these as templates — they deploy automatically with `helm install`. The ServiceMonitor scrapes both the sidecar admin ports and the controller's `:9091` endpoint, so all metrics land in the same Prometheus instance.

Deploy standalone (without Helm):

```bash
kubectl apply -f deploy/operations/servicemonitor.yaml
kubectl apply -f deploy/operations/alertmanager-rules.yaml
# Import grafana-dashboard.json via Grafana UI
```

---

## Combining everything

A full observability setup:

1. **Prometheus** scrapes `/metrics` every 15s via ServiceMonitor (sidecars + controller)
2. **Grafana** dashboard shows tool call rates, deny rates, anomaly alerts (8 panels)
3. **OTLP collector** receives trace spans for every decision (Jaeger/Tempo/etc.)
4. **kubectl logs** or a log aggregator captures the structured audit trail
5. **Alertmanager** fires on deny rate spikes, identity failures, circuit trips, anomalies, or budget exhaustion
6. **Controller admin API** provides a unified view of holds, budgets, events, and registered sidecars at `/admin`
