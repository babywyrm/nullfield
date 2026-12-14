# nullfield — Architecture

How nullfield works internally: the request lifecycle, the decision chain, and what each package is responsible for.

---

## Runtime Topology: Edge Adapters Over One Core

`nullfield` normalizes HTTP, Envoy gRPC, and Cilium Tetragon kernel streams at
the edge into one shared decision core (`pkg/gates` + `pkg/policy`):

```mermaid
flowchart LR
  subgraph EdgeIn["Edge Adapters (Inbound)"]
    Proxy["cmd/nullfield (:9090)<br/>HTTP Proxy (Transports A, B, E)"]
    ExtA["cmd/nullfield-extauthz (:9191)<br/>Envoy ext_authz (Transports A, B, E)"]
    Tet["cmd/nullfield-tetragon<br/>Tetragon Unix Socket (Transports B, C, D)"]
  end

  subgraph Core["Shared Decision Core"]
    Gates["pkg/gates + pkg/policy<br/>Posture · PoP · Registry · Intent · CEL · Budget"]
  end

  subgraph EdgeOut["Edge Actuators & Control Plane"]
    ExtP["cmd/nullfield-extproc (:9193)<br/>Mints Txn-Intent (JSON Header / SSE)"]
    Ctrl["cmd/nullfield-controller (:9092 / :9093)<br/>CRD Reconciler + PostureSync + Holds/Budgets"]
    Comp["cmd/nullfield-compile<br/>AgenticFlow -> Policy + TracingPolicyNamespaced"]
  end

  Proxy --> Gates
  ExtA --> Gates
  Tet --> Gates
  Gates --> ExtP
  Gates <--> Ctrl
  Comp -.-> Ctrl
```

**Proxy mode (`cmd/nullfield`)** puts `nullfield` in the HTTP request/response path. It mediates MCP (`Transport A`), REST (`Transport B`), and LLM inference (`Transport E`), verifies RFC 9421 PoP and `Txn-Intent`, mints `Txn-Intent` on LLM responses, and applies `HOLD`, `SCOPE` credential injection, and `BUDGET` without requiring Envoy or a mesh.

**Mesh / Gateway mode (`cmd/nullfield-extauthz` + `cmd/nullfield-extproc`)** puts `nullfield` beside Envoy or an Istio ambient waypoint. `ext_authz` (`:9191`) evaluates requests against mesh-attested workload identity and mirrored posture taints; `ext_proc` (`:9193`) signs LLM-proposed `tool_calls` into `Txn-Intent` receipts on the response leg.

|                                          | Proxy (`cmd/nullfield`)                 | Mesh / Gateway (`ext_authz` + `ext_proc`)                       |
| ---------------------------------------- | --------------------------------------- | --------------------------------------------------------------- |
| Inbound adapter                          | `pkg/proxy`                             | `pkg/extauthz` + `pkg/extproc`                                  |
| Caller identity                          | Bearer JWT / `Txn-Token` + RFC 9421 PoP | Mesh SPIFFE / Teleport attestation + `Txn-Token` + RFC 9421 PoP |
| Sees LLM response (`Txn-Intent` mint)    | yes (built-in)                          | yes (when `nullfield-extproc` `:9193` is chained)               |
| Can modify request (`SCOPE` credentials) | yes                                     | no (`ext_authz` is request-decision only)                       |
| Read-only shadow rollout                 | via `observe` policy mode               | yes — `observe` mode with `counterfactual: DENY`                |

Both adapters need to read an MCP `tools/call`, which is why the JSON-RPC envelope lives in `pkg/mcp` rather than inside `pkg/proxy`. Having one front door import the other would drag policy, identity, audit and scope along transitively for the sake of two structs and a parse.

Deployment guidance is in [Mesh Integration](mesh-integration.md); the design reasoning is in [`specs/2026-07-26-mesh-native-arbiter.md`](specs/2026-07-26-mesh-native-arbiter.md).

The rest of this document describes proxy mode unless stated otherwise.

---

## Request Lifecycle

Every HTTP request to nullfield follows this path:

```text
HTTP Request arrives (:9090)
  │
  ├─ Not JSON-RPC? ──► Forward to upstream as-is (passthrough)
  │
  ├─ JSON-RPC but not tools/call? ──► Audit log ──► Forward to upstream
  │   (initialize, tools/list, ping, etc.)
  │
  └─ JSON-RPC tools/call ──► Decision Chain
       │
       ├─ 1. IDENTITY ──► Extract + verify Bearer token
       │   fail? ──► Return -32001 (identity failed)
       │
       ├─ 2. REGISTRY ──► Is the tool name in the registry?
       │   no? ──► Audit "tool.denied" ──► Return -32003 (not registered)
       │
       ├─ 3. INTEGRITY (opt-in) ──► Session binding + replay detection
       │   fail? ──► Audit "identity.failed" ──► Return -32001
       │
       ├─ 4. CIRCUIT BREAKER ──► Session within limits?
       │   no? ──► Audit "circuit.tripped" ──► Return -32002 (circuit open)
       │
       ├─ 5. POLICY ENGINE ──► Evaluate rules top-to-bottom, first match:
       │   DENY → -32000 | HOLD → park | SCOPE → modify | ALLOW → continue
       │
       ├─ 6. BUDGET CHECK ──► If budget: block on matched rule
       │   exhausted? ──► Return -32004
       │
       ├─ 7. VELOCITY CHECK ──► Anomaly detection (opt-in)
       │   spike? ──► Log alert or Return -32004
       │
       ├─ 8. AUDIT ──► Emit "tool.allowed" event
       │
       └─ 9. FORWARD ──► Proxy to upstream (SCOPE response on return)
```

---

## Decision Chain

The gates are evaluated in order. Each gate is independent — a request must pass all of them to reach the upstream.

```text
           ┌───────────┐   ┌───────────┐   ┌───────────┐   ┌───────────┐
Request ──►│ IDENTITY  │──►│ REGISTRY  │──►│ INTEGRITY │──►│  CIRCUIT  │──┐
           └─────┬─────┘   └─────┬─────┘   └─────┬─────┘   └─────┬─────┘  │
                 │ FAIL          │ NO            │ FAIL          │ OPEN   │
                 ▼               ▼               ▼               ▼        │
              -32001          -32003          -32001          -32002      │
                                                                          │
        ┌─────────────────────────────────────────────────────────────────┘
        │
        │  ┌───────────┐   ┌───────────┐   ┌───────────┐
        └─►│  POLICY   │──►│  BUDGET   │──►│ VELOCITY  │──► Audit ──► Forward
           └─────┬─────┘   └─────┬─────┘   └─────┬─────┘
                 │ DENY          │ QUOTA         │ SPIKE
                 ▼               ▼               ▼
              -32000          -32004          -32004
```

Why this order:
1. **Identity first** — must know who is calling before any other check.
2. **Registry second** — cheapest check. HashMap lookup. Rejects unregistered tool names immediately.
3. **Integrity third** (opt-in) — session binding and replay detection. Only runs if configured.
4. **Circuit breaker fourth** — protects the policy engine and upstream from runaway agents.
5. **Policy fifth** — most expensive check. Rule iteration with when-condition evaluation. Produces ALLOW/DENY/HOLD/SCOPE/BUDGET.
6. **Budget sixth** — if the matched rule has a budget: block, enforce quotas.
7. **Velocity seventh** (opt-in) — anomaly detection. Alerts or denies on rate spikes.

---

## Package Responsibilities

| Package                                                                                                | Responsibility                                                                                                                                                     |
| ------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `cmd/nullfield`                                                                                        | Standalone HTTP proxy (`:9090` traffic, `:9091` health/metrics). Mediates MCP, REST, and LLM inference, including RFC 9421 PoP and `Txn-Intent` mint/verify.       |
| `cmd/nullfield-extauthz`                                                                               | Envoy/Istio `ext_authz` gRPC server (`:9191` gRPC, `:9192` `/metrics`) with `PostureSync` mirror.                                                                  |
| `cmd/nullfield-extproc`                                                                                | Envoy `ext_proc` gRPC response processor (`:9193` gRPC, `:9194` health/metrics/JWKS) minting `Txn-Intent` JWS receipts over JSON and SSE LLM responses.            |
| `cmd/nullfield-tetragon`                                                                               | Node-local DaemonSet (`:9192` health/metrics) streaming Cilium Tetragon kernel events (`Transports B, C, D`) and reporting posture taints.                         |
| `cmd/nullfield-controller`                                                                             | Cluster coordinator (`:9091` health/metrics, `:9092` gRPC, `:9093` admin API) running CRD reconciliation, `PostureSync`, holds, and shared budgets.                |
| `cmd/nullfield-compile`                                                                                | Offline CLI compiler translating `AgenticFlow` YAML into `NullfieldPolicy`, `ToolRegistry`, mesh/network policies, and `TracingPolicyNamespaced`.                  |
| `cmd/nullfield-injector`                                                                               | Kubernetes mutating admission webhook (`:8443`) for sidecar injection.                                                                                             |
| `pkg/gates`                                                                                            | Shared gate pipeline (`GatePosture`, `GateRegistry`, rate, budget, velocity) shared by proxy, `ext_authz`, and `nullfield-tetragon`.                               |
| `pkg/policy`                                                                                           | First-match rule engine (`rules.go`) and cost-bounded CEL evaluator (`cel.go`, including `ext.Network()` CIDR functions).                                          |
| `pkg/identity`                                                                                         | JWKS Bearer verification, OBO `act` chains, `Txn-Token` (`req_wl`, `txn`, `tctx`, `cnf.jkt`), and workload attestation (`mesh-spiffe`, `mesh-header`, `teleport`). |
| `pkg/httpsig`                                                                                          | RFC 9530 `Content-Digest` and RFC 9421 HTTP Message Signatures (`ed25519`, `ecdsa-p256-sha256`) with RFC 7800 `cnf.jkt` PoP binding and nonce replay cache.        |
| `pkg/inference`                                                                                        | Provider-agnostic LLM request (`OpenAI`, `Anthropic`, `Ollama`, `Bedrock Converse`) and JSON/SSE `tool_calls` response parser (`Transport E`).                     |
| `pkg/intent`                                                                                           | RFC 8785 JCS canonicalizer and `Txn-Intent` (`txnintent+jwt`) `EdDSA`/`ES256` signer, JWKS publisher, and single-use `(jti, slot)` verifier.                       |
| `pkg/posture`                                                                                          | TTL-bounded run/principal taint store and `PostureSync` gRPC server, reporter, and `WatchTaints` mirror.                                                           |
| `pkg/tetragon` & `internal/tetragonpb`                                                                 | Zero-dependency `protowire` Tetragon client, pod-UID-cached ServiceAccount resolver (`tetragon-ebpf`), and `Transport B/C/D` event translator.                     |
| `pkg/flow` & `pkg/crdwatcher`                                                                          | `AgenticFlow` compiler and Kubernetes reconciler (`ConfigMap` + `NetworkPolicy`, Istio/Cilium/Linkerd, and `TracingPolicyNamespaced`).                             |
| `pkg/mcp` & `pkg/operations`                                                                           | JSON-RPC 2.0 MCP parser and REST path-to-action operation maps.                                                                                                    |
| `pkg/proxy`, `pkg/extauthz`, `pkg/extproc`                                                             | Protocol adapters for HTTP reverse proxying, Envoy `ext_authz`, and Envoy `ext_proc`.                                                                              |
| `pkg/audit` & `pkg/signals`                                                                            | Structured JSON/Prometheus/OTLP emitters plus Kubernetes `Event` and HMAC-signed webhook signals.                                                                  |
| `pkg/credentials`, `pkg/scope`, `pkg/hold`, `pkg/budget`, `pkg/circuit`, `pkg/anomaly`, `pkg/registry` | Credential brokering, parameter scoping/redaction, human-in-the-loop holds, quotas, circuit breakers, velocity detection, and tool allowlists.                     |
| `api/v1alpha1`                                                                                         | Go schema definitions for `NullfieldPolicy`, `ToolRegistry`, and controller protobufs.                                                                             |

---

## Controller vs Sidecar

nullfield splits responsibilities between two components:

**Sidecar** — stateless enforcement, runs per-pod. Handles identity verification, registry checks, integrity, circuit breaker, policy evaluation, and audit logging. All decisions that can be made locally stay local. If the controller is unreachable, the sidecar continues to enforce policy independently.

**Controller** — stateful coordination, runs once per cluster. Handles holds, shared budgets, webhook alerting, event aggregation, and the unified admin dashboard. Sidecars delegate to the controller via gRPC when `NULLFIELD_CONTROLLER_ADDR` is set.

```text
┌──────────┐   ┌──────────┐   ┌──────────┐
│ Sidecar  │   │ Sidecar  │   │ Sidecar  │
│ (pod A)  │   │ (pod B)  │   │ (pod C)  │
└────┬─────┘   └────┬─────┘   └────┬─────┘
     │              │              │
     │    gRPC      │    gRPC      │    gRPC
     └──────────────┼──────────────┘
                    ▼
           ┌─────────────────┐
           │   Controller    │
           │                 │
           │  holds, budgets │
           │  events, alerts │
           │  admin API      │
           └─────────────────┘
```

### gRPC communication

The sidecar connects to the controller via the `NullfieldController` gRPC service (defined in `api/v1alpha1/proto/controller.proto`). RPCs:

| RPC                                      | Purpose                                                                                                   |
| ---------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| `RegisterSidecar`                        | Sidecar announces itself on startup (target name, pod identity)                                           |
| `CreateHold`                             | Sidecar delegates a HOLD decision to the controller                                                       |
| `CheckBudget`                            | Sidecar checks/increments a shared budget counter                                                         |
| `ReportEvent`                            | Sidecar forwards audit events for aggregation and alerting                                                |
| `PostureSync.ReportTaint` / `ClearTaint` | `nullfield-tetragon` reports host taints; operators clear via `DELETE /admin/posture/{key}`               |
| `PostureSync.WatchTaints`                | Streams initial taint snapshot + live taint/clear deltas to `nullfield-extauthz` and `nullfield-tetragon` |

### Failure modes

| Scenario                                                      | Behavior                                  | Rationale                                                                                      |
| ------------------------------------------------------------- | ----------------------------------------- | ---------------------------------------------------------------------------------------------- |
| Controller unreachable at `ext_authz` startup (`PostureSync`) | **Fail closed** (`NOT_SERVING` readiness) | Prevents a newly scheduled `ext_authz` replica from admitting calls for an already-tainted pod |
| Controller stream drops after sync (`PostureSync`)            | **Retain taints** in memory + reconnect   | Active taints continue blocking tainted principals with zero request-path latency              |
| Controller unreachable, BUDGET check                          | Fail open — allow the call                | Availability over precision; local circuit breaker still enforces per-session limits           |
| Controller unreachable, HOLD check                            | Fail closed — deny the call               | HOLD exists to gate dangerous actions; allowing without approval defeats the purpose           |
| Controller unreachable, event reporting                       | Fail open — log locally, drop gRPC send   | Audit events are still emitted to stdout; alerting degrades but enforcement doesn't            |

---

## Layered Security Model

`nullfield` enforces defense in depth across five implemented layers:

```text
┌──────────────────────────────────────────────────────────┐
│  L4: Compiled AgenticFlow Contracts (implemented)        │
│  Single YAML compiles to NullfieldPolicy, ToolRegistry,  │
│  NetworkPolicy, mesh authz, and TracingPolicyNamespaced  │
├──────────────────────────────────────────────────────────┤
│  L3: Cryptographic Inference & Intent (implemented)      │
│  Transport E LLM mediation, RFC 9421 + cnf.jkt PoP,      │
│  RFC 8785 JCS + single-use Txn-Intent JWS receipts       │
├──────────────────────────────────────────────────────────┤
│  L2: Tool Governance & Credential Broker (implemented)   │
│  ToolRegistry, HITL HOLD, SCOPE credential injection,    │
│  response redaction, shared per-run (txn) budgets        │
├──────────────────────────────────────────────────────────┤
│  L1: Attested Workload & Delegation Policy (implemented) │
│  SPIFFE / Teleport attestation, Txn-Token (req_wl, tctx),│
│  OBO act-chain narrowing, CEL policy engine              │
├──────────────────────────────────────────────────────────┤
│  L0: Continuous Kernel Host Posture (implemented)        │
│  Cilium Tetragon eBPF (monitor, sigkill, lsm-override),  │
│  pod-UID SA resolution, multi-node PostureSync taints    │
└──────────────────────────────────────────────────────────┘
```

---

## Diagrams

Visual references, kept separate so they can be read on their own:

| Diagram                                                | Covers                                                                                                                   |
| ------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------ |
| [End-to-end ensemble](diagrams/end-to-end-ensemble.md) | **Start here:** 5-fact ensemble, full run sequence, cryptographic PoP/`Txn-Intent` bindings, and multi-node posture loop |
| [Traffic flow](diagrams/traffic-flow.md)               | Every deployment profile: local, bare, standalone signed-inference proxy, Istio sidecar, Linkerd, Cilium, Istio ambient  |
| [Policy evaluation](diagrams/policy-eval.md)           | Unified gate sequence, `Transports A–E` CEL vocabulary, and `Proxy` vs `ext_authz` chains                                |
| [Mesh arbiter](diagrams/mesh-arbiter.md)               | Waypoint peer-principal Lua bridge, `ext_proc` response signing, `PostureSync` readiness, and buffer boundaries          |
| [Agentic flows](agentic-flows.md)                      | Compiling a least-privilege flow into L7 policy, registry, mesh controls, and `TracingPolicyNamespaced`                  |
