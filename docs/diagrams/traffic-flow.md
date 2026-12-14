# Traffic Flow Diagrams

How traffic flows through nullfield in each deployment mode.

Companions: [end-to-end-ensemble.md](end-to-end-ensemble.md) for the complete
five-fact runtime sequence, [policy-eval.md](policy-eval.md) for what happens
once a request is inside, and [mesh-arbiter.md](mesh-arbiter.md) for the ambient
profile in depth.

---

## Local Development (binary or Docker Compose)

```text
  MCP Client (Cursor, Claude, curl)
          │
          │  POST http://localhost:9090/mcp
          ▼
┌────────────────────┐
│  nullfield :9090   │
│  (proxy)           │
│                    │
│  ┌─ identity       │
│  ├─ registry       │     :9091 /healthz /readyz /metrics
│  ├─ circuit brk    │
│  ├─ policy eval    │
│  └─ audit emit     │
└─────────┬──────────┘
          │  http://localhost:8080/mcp
          ▼
┌────────────────────┐
│  MCP Server :8080  │
│  (camazotz,        │
│   echo-server,     │
│   your app)        │
└────────────────────┘
```

---

## Kubernetes — Bare (no mesh)

```text
┌─────────────────────────────────────────────────┐
│  Pod                                            │
│                                                 │
│  Service :9090 ──► nullfield ──► App :8080      │
│                       │                         │
│                       ├─ identity               │
│                       ├─ registry               │
│                       ├─ policy                 │
│                       ├─ circuit breaker        │
│                       └─ audit                  │
│                                                 │
│  :9091 admin ◄── kubelet probes                 │
└─────────────────────────────────────────────────┘
```

---

## Kubernetes — Istio

```text
┌───────────────────────────────────────────────────────────────┐
│  Pod                                                          │
│                                                               │
│  Service ──► Envoy ──► nullfield :9090 ──► App :8080          │
│                 │            │                                │
│                 │ mTLS       ├─ identity                      │
│                 │ AuthzPol   ├─ registry                      │
│                 │ metrics    ├─ policy                        │
│                 │            ├─ circuit breaker               │
│                 │            └─ audit                         │
│                 │                                             │
│                 │   :9091 admin ◄── kubelet (bypasses Envoy)  │
└───────────────────────────────────────────────────────────────┘

Envoy handles:     mTLS, AuthorizationPolicy, traffic metrics, retries
nullfield handles: MCP tool enforcement, policy, registry, audit
```

---

## Kubernetes — Linkerd

```text
┌──────────────────────────────────────────────────────────────────┐
│  Pod                                                             │
│                                                                  │
│  Service ──► linkerd-proxy ──► nullfield :9090 ──► App :8080     │
│                    │                 │                           │
│                    │ mTLS            ├─ identity                 │
│                    │ Server/AuthZ    ├─ registry                 │
│                    │ golden metrics  ├─ policy                   │
│                    │                 └─ audit                    │
│                    │                                             │
│                    │   :9091 admin ◄── kubelet (skip-inbound)    │
└──────────────────────────────────────────────────────────────────┘
```

---

## Kubernetes — Cilium

```text
┌─────────────────────────────────────────────────┐
│  Pod                                            │
│                                                 │
│  Service :9090 ──► nullfield ──► App :8080      │
│                       │                         │
│                       ├─ identity               │
│                       ├─ registry               │
│                       ├─ policy                 │
│                       └─ audit                  │
│                                                 │
│  :9091 admin ◄── kubelet probes                 │
└─────────────────────────────────────────────────┘

Cilium eBPF (kernel level, no sidecar):
  mTLS (WireGuard/SPIFFE), CiliumNetworkPolicy L7 rules, Hubble observability
```

---

## Kubernetes — Istio ambient (`ext_authz` + `ext_proc` + Tetragon posture)

No sidecar is injected into application pods. The namespace waypoint consults
`nullfield-extauthz` on requests, optionally consults `nullfield-extproc` on LLM
responses to mint `Txn-Intent` receipts, and mirrors kernel posture taints from
`nullfield-tetragon` via `nullfield-controller`.

```mermaid
flowchart TB
  Client["Agent Pod (no sidecar)<br/>monitored by Tetragon eBPF"]
  ZT["ztunnel (L4 HBONE mTLS)"]
  WP["Namespace Waypoint (Envoy)<br/>Lua peer_principal -> ext_authz -> ext_proc"]
  EA["nullfield-extauthz :9191<br/>Posture · PoP · Intent · Policy · Budget"]
  EP["nullfield-extproc :9193<br/>Mints Txn-Intent (Header / SSE)"]
  Tet["nullfield-tetragon DaemonSet<br/>Transports B · C · D"]
  Ctrl["nullfield-controller :9092<br/>PostureSync + CRD Watcher"]
  Up["LLM Gateway or MCP Server"]

  Client -->|"HBONE mTLS"| ZT --> WP
  WP <-->|"gRPC CheckRequest"| EA
  WP <-->|"gRPC ResponseBody / SSE"| EP
  WP -->|"plain HTTP after allow"| Up
  Client -.->|"syscalls / kprobes"| Tet
  Tet -->|"ReportTaint"| Ctrl
  Ctrl -->|"WatchTaints mirror"| EA
```

What each layer handles:

```text
ztunnel             mTLS, L4 SPIFFE identity, HBONE transport
waypoint            L7 routing, Lua peer_principal bridge, calls ext_authz & ext_proc
nullfield-extauthz  Posture check, RFC 9421 PoP, Txn-Intent verify, MCP/REST/LLM policy, budget
nullfield-extproc   Response-path Txn-Intent JWS minting (buffered JSON + streaming SSE)
nullfield-tetragon  Kernel exec/file/socket posture taints synced via nullfield-controller
```

Deployment count: **one decision service per namespace** (plus one
`nullfield-tetragon` pod per node when host posture is enabled), not one sidecar
per workload pod.

See [mesh-arbiter.md](mesh-arbiter.md) for how identity reaches the decision
service, how `ext_proc` signs streaming responses, and where the buffer boundary
sits.

---

## Standalone Signed Inference & MCP Proxy (no Envoy, no mesh)

Every cryptographic and policy primitive also runs inside standalone
`cmd/nullfield` (`:9090`) with zero dependency on Envoy or a service mesh:

```mermaid
flowchart LR
  Agent["Agent Process<br/>Txn-Token + RFC 9421 Key"]
  InfProxy["nullfield :9090 (Inference Front Door)<br/>Verifies PoP + Transport E Policy<br/>Mints Txn-Intent on JSON & SSE"]
  LLM["Ollama / OpenAI / Anthropic / Bedrock"]
  MCPProxy["nullfield :9090 (MCP Front Door)<br/>Verifies PoP + GateIntent (JCS)<br/>Applies HOLD · SCOPE · BUDGET"]
  MCP["MCP Tool Server :8080"]

  Agent -->|"POST /v1/chat/completions"| InfProxy -->|"clean HTTP"| LLM
  LLM -->|"tool_calls"| InfProxy -->|"Txn-Intent receipt"| Agent
  Agent -->|"POST /mcp + Txn-Intent"| MCPProxy -->|"scoped secret injected"| MCP
```
