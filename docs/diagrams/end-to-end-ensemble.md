# End-to-End Ensemble Exhibits

Visual reference for the complete `nullfield` runtime: how workload identity,
proof-of-possession signatures, signed inference intent, kernel eBPF posture,
and credential brokering fit together across a single agent run.

Companions:
- [traffic-flow.md](traffic-flow.md) — deployment topologies (sidecar, standalone proxy, Istio ambient, Linkerd, Cilium)
- [policy-eval.md](policy-eval.md) — gate evaluation order and CEL `request.*` vocabulary
- [mesh-arbiter.md](mesh-arbiter.md) — waypoint peer-principal attestation, `ext_proc`, and buffer boundaries

---

## 1. The Five-Fact Arbiter Ensemble

Edge adapters normalize five different transports (`A`–`E`) into one shared
decision core (`pkg/gates` + `pkg/policy`). Neither `pkg/gates` nor `pkg/policy`
contains provider-specific logic.

```mermaid
flowchart LR
  subgraph Transports["5 Transports Normalized at the Edge"]
    TA["Transport A<br/>MCP JSON-RPC (tools/call)"]
    TB["Transport B<br/>REST / Raw TCP Egress"]
    TC["Transport C<br/>File Open (security_file_open)"]
    TD["Transport D<br/>Subprocess Exec (execve / bprm)"]
    TE["Transport E<br/>LLM Inference (/v1/chat, /v1/messages, /api/chat, Converse)"]
  end

  subgraph Facts["5 Runtime Facts"]
    F1["1. Workload<br/>SPIFFE mTLS · Teleport · K8s Pod UID"]
    F2["2. Authority + PoP<br/>Bearer OBO JWT · Txn-Token · RFC 9421 + cnf.jkt"]
    F3["3. Posture<br/>Tetragon eBPF Taints (run + principal)"]
    F4["4. Intent<br/>Txn-Intent JWS + RFC 8785 JCS args_sha256"]
    F5["5. Credential<br/>Vault / Secret / OAuth Broker (SCOPE)"]
  end

  subgraph Core["Shared Decision Core"]
    Gates["Gates + CEL Policy Engine<br/>ALLOW · DENY · HOLD · SCOPE · BUDGET"]
  end

  subgraph Actuators["Edge Actuators & Signals"]
    Allow["Forward + Strip Internal Headers<br/>(+ Inject Scoped Credential)"]
    Mint["Mint Txn-Intent Receipt<br/>(HTTP Header or SSE nullfield.intent)"]
    Block["Fail Closed (HTTP 401/403/413/429)<br/>or Kernel Sigkill / Override (-EPERM)"]
    Signal["Audit · Prometheus /metrics · OTLP<br/>K8s HostTainted Event · Signed Webhook"]
  end

  Transports --> Facts --> Gates
  Gates --> Allow
  Gates --> Mint
  Gates --> Block
  Gates --> Signal
```

---

## 2. Full Agent Run Lifecycle (Inference, Kernel Window, and Tool Call)

How one agent turn moves from orchestrator launch through LLM tool proposal,
in-pod execution, and downstream MCP or REST execution.

```mermaid
sequenceDiagram
  autonumber
  participant Orch as Orchestrator
  participant Pod as Agent Pod<br/>(ephemeral PoP key)
  participant Tet as Cilium Tetragon +<br/>nullfield-tetragon
  participant Ctrl as nullfield-controller<br/>(PostureSync :9092)
  participant GW as Waypoint / Proxy<br/>(ext_authz :9191 + ext_proc :9193)
  participant LLM as LLM Provider<br/>(Ollama / OpenAI / Anthropic / Bedrock)
  participant MCP as MCP / SaaS Tool Server

  Orch->>Pod: Mint Txn-Token (txn, req_wl, tctx, cnf.jkt)
  Note over Pod,Tet: TracingPolicyNamespaced guards pod PID namespace (monitor | sigkill | lsm-override)

  Pod->>GW: POST /v1/chat/completions (Transport E)<br/>Txn-Token + Content-Digest (RFC 9530) + Signature (RFC 9421)
  GW->>GW: Verify SPIFFE req_wl + Posture clean + RFC 9421 PoP == cnf.jkt<br/>Evaluate CEL (model, tool_names, max_tokens) + Charge run budget
  GW->>LLM: Forward clean request (Txn-Token & Signature stripped)
  LLM-->>GW: Proposed tool_calls (JSON or SSE stream)
  GW->>GW: Strip spoofed Txn-Intent; hash args via RFC 8785 JCS<br/>Mint EdDSA/ES256 Txn-Intent (jti, txn, req_wl, model, intents[])
  GW-->>Pod: Response + Txn-Intent header (or SSE event: nullfield.intent)

  alt Pod stays within spec.host bounds
    Pod->>GW: POST /mcp tools/call (Transport A)<br/>Txn-Token + RFC 9421 Signature + Txn-Intent
    GW->>GW: GatePosture clean -> RFC 9421 PoP -> GateIntent (jti slot + JCS hash)<br/>-> Policy + shared txn Budget -> SCOPE credential injection
    GW->>MCP: Forward tools/call (all nullfield headers stripped, upstream secret injected)
    MCP-->>Pod: Tool result (HTTP 200)
  else Pod spawns /bin/sh or reads secret token in kernel window
    Pod-xTet: execve(/bin/sh) or open(/var/run/secrets/.../token)
    Note over Pod,Tet: sigkill: kernel SIGKILL (rc=137, 0 bytes leaked)<br/>monitor: syscall observed
    Tet->>Ctrl: ReportTaint(run:txn, principal:spiffe)
    Ctrl-->>GW: WatchTaints stream push
    Pod->>GW: Next POST /mcp tools/call (even with valid tokens)
    GW-->>Pod: HTTP 403 Denied (gate=posture, reason_class=host_tainted)
  end
```

---

## 3. Cryptographic Token & Signature Binding Map

Why `nullfield` pairs RFC 7800 `cnf.jkt` with RFC 9421 HTTP Message Signatures
and RFC 9530 `Content-Digest` rather than RFC 9449 `DPoP`: `DPoP` authenticates
method and URL (`htm`, `htu`) plus token hash (`ath`), leaving JSON bodies
mutable. Covering `content-digest` and `txn-token` inside RFC 9421 binds the
exact prompt, tool list, and tool arguments to the pod's ephemeral key.

```mermaid
flowchart TB
  subgraph PodKey["Agent Pod Ephemeral Keypair (Ed25519 / ECDSA P-256)"]
    Priv["Private Key (in pod memory only)"]
    JKT["RFC 7638 JWK Thumbprint (jkt)"]
    Priv -. derives .-> JKT
  end

  subgraph Tokens["3 Distinct Signed Artifacts"]
    OBO["1. Authorization: Bearer JWT<br/>sub · aud · scope · groups · act{} chain<br/>optional cnf.jkt"]
    Txn["2. Txn-Token (typ: txntoken+jwt)<br/>txn (run ID) · req_wl (SPIFFE ID)<br/>tctx (pinned scope) · cnf.jkt"]
    Sig["3. HTTP Message Signature (RFC 9421 + RFC 9530)<br/>Content-Digest: sha-256 over raw HTTP body<br/>Signature-Input: (@method @path content-digest txn-token)<br/>created · expires · nonce · keyid"]
    Intent["4. Txn-Intent (typ: txnintent+jwt)<br/>jti (single-use per slot) · txn · req_wl · model<br/>intents[]: {tool, args_sha256 (RFC 8785 JCS)}"]
  end

  subgraph Checks["Arbiter Cross-Bindings"]
    B1["Mesh mTLS / Teleport Principal == Txn-Token.req_wl == Txn-Intent.req_wl"]
    B2["Verified RFC 9421 Signing Key Thumbprint == Txn-Token.cnf.jkt"]
    B3["Txn-Token.txn == Txn-Intent.txn == Shared Budget & Taint Key"]
    B4["SHA-256(JCS(tools/call arguments)) == Txn-Intent.intents[slot].args_sha256"]
  end

  JKT --> Txn
  Priv --> Sig
  OBO --> B1
  Txn --> B1
  Txn --> B2
  Sig --> B2
  Txn --> B3
  Intent --> B3
  Intent --> B4
```

---

## 4. Single-Contract Compilation & Multi-Node Posture Loop

One `AgenticFlow` custom resource compiles into both L7 arbiter rules and
Linux kernel eBPF enforcement, keeping multi-node Kubernetes clusters (`k3s`,
EKS AL2023/Bottlerocket, GKE COS, AKS) synchronized with zero request-path RPCs.

```mermaid
flowchart TB
  AF["AgenticFlow CR<br/>spec.selector · spec.tools · spec.credentials<br/>spec.host (monitor | sigkill | lsm-override)<br/>spec.generatedControls.apply: [TracingPolicyNamespaced]"]

  subgraph ControlPlane["Cluster Control Plane"]
    Ctrl["nullfield-controller (:9091 / :9092 / :9093)<br/>CRD Watcher + PostureSync Server"]
    CM["ConfigMap nullfield-flow-{name}<br/>policy.yaml (Transport A-E) + tools.yaml"]
    TP["TracingPolicyNamespaced {name}-host<br/>Pid NotIn [host_ns] · bprm / file_open / tcp_connect"]
  end

  subgraph WorkerNodeA["Worker Node A (Workload Lands Here)"]
    Kernel["Cilium Tetragon DaemonSet (:2112/metrics)<br/>eBPF KProbes / BPF LSM in Linux Kernel"]
    Adapter["nullfield-tetragon DaemonSet (:9192/metrics)<br/>unix:///var/run/tetragon/tetragon.sock<br/>Pod UID -> SPIFFE SA · CEL Host Rules"]
  end

  subgraph WorkerNodeB["Worker Node B (Waypoint / Gateway Lands Here)"]
    ExtAuthz["nullfield-extauthz (:9191 gRPC / :9192 metrics)<br/>In-Memory Posture Mirror (NOT_SERVING until synced)"]
    ExtProc["nullfield-extproc (:9193 gRPC / :9194 metrics)<br/>Mints Txn-Intent over JSON & SSE"]
  end

  AF --> Ctrl
  Ctrl -->|writes| CM
  Ctrl -->|upserts with resourceVersion| TP
  TP -->|loads eBPF selectors| Kernel
  CM -->|mounted by| Adapter
  CM -->|mounted by| ExtAuthz
  Kernel -->|GetEvents stream| Adapter
  Adapter -->|ReportTaint gRPC| Ctrl
  Ctrl <-->|WatchTaints stream<br/>taints + /admin/posture clears| ExtAuthz
  Ctrl <-->|WatchTaints clear sync| Adapter
```

---

## Binary & Port Reference

| Binary | Default Ports | Role |
|---|---|---|
| `nullfield` | `:9090` HTTP proxy, `:9091` `/healthz` `/readyz` `/metrics` | Standalone sidecar or gateway reverse proxy (handles Transports `A`, `B`, `E`, RFC 9421 PoP, `Txn-Intent` mint + verify, `HOLD`, `SCOPE`, `BUDGET`). |
| `nullfield-extauthz` | `:9191` `ext_authz` gRPC + health, `:9192` `/metrics` | Mesh / Envoy external authorization decision service (handles Transports `A`, `B`, `E`, workload attestation, `Posture` mirror, RFC 9421 PoP, `Txn-Intent` verify, `BUDGET`). |
| `nullfield-extproc` | `:9193` `ext_proc` gRPC, `:9194` `/healthz` `/readyz` `/metrics` `/.well-known/jwks.json` | Envoy external response processor that strips spoofed headers and mints `Txn-Intent` JWS receipts on buffered JSON and streaming SSE LLM responses. |
| `nullfield-tetragon` | `:9192` `/healthz` `/readyz` `/metrics` | Node-local DaemonSet consuming Cilium Tetragon's Unix socket (`Transports B, C, D`), emitting `HostTainted` signals, and syncing taints with `nullfield-controller`. |
| `nullfield-controller` | `:9091` `/healthz` `/readyz` `/metrics`, `:9092` gRPC (`NullfieldController` + `PostureSync`), `:9093` `/admin/*` | Cluster coordinator: reconciles `AgenticFlow` / `NullfieldPolicy` / `ToolRegistry` CRDs (including `TracingPolicyNamespaced`), centralizes holds/budgets, and fans out posture taints. |
| `nullfield-compile` | CLI (`stdin` / file -> `stdout`) | Offline/CI compiler translating `AgenticFlow` YAML into `NullfieldPolicy`, `ToolRegistry`, `NetworkPolicy`, mesh policies, and `TracingPolicyNamespaced`. |
| `nullfield-injector` | `:8443` HTTPS mutating webhook | Mutating admission webhook injecting `nullfield` proxy sidecars into labeled Kubernetes pods. |
