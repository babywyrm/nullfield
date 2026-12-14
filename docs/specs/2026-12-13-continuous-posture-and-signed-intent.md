# Continuous Posture and Signed Inference Intent — Design

**Date:** 2026-12-13
**Status:** Complete — Steps 1–4 implemented and live-verified on k3s + Istio ambient + Tetragon v1.8.0 + Ollama (`demos/21-tetragon-posture`, `demos/22-signed-inference`, `demos/23-signed-intent`, `demos/24-compiled-kernel-guards`)
**Related:**
- [`2026-07-26-mesh-native-arbiter.md`](2026-07-26-mesh-native-arbiter.md) — workload, authority, and credential separation
- [`2026-10-24-fixed-core-edge-adapters.md`](2026-10-24-fixed-core-edge-adapters.md) — shared gate sequence, CEL, `Txn-Token`, operation maps, outward signals

---

## Goal

Extend `nullfield`'s decision core from three facts to five without adding
provider-specific logic in the middle, and keep every primitive portable across
any conformant Kubernetes cluster (k3s, EKS, GKE, AKS).

```text
  normalize at the edge              decide in the middle        act at the edge
  ───────────────────────────        ────────────────────        ───────────────────────
  1. Workload   (SPIFFE / Teleport)
  2. Authority  (Txn-Token + OBO)    gates + policy engine       allow, deny, hold, scope,
  3. Posture    (Tetragon eBPF)  ──► same core regardless   ──►  taint workload or run,
  4. Intent     (RFC 9421 + JWS)     of target or cloud          mint Txn-Intent, emit
  5. Credential (brokered at edge)                               TracingPolicyNamespaced
```

 Network mediation alone treats every pod as a trusted black box between HTTP
calls and treats the LLM round-trip as an unauthenticated gap. Combining
kernel-attested posture from Tetragon with cryptographic signatures through
Envoy AI Gateway closes both holes:

- **Inside the pod:** unexpected process execution (`Transport D`), local
  credential reads (`Transport C`), `kubectl exec` (`in_init_tree == false`),
  and raw socket bypasses become first-class policy inputs that taint the run
  or workload before its next outbound call can exfiltrate data.
- **Through inference (`Transport E`):** requests entering the inference
  gateway carry RFC 9530 `Content-Digest` and RFC 9421 HTTP Message Signatures
  alongside `Txn-Token`, and model-proposed `tool_calls` return with a
  gateway-signed `Txn-Intent` JWS receipt that downstream MCP and API waypoints
  verify before executing a tool.

---

## Acceptance scenarios

All four scenarios must work as configuration and adapters over the same core,
identically on a single-node k3s cluster and on multi-node cloud Kubernetes
(such as EKS with AL2023 or Bottlerocket worker nodes).

1. **Forbidden combination stopped across kernel and network.** A tool or
   injected agent spawns `/bin/sh` (`Transport D`) or opens a mounted secret
   file (`Transport C`, such as a projected ServiceAccount token, `/proc/self/environ`,
   or a Teleport `tbot` identity file) and then calls an outbound MCP tool or
   SaaS API. Tetragon observes the kernel event; `nullfield` records a shadow
   verdict in `observe` mode, or taints the run and workload in `enforce` mode
   so the subsequent network call is refused (`gate: posture`,
   `reason_class: host_tainted`) and `circuit.tripped` fires once.
2. **Request-signed, budget-shared inference.** An agent calls
   `/v1/chat/completions` through Envoy AI Gateway (`aigw`) with `Txn-Token`,
   RFC 9530 `Content-Digest`, and RFC 9421 `Signature`. `nullfield-extauthz`
   verifies workload identity, clean posture, run token, and body signature,
   charges the shared run budget, strips internal headers, and lets `aigw`
   attach upstream provider credentials (none for in-cluster Ollama/vLLM;
   IRSA/Pod Identity for Amazon Bedrock on EKS; Secret-backed keys for
   OpenAI/Anthropic).
3. **Intent-bound tool call.** When an allowlisted model proposes `tool_calls`,
   `nullfield` (`ext_proc` on `aigw`) signs a short-lived `Txn-Intent` JWS over
   the run ID, caller workload, model name, tool name, and canonical SHA-256 of
   the arguments. At the MCP waypoint, `nullfield-extauthz` refuses any
   `tools/call` whose `Txn-Intent` is missing, replayed, expired, unbound, or
   hashed over different arguments — stopping synthesized JSON-RPC from RCE or
   middleware tampering inside the pod.
4. **Provider-agnostic enterprise flows.** OAuth/OIDC on-behalf-of chains
   (Okta, ZITADEL, GitHub OIDC), REST SaaS APIs (GitHub, Jira/Atlassian,
   Anchore, PagerDuty), Kubernetes API calls, Teleport Machine ID workloads,
   and third-party MCP servers (Camazotz, DVMCP) are governed by YAML operation
   maps, `AgenticFlow` contracts, and edge attesters, with zero per-provider
   Go branches in `pkg/policy` or `pkg/gates`.

---

## Invariants

These join the invariants in [`2026-10-24-fixed-core-edge-adapters.md`](2026-10-24-fixed-core-edge-adapters.md#invariants)
and are not configurable away.

- **Tetragon's gRPC socket never opens on unauthenticated TCP.**
  `FineGuidanceSensors` serves `AddTracingPolicy` and `DeleteTracingPolicy` on
  the same gRPC server as `GetEvents`. Readers connect over node-local
  `unix:///var/run/tetragon/tetragon.sock` (or mutual TLS when configured),
  never plain TCP.
- **A posture taint outlives the syscall that caused it.** Once a run
  (`run_id`) or pod instance (`pod.uid` / workload window) is tainted in
  `enforce` mode, mediated calls from it fail closed until the run or taint TTL
  expires, the pod terminates, or an operator explicitly clears the taint.
- **An intent receipt is single-use and argument-exact.** `Txn-Intent`
  requires a fresh `jti`, matches `txn` and `req_wl` (or a listed `delegate`),
  and matches the RFC 8785 canonical JSON SHA-256 of `request.arguments`. A
  rule with `requireIntent: true` presented with none refuses the call.
- **Portable eBPF primitives are the default.** Generated
  `TracingPolicyNamespaced` artifacts use BTF-backed `process_exec` and kprobes
  (`security_file_open`, `tcp_connect`, `Sigkill`) that work on stock EKS
  AL2023, Bottlerocket, GKE COS, AKS, and k3s. Synchronous `BPF_LSM`
  `Override` requires explicit opt-in (`enforcement: lsm-override`).
- **Internal headers never cross external boundaries.** `Txn-Token`,
  `Txn-Intent`, and internal `Signature` / `Signature-Input` headers are
  stripped before external SaaS and LLM backends unless the verified Service
  FQDN is listed in `forwardTo`.

---

## Steps, in order

### 1. Continuous posture adapter (`pkg/tetragon` and `pkg/posture`)

#### Wire client without monorepo dependencies

Importing `github.com/cilium/tetragon/api` pulls Cilium monorepo pseudo-versions
and forces Tetragon's Go toolchain version onto `nullfield`. Instead,
`nullfield` carries a minimal generated protobuf client (`internal/tetragonpb`)
covering `FineGuidanceSensors/GetEvents`, `GetEventsRequest` (`Filter`
allowlists), and the subset of `GetEventsResponse` fields `nullfield` reads
(`ProcessExec`, `ProcessKprobe`, `Process`, `Pod`, `KprobeArgument`). Proto3
discards unknown wire fields by specification, so `go.mod` adds zero external
dependencies beyond `google.golang.org/grpc` and `google.golang.org/protobuf`
already present.

`pkg/tetragon` also accepts an NDJSON `io.Reader` matching `tetra getevents -o json`
so unit tests, recorded attack fixtures, and offline CLI replay run through the
identical translator without a kernel or gRPC socket.

Server-side `AllowList` filters are sent on `GetEventsRequest` to exclude
control-plane namespaces (`kube-system`, `istio-system`, `gatekeeper-system`,
`envoy-gateway-system`, `envoy-ai-gateway-system`) in the daemon before events
cross the socket.

#### Event normalization into `policy.Request`

| Tetragon event                          | `Transport` | `Operation`     | `Target`         | `Arguments` populated for CEL                                                 |
| --------------------------------------- | ----------- | --------------- | ---------------- | ----------------------------------------------------------------------------- |
| `PROCESS_EXEC`                          | `"D"`       | `"execve"`      | `process.binary` | `argv`, `cwd`, `uid`, `parent_binary`, `in_init_tree`, `pod_uid`, `container` |
| `PROCESS_KPROBE` (`security_file_open`) | `"C"`       | `"file.open"`   | file path arg    | `flags`, `binary`, `uid`, `in_init_tree`, `pod_uid`, `container`              |
| `PROCESS_KPROBE` (`tcp_connect`)        | `"B"`       | `"tcp.connect"` | `addr:port`      | `binary`, `uid`, `in_init_tree`, `pod_uid`, `container`                       |

`in_init_tree == false` identifies processes injected via `kubectl exec`,
`crictl exec`, or `docker exec`, closing the exec-upgrade blind spot noted in
`ROADMAP.md`.

#### Workload attestation and Kubernetes portability

`tetragon.Pod` carries `namespace`, `name`, `uid`, `workload`, `workload_kind`,
and `pod_labels`, but omits `serviceAccountName`. To produce the exact SPIFFE
principal `ext_authz` sees (`spiffe://<trust-domain>/ns/<ns>/sa/<sa>`),
`pkg/tetragon` resolves `(namespace, name, uid) -> spec.serviceAccountName`
once per `pod.uid` via `pkg/kube` (`GET /api/v1/namespaces/{ns}/pods/{name}`
using the in-cluster projected ServiceAccount token and cluster CA), bounded by
an LRU cache. No `client-go` or cloud SDK is required; RBAC needs only `get` on
`pods` in watched namespaces.

- Provenance records `Attestation{Principal: "spiffe://...", Attester: "tetragon-ebpf"}`.
- When a launching controller sets `pod_labels["nullfield.io/run-id"]` on a
  pod-per-run workload, `pkg/tetragon` populates `RunID` / `SessionID` so host
  events and `Txn-Token` HTTP calls key into the same run budget and breaker.
- Alongside `MeshAttester`, `MeshHeaderAttester`, and `TetragonAttester`,
  `pkg/identity` adds `TeleportAttester` (`attester: "teleport"`) for Teleport
  Machine ID X.509 URI SANs and `Teleport-Jwt-Assertion` headers.

#### Multi-node taint propagation (`pkg/posture` and `nullfield-controller`)

On a single-node cluster, Tetragon and `nullfield-extauthz` share one kernel.
On multi-node EKS, a pod executes `execve` on Node A while its next HTTP call
traverses a waypoint on Node B and `nullfield-extauthz` on Node C.

Both topologies use one `posture.Store` interface:

- **Single-node / co-located mode:** setting `NULLFIELD_TETRAGON_ADDR=unix:///var/run/tetragon/tetragon.sock`
  on `nullfield-extauthz` runs `tetragon.Consumer` in-process, writing taints
  directly into the local `posture.Store`.
- **Multi-node DaemonSet / sidecar mode (EKS, GKE, AKS):** a lightweight
  node-local `nullfield` agent (DaemonSet or sidecar sharing Tetragon's
  `/var/run/tetragon` socket volume) evaluates node events and calls
  `ReportTaint` on `nullfield-controller` over gRPC. Every `nullfield-extauthz`
  replica subscribes to `WatchTaints` on `nullfield-controller` and mirrors
  active taints in memory, so `ext_authz.Check` remains a zero-RPC memory
  lookup. When `NULLFIELD_POSTURE_CONTROLLER_ADDR` is set, `nullfield-extauthz`
  stays `NOT_SERVING` on its gRPC health check until the initial taint snapshot
  syncs; if the stream drops afterward, cached taints remain enforced until
  their TTLs expire while the client reconnects with backoff.

Taint keys and lifetimes:

- Keyed on `run:<run_id>` when `nullfield.io/run-id` is present (TTL = max run
  lifetime), and on `principal:<spiffe_id>` with a bounded TTL (default `15m`,
  configurable via `posture.taintTTL`) when no run label is present so rolling
  a replacement pod recovers cleanly once the window expires or an operator
  clears the taint via `nullfield-controller` admin API.
- `gates.Gates` gains `Posture *posture.Store`, checked first in `Gates.Admit`
  (`GatePosture = "posture"`, `ReasonHostTainted = "host_tainted"`).
- In `observe` mode, host rule `DENY` outcomes emit `arbiter.decision` with
  `counterfactual: "DENY"` and taint nothing.
- In `enforce` mode, host rule `DENY` outcomes record the taint and emit
  `host.tainted` (plus `circuit.tripped` once per run/window) through
  `pkg/signals` (Kubernetes Events, HMAC-signed webhook, OTLP).

---

### 2. Request-signed inference ingress (`pkg/inference` and `pkg/httpsig`)

Inference mediation is gateway- and runtime-agnostic: it operates identically
behind Envoy AI Gateway (`aigw`), plain Istio ambient waypoints, bare Envoy
proxies (`nullfield-extauthz`), and the standalone `nullfield` HTTP reverse
proxy (`cmd/nullfield` + `pkg/proxy`, requiring no Envoy and no service mesh).

#### Inference body translation (`pkg/inference`)

When `extauthz.Translate` or `proxy.Handler` receives a non-JSON-RPC `POST` on a
recognized LLM path (OpenAI `/v1/chat/completions`, `/v1/responses`,
`/v1/completions`, Azure deployments; Anthropic `/v1/messages`; native Ollama
`/api/chat`, `/api/generate`; or AWS Bedrock `/model/{id}/converse*`), it
populates:

- `Transport = policy.TransportModelFunctions` (`"E"`)
- `Target = host`
- `Operation = method + " " + path`
- `Arguments`: parsed `model` (`string`), `stream` (`bool`), `tool_names`
  (`[]string`), and `max_tokens` when present. Oversized truncated bodies still
  fail closed via `BodyTruncated`.

#### RFC 9530 `Content-Digest` and RFC 9421 `Signature`

`NullfieldPolicySpec` gains an optional `httpSignature` block enforced by both
`nullfield-extauthz` and standalone `cmd/nullfield` (`httpSignature.forwardTo`
applies only on `nullfield-extauthz`, where verified Service VIPs can retain
headers):

```yaml
spec:
  httpSignature:
    required: true
    algorithms: [ed25519, ecdsa-p256-sha256]
    maxAge: 60s
    jwksUri: http://run-controller.agents.svc.cluster.local:8080/.well-known/jwks.json
```

Verification rules (`pkg/httpsig`):

1. **Body digest (RFC 9530):** `Content-Digest` must carry `sha-256=:<base64>:`
   matching the SHA-256 of the exact raw request body Envoy delivered.
2. **Signature base (RFC 9421):** `Signature-Input` and `Signature` must cover
   at least `("@method" "@path" "content-digest")`, plus `"txn-token"` whenever
   a `Txn-Token` header is present, with `created` within `maxAge` (and optional
   `nonce` checked against replay cache).
3. **Key binding:** When `Txn-Token` carries `cnf.jkt` (RFC 7800 JWK
   thumbprint), the signing key resolved by `keyid` from `jwksUri` must match
   `cnf.jkt`, proving proof-of-possession by the workload holding the run
   token.
4. **Gate and reasons:** `GateHTTPSig = "http_signature"` with reason classes
   `digest_missing`, `digest_mismatch`, `signature_missing`,
   `signature_invalid`, and `signature_expired`.
5. **Header stripping and shared budgets:** On `ALLOW`, `ext_authz` charges the
   shared `run_id` / workload budget and strips `Txn-Token`, `Signature`, and
   `Signature-Input` unless the verified Service is in `forwardTo`. Upstream
   credentials stay in `aigw`'s `BackendSecurityPolicy` (local Ollama needs
   none; EKS uses IRSA/Pod Identity for Bedrock or K8s Secrets for hosted APIs).

---

### 3. Signed inference intent (`pkg/intent`, `pkg/extproc`, and `pkg/proxy`)

`ext_authz` never sees upstream responses. Minting a cryptographic receipt over
what the model actually proposed runs either in Envoy's `ExternalProcessor`
(`envoy.service.ext_proc.v3`, via `cmd/nullfield-extproc` on Envoy AI Gateway,
Istio ambient waypoints, or bare Envoy) or directly inside the standalone
`nullfield` HTTP reverse proxy (`cmd/nullfield` with
`NULLFIELD_INTENT_SIGNER_ENABLED=true`, requiring no Envoy and no service mesh).

#### `Txn-Intent` JWS token

When an inference response contains one or more tool invocations (`tool_calls`
in OpenAI format or `tool_use` blocks in Anthropic format), `pkg/extproc` signs
a compact JWS (`EdDSA` or `ES256`, key rotated or mounted from a Secret and
published via JWKS):

- Protected header: `{"typ": "txnintent+jwt", "alg": "EdDSA", "kid": "<kid>"}`
- Claims:
  - `iss`: gateway issuer URI
  - `aud`: trust domain (matching `intentToken.audience`)
  - `jti`: unique token ID (UUIDv4)
  - `iat`, `exp`: issued-at and short expiry (default `60s`)
  - `txn`: run ID from the request's verified `Txn-Token` (empty only when
    `runToken` is not used)
  - `req_wl`: caller's attested SPIFFE ID from the request
  - `model`: model identifier from the response/route
  - `intents`: array of `{"tool": "<name>", "args_sha256": "<base64url>"}`,
    where `args_sha256` is SHA-256 over the RFC 8785 JSON Canonicalization
    Scheme (JCS) representation of that tool call's parsed JSON arguments.

#### Delivery for non-streaming and SSE streaming responses

- **`stream: false`:** `ext_proc` buffers the JSON response, extracts
  `tool_calls`, mints `Txn-Intent`, and sets response header
  `Txn-Intent: <jws>`.
- **`stream: true`:** HTTP response headers flush before streamed `tool_calls`
  chunks arrive. `ext_proc` accumulates `tool_calls` deltas across SSE `data:`
  frames without delaying token streaming and injects a terminal SSE event
  before `data: [DONE]`:

  ```text
  event: nullfield.intent
  data: {"txn_intent":"<jws>"}
  ```

  When HTTP/2 trailers are negotiated, `ext_proc` also emits `txn-intent` as a
  response trailer.

#### Waypoint verification (`pkg/intent` in `nullfield-extauthz`)

`NullfieldPolicySpec` gains `intentToken` and `Rule` gains `requireIntent`:

```yaml
spec:
  intentToken:
    jwksUri: http://nullfield-extproc.envoy-ai-gateway-system.svc.cluster.local:9192/.well-known/jwks.json
    audience: cluster.local
    issuer: https://aigw.nullfield.internal
    maxLifetime: 60s
  rules:
    - id: mcp-write-requires-intent
      action: ALLOW
      requireIntent: true
      celExpression: >-
        request.transport == "A" &&
        has(request.intent) &&
        request.intent.model in ["qwen3:4b", "claude-sonnet-4-5"]
```

Verification checks:

1. `Txn-Intent` header is present when `requireIntent: true` (or when
   `intentToken.optional` is false for MCP `tools/call`).
2. Signature, `typ == "txnintent+jwt"`, `iss`, `aud`, `iat`, `exp`, and
   `exp - iat <= maxLifetime` hold.
3. `req_wl` equals the attested caller principal (or caller is a listed
   `runToken.delegates` presenter for `req_wl`).
4. When a `Txn-Token` is present on the call, `intent.txn == run.ID`.
5. `(request.tool, sha256(jcs(request.arguments)))` matches an entry in
   `intents`. For multi-tool turns where one `Txn-Intent` covers `K` tool
   calls, the verifier consumes the first unspent `(jti, index)` slot whose
   `tool` and `args_sha256` match, so even duplicate tool calls in one batch
   can execute at most the proposed number of times before `exp`.
6. Both `nullfield-extauthz` (binding `req_wl` to the attested mesh principal
   and `txn` to `Run.ID`) and standalone `cmd/nullfield` (binding `req_wl` to
   `id.Subject` and `txn` to `id.SessionID`) enforce identical `Txn-Intent`
   verification and `(jti, index)` replay protection.
7. `request.intent` (`model`, `jti`, `issuer`, `run_id`, `workload`) is exposed to CEL so rules can
   consume `stoneburner` `toolcall` divergence classifications (for example,
   `HOLD` or `DENY` high-divergence models on destructive operations).
8. `Txn-Intent` is stripped before Envoy forwards upstream unless the verified
   destination Service is in `forwardTo`.
9. Gate: `GateIntent = "intent"`, reason classes `intent_missing`,
   `intent_invalid`, `intent_replayed`, `intent_unbound`, `intent_mismatch`.

---

### 4. Contract-compiled kernel guards (`pkg/flow` -> `TracingPolicyNamespaced`)

`AgenticFlow` already compiles one workload contract into `NullfieldPolicy`,
`ToolRegistry`, `NetworkPolicy`, `AuthorizationPolicy`, `CiliumNetworkPolicy`,
and `LinkerdServer`. Step 4 adds `spec.host` and emits `cilium.io/v1alpha1`
`TracingPolicyNamespaced`:

```yaml
spec:
  host:
    enforcement: monitor   # monitor | sigkill | lsm-override
    allowedBinaries:
      - /usr/local/bin/python3
      - /usr/bin/git
    denyPaths:
      - /var/run/secrets/kubernetes.io/serviceaccount/token
      - /var/lib/teleport/bot
    denyRawEgress:
      - 169.254.169.254/32
  generatedControls:
    mode: preview          # preview | apply
    apply: [NetworkPolicy, TracingPolicyNamespaced]
```

Compilation rules:

- Scoped to `spec.selector.matchLabels` inside the `AgenticFlow`'s namespace.
- `enforcement: monitor` emits observation selectors only (feeding Step 1's
  `GetEvents` stream).
- `enforcement: sigkill` attaches `Sigkill` actions on kprobes and `process_exec`
  mismatches — portable across stock EKS AL2023, Bottlerocket, GKE COS, AKS,
  and k3s without custom boot flags.
- `enforcement: lsm-override` emits `LSM` hooks with `Override` (`-EPERM`) for
  kernels booted with `CONFIG_BPF_LSM=y`.
- Unknown `enforcement` modes, relative binary paths, or empty selectors fail
  compilation rather than emitting a broad node-wide sensor.

---

## Enterprise pathway coverage

Every target below composes over the five facts as data and edge configuration,
requiring zero provider-specific branches in `pkg/policy` or `pkg/gates`:

| Pathway                                                    | Workload & Authority                                                                                 | Posture & Intent                                                                                    | Upstream Semantics & Credentials                                                                                  |
| ---------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| **OAuth / OIDC** (Okta, ZITADEL, GitHub OIDC, EKS IRSA)    | SPIFFE + `Txn-Token` + OBO `Authorization` JWT (`requireActChain`, `audienceMustNarrow`, `maxDepth`) | Taint gate blocks tokens stolen from a compromised pod                                              | JWKS validation per issuer; tokens scoped per audience                                                            |
| **REST SaaS** (GitHub, Jira/Atlassian, Anchore, PagerDuty) | SPIFFE + `Txn-Token` (`tctx` narrows repos/projects)                                                 | `Txn-Intent` or REST call after clean posture                                                       | `operations/<provider>.yaml` maps REST paths to named actions; egress Envoy injects SaaS token and originates TLS |
| **Kubernetes API** (`kubectl`, controllers)                | SPIFFE + `Txn-Token`                                                                                 | Tetragon flags `in_init_tree == false` (`kubectl exec`) and unauthorized SA token file reads        | `operations/kubernetes.yaml` names resource verbs; routed through explicit apiserver egress proxy                 |
| **Teleport** (`tbot` Machine ID, App Access)               | `TeleportAttester` (`attester: teleport`) + `Txn-Token`                                              | Tetragon `denyPaths` guards `/var/lib/teleport/bot` identity files on disk                          | Teleport short-lived X.509 / JWT at proxy                                                                         |
| **MCP Servers** (Camazotz, DVMCP, internal/3P tools)       | SPIFFE + `Txn-Token` (`forwardTo` / `delegates` / exchange)                                          | `Txn-Intent` proves LLM origin + exact JCS args; Tetragon watches inside MCP pod for RCE/subprocess | `ToolRegistry` + `NullfieldPolicy` (bootstrapped via `mcpnuke --generate-policy`)                                 |

---

## Known ceilings and cloud deployment notes

1. **Egress TLS origination is required for SaaS operation maps.** If a pod
   completes end-to-end TLS directly to `api.github.com` or Anchore, Envoy sees
   SNI only and cannot read method, path, or body. Workloads must send plain
   HTTP (over ztunnel HBONE) to the egress gateway, which checks `nullfield`,
   injects the upstream credential, and originates external TLS.
2. **GraphQL endpoints (`POST /graphql`) are opaque to path maps.** Operation
   maps match method and URL path segments. Policy on GitHub and Atlassian
   should default-deny `/graphql` so callers use mapped REST endpoints until a
   GraphQL AST adapter is warranted.
3. **`kubernetes.default.svc` routing.** Default CNI routing to the apiserver
   ClusterIP can bypass ambient waypoints on both k3s and EKS. Mediating
   `kubectl` traffic requires routing workloads through an explicit apiserver
   egress proxy enforced by `NetworkPolicy` and Tetragon `tcp_connect` rules.
4. **Cloud substrate constraints (EKS / GKE / AKS):**
   - **EKS Fargate** cannot run Istio ambient (`ztunnel`) or eBPF (`Tetragon`);
     use EC2-backed node groups (Amazon Linux 2023 or Bottlerocket, both of
     which ship `CONFIG_DEBUG_INFO_BTF=y`).
   - **CNI chaining:** `istio-cni` chains cleanly with AWS VPC CNI on EC2 node
     groups; Tetragon runs independently as an eBPF DaemonSet and does not
     require Cilium CNI.
   - **Kernel enforcement:** Stock AL2023 nodes support kprobes and `Sigkill`
     out of the box; `enforcement: lsm-override` requires nodes where `bpf` is
     in `/sys/kernel/security/lsm`.
