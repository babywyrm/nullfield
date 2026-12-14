# Policy Evaluation Chain

How nullfield decides whether to forward, modify, hold, or reject a request
across MCP (`Transport A`), REST/raw sockets (`Transport B`), host file/exec
events (`Transports C, D`), and LLM inference (`Transport E`).

Companions: [end-to-end-ensemble.md](end-to-end-ensemble.md),
[traffic-flow.md](traffic-flow.md), and [mesh-arbiter.md](mesh-arbiter.md).

---

## Unified Gate Sequence (Visual Overview)

```mermaid
flowchart LR
  subgraph PrePolicy["Stage 1: Attestation & Proof of Intent"]
    direction TB
    Req["Inbound Call<br/>(Proxy :9090 or ext_authz :9191)"]
    G0["0. POSTURE<br/>Tetragon run / principal clean?"]
    G1["1. IDENTITY & RUN TOKEN<br/>Bearer JWT · Txn-Token (req_wl, txn)"]
    G2["2. HTTP SIGNATURE<br/>RFC 9530 Digest + RFC 9421 == cnf.jkt"]
    G3["3. REGISTRY<br/>MCP tool registered?"]
    G4["4. INTENT<br/>Txn-Intent JWS + JCS args_sha256 + slot"]
    Req --> G0 --> G1 --> G2 --> G3 --> G4
  end

  subgraph PolicyStage["Stage 2: Bounds, Policy, Quotas & Actuation"]
    direction TB
    G5["5. CIRCUIT / INTEGRITY<br/>Run call / duration & session bounds"]
    G6["6. POLICY ENGINE (CEL)<br/>ALLOW · DENY · HOLD · SCOPE · BUDGET"]
    G7["7. RATE · BUDGET · VELOCITY<br/>Shared per-run (txn) & per-principal quotas"]
    Act["Audit + Forward<br/>(Strip internal headers · SCOPE credentials)"]
    Deny["Fail Closed on Any Gate Refusal<br/>JSON-RPC -3200x or HTTP 401 / 403 / 429"]
    G5 --> G6 --> G7 --> Act
    G6 -.->|"refusal"| Deny
  end

  PrePolicy --> PolicyStage
```

---

## Classic Proxy Gate Detail (`tools/call`)

```text
        tools/call request
                │
                ▼
┌───────────────────────────────────┐
│  GATE 1: IDENTITY                 │
│                                   │
│  Valid identity token?            │
│                                   │
│  YES ──► continue                 │
│  NO  ──► -32001 identity failed   │
└───────────────┬───────────────────┘
                │
                ▼
┌───────────────────────────────────┐
│  GATE 2: REGISTRY                 │
│                                   │
│  Tool name in approved registry?  │
│                                   │
│  YES ──► continue                 │
│  NO  ──► -32003 not registered    │
└───────────────┬───────────────────┘
                │
                ▼
┌───────────────────────────────────┐
│  GATE 3: INTEGRITY (opt-in)       │
│                                   │
│  Session binding: same identity?  │
│  Replay detection: JTI reused?    │
│  Claims drift: scopes changed?    │
│                                   │
│  PASS ──► continue                │
│  FAIL ──► -32001 integrity fail   │
└───────────────┬───────────────────┘
                │
                ▼
┌───────────────────────────────────┐
│  GATE 4: CIRCUIT BREAKER          │
│                                   │
│  Session within call count        │
│  and duration limit?              │
│                                   │
│  YES ──► continue                 │
│  NO  ──► -32002 circuit open      │
└───────────────┬───────────────────┘
                │
                ▼
┌───────────────────────────────────┐
│  GATE 5: POLICY ENGINE            │
│                                   │
│  Walk rules top-to-bottom.        │
│  First matching rule wins.        │
│                                   │
│  ALLOW  ──► continue to gate 6    │
│  DENY   ──► -32000 policy denied  │
│  HOLD   ──► park for approval     │
│    ├─ approved ──► continue       │
│    ├─ denied   ──► -32000         │
│    └─ timeout  ──► -32005         │
│  SCOPE  ──► modify, continue      │
│  BUDGET ──► continue to gate 6    │
│  NO MATCH ──► -32000 default deny │
└───────────────┬───────────────────┘
                │
                ▼
┌───────────────────────────────────┐
│  GATE 6: BUDGET CHECK             │
│                                   │
│  If rule has budget: block,       │
│  is identity/session in quota?    │
│                                   │
│  WITHIN LIMITS ──► continue       │
│  EXHAUSTED ──► -32004 rate limit  │
└───────────────┬───────────────────┘
                │
                ▼
┌───────────────────────────────────┐
│  GATE 7: VELOCITY / ANOMALY       │
│  (opt-in)                         │
│                                   │
│  Per-identity call rate within    │
│  anomaly threshold?               │
│                                   │
│  NORMAL ──► continue              │
│  SPIKE + LOG  ──► alert, continue │
│  SPIKE + DENY ──► -32004          │
└───────────────┬───────────────────┘
                │
                ▼
┌───────────────────────────────────┐
│  GATE 8: AUDIT                    │
│                                   │
│  Emit structured event:           │
│  tool.allowed or scope.modified   │
└───────────────┬───────────────────┘
                │
                ▼
┌───────────────────────────────────┐
│  GATE 9: FORWARD                  │
│                                   │
│  Proxy request to upstream.       │
│  If SCOPE response config set,    │
│  redact patterns on the way back. │
└───────────────────────────────────┘
```

---

## The Five Actions

The policy engine (gate 5) produces one of five actions:

| Action | Behavior                                                     |
| ------ | ------------------------------------------------------------ |
| ALLOW  | Forward the request immediately                              |
| DENY   | Reject with -32000                                           |
| HOLD   | Park request, notify human, wait for approval/timeout        |
| SCOPE  | Modify request args (strip/inject), redact response patterns |
| BUDGET | Allow but enforce per-identity/session call + token quotas   |

These compose. A single request may trigger multiple actions (e.g. SCOPE + BUDGET on the same rule).

---

## Rule Matching Logic

```text
For each rule in policy.rules:
    │
    ├─ Does rule.mcpMethod match the request method?
    │   NO  ──► skip this rule
    │
    ├─ Does rule.toolNames contain the tool name (or "*")?
    │   NO  ──► skip this rule
    │
    ├─ Does rule.when match the identity (type, provider, claims)?
    │   NO  ──► skip this rule
    │
    ├─ Does rule.requireIntent == true and verified Txn-Intent is nil?
    │   YES ──► DENY (gate: intent, reason_class: intent_missing)
    │
    ├─ Does rule.celExpression evaluate to true?
    │   NO    ──► skip this rule
    │   ERROR ──► DENY (expression_error), never skip
    │
    ├─ Does rule.requireIdentity == true and identity is nil?
    │   YES ──► DENY (identity required but missing)
    │
    ├─ Do per-rule identity / OBO delegation guards pass
    │   (requireActChain, maxDepth, audienceMustNarrow)?
    │   NO  ──► skip this rule (fall through to a narrower rule)
    │
    └─ MATCH FOUND
        ├─ rule.action == ALLOW  ──► forward (check budget if present)
        ├─ rule.action == DENY   ──► reject
        ├─ rule.action == HOLD   ──► park for approval
        ├─ rule.action == SCOPE  ──► modify and forward
        └─ rule.budget present   ──► check quota, then forward or reject

No rule matched? ──► DENY (default deny posture)
```

### `celExpression`

A [CEL](https://cel.dev) expression over one variable, `request`. It must
compile and return a bool, or the policy refuses to load.

| Field                              | Value                                                                                                                                                                                                                            |
| ---------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `request.method`                   | MCP method (e.g. `tools/call`) or HTTP method                                                                                                                                                                                    |
| `request.tool`                     | MCP tool name (empty on non-MCP transports)                                                                                                                                                                                      |
| `request.arguments`                | Call arguments map: MCP `arguments`, LLM metadata (`model`, `stream`, `tool_names`, `max_tokens`) on `Transport E`, or Tetragon metadata (`pod_labels`, `in_init_tree`, `argv`, `flags`, `tracing_policy`) on `Transports B/C/D` |
| `request.transport`                | `A` (MCP), `B` (wire REST API / raw `tcp_connect`), `C` (file open kprobe/LSM), `D` (subprocess `execve` / `linux_binprm`), `E` (LLM inference)                                                                                  |
| `request.target`                   | Host/path/binary acted on (verified Service host on `A/B/E`, file path on `C`, binary path on `D`, `ip:port` on `tcp_connect`)                                                                                                   |
| `request.target_ip`                | Canonical IP parsed from `request.target` (empty when non-IP); pairs with CEL `isIP(request.target_ip) && cidr("10.0.0.0/8").containsIP(request.target_ip)`                                                                      |
| `request.operation`                | `METHOD /path` on HTTP/inference, `execve` on `D`, `file.open` on `C`, `tcp.connect` on `B` kprobes                                                                                                                              |
| `request.action`, `request.params` | [Operation map](../operation-maps.md) action name and extracted path parameters                                                                                                                                                  |
| `request.identity`                 | `subject`, `issuer`, `type`, `provider`, `scopes`, `groups`, `claims`; absent when unauthenticated                                                                                                                               |
| `request.run`                      | `id` (`txn`), `workload` (`req_wl`), `presenter`, `context` (`tctx`) from a verified [run token](../identity-policy.md#run-tokens-ext_authz)                                                                                     |
| `request.intent`                   | `jti`, `issuer`, `model`, `run_id`, `workload` from a verified [`Txn-Intent` receipt](../signed-intent.md); absent without one                                                                                                   |

```yaml
- action: ALLOW
  celExpression: >-
    request.target == "api.github.com" &&
    request.operation.startsWith("GET ") &&
    has(request.identity) && "sre" in request.identity.groups
```

An expression that errors refuses the call instead of skipping the rule, so
a missing key on a DENY rule cannot fall through to a looser ALLOW. Guard
optional fields with `has()`. Evaluation is cost-limited, since arguments
are caller-supplied.

---

## Audit Events

Every gate decision emits a structured audit event:

| Gate            | Pass event                       | Fail event                                      |
| --------------- | -------------------------------- | ----------------------------------------------- |
| Identity        | (implicit — continues)           | `identity.failed`                               |
| Registry        | (implicit — continues)           | `tool.denied` (reason: "not registered")        |
| Integrity       | (implicit — continues)           | `identity.failed` (reason: integrity violation) |
| Circuit Breaker | (implicit — continues)           | `circuit.tripped`                               |
| Policy          | `tool.allowed`                   | `tool.denied` (reason: "denied by policy")      |
| Budget          | (implicit — continues)           | `tool.denied` (reason: "budget exhausted")      |
| Velocity        | `anomaly.velocity` (alert)       | `tool.denied` (reason: "velocity limit")        |
| HOLD            | `hold.created` / `hold.approved` | `tool.denied` (reason: "hold denied/timeout")   |
| SCOPE           | `scope.modified`                 | `tool.denied` (reason: "scope violation")       |

Non-`tools/call` methods emit `mcp.request` and are forwarded without gate evaluation.

---

## Two Entries, Shared Core

Both front doors share the same `pkg/gates` and `pkg/policy` engine, while
adapting how traffic enters and exits:

```text
  PROXY MODE (:9090)                      EXT_AUTHZ + EXT_PROC (:9191 / :9193)
  in the HTTP path                        beside Envoy / Istio waypoint

  HTTP request                            Envoy CheckRequest (:9191)
        │                                         │
        │                                         ▼
        │                                 ┌────────────────┐
        │                                 │  TRANSLATE     │  extract attributes
        │                                 │  ATTEST        │  SPIFFE / Teleport
        │                                 │  TRUNCATION    │  is the body whole?
        │                                 │  TARGET        │  verified Service?
        │                                 └───────┬────────┘  no ──► refuse
        ▼                                         ▼
  0. POSTURE       ◄───────────────────────────►  POSTURE      (in-memory Mirror)
  1. IDENTITY      (JWT / Txn-Token)      ─────►  RUN TOKEN    (bound to req_wl)
  2. HTTP SIG      ◄───────────────────────────►  HTTP SIG     (RFC 9421 == cnf.jkt)
  3. REGISTRY      ◄───────────────────────────►  REGISTRY     (MCP calls only)
  4. INTENT        ◄───────────────────────────►  INTENT       (Txn-Intent + JCS)
  5. INTEGRITY     (MCP session)          ─────┤  (sessionless)
  6. CIRCUIT       ◄───────────────────────────►  CIRCUIT      (per run txn)
        │                                         │
  7. POLICY        ◄───── same CEL engine ─────►  POLICY       (Transports A, B, E)
        │                 and same rules          │
  8. QUOTAS        ◄───────────────────────────►  QUOTAS       (rate/budget/velocity)
        │                                         │
        ▼                                         ▼
  9. AUDIT         tool.* / arbiter.*             AUDIT        arbiter.decision
        │                                         │            + provenance
        ▼                                         ▼            + counterfactual
 10. FORWARD       strip internal headers         OK / Denied to Envoy
        │          + SCOPE credentials            │
        ▼                                         ▼
     RESPONSE      SCOPE redaction or             ext_proc (:9193) mints
                   mint Txn-Intent                Txn-Intent (Header or SSE)
```

### Why the differences exist

| Capability                    | How `ext_authz` / `ext_proc` handles it                                                                                                                                      |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Caller identity               | Attested from the mesh (`io.istio.peer_principal` / mTLS / Teleport) instead of trusting a self-presented token alone. `Txn-Token` binds `req_wl` to that attested workload. |
| Session `Integrity`           | Proxy-only because MCP `Mcp-Session-Id` lives on stateful HTTP streams; on the mesh, per-run continuity is enforced via `Txn-Token` (`txn`) + RFC 9421 PoP + `Txn-Intent`.   |
| Request `SCOPE` / `HOLD`      | Proxy-only today (`ext_authz` decides allow/deny and strips internal headers; credential injection and interactive parking run in `cmd/nullfield`).                          |
| Response `Txn-Intent` minting | Handled inline by `cmd/nullfield` (`:9090`) or on Envoy's response path by `cmd/nullfield-extproc` (`:9193`) across buffered JSON and streaming SSE.                         |

The gates that do run differ in two ways:

- **Registry** runs only when `NULLFIELD_REGISTRY_PATH` is set, and only on calls
  that name an MCP tool. A direct API call names none, so it reaches policy.
- **Rate, budget and velocity** are charged to the attested workload principal.
  `perIdentity` refuses every call when the caller could not be attested.
- **The session is the run.** With run tokens, the token's run ID is the
  session: `perSession` budgets count per run, and the circuit breaker runs per
  run when the policy declares `circuitBreaker` limits (the environment default
  would end every run at 5m, so it is not used here). Without a run token there
  is no session, so `perSession` refuses every call and the breaker does not
  run. A limit that cannot be charged refuses the call rather than being
  skipped.

### Gate values in the audit trail

`arbiter.decision` events carry a `gate` field with one of:

```text
translate       the request could not be read whole (body_truncated) or Host mismatched target
posture         the run or workload principal is tainted by a Tetragon host violation (host_tainted)
identity        Bearer JWT or Txn-Token failed verification or req_wl binding
http_signature  RFC 9530 Content-Digest or RFC 9421 Signature / cnf.jkt PoP check failed
registry        the MCP tool is not in the ToolRegistry
intent          Txn-Intent JWS missing, invalid, unbound, JCS-mismatched, or replayed
circuit         per-run call count or duration limit tripped
policy          the CEL / rule engine decided (allowed, policy_denied, default_deny, expression_error)
budget          rate or token/call quota exhausted (perIdentity or shared perSession txn)
anomaly         call velocity exceeded a DENY threshold
```

A `velocity_limit` alert that only logs is a separate `anomaly.velocity` event.
A `gate` value the proxy can emit but this path cannot (`circuit`, `hold`,
`inspection`) is a sign the event came from the other front door.

See [mesh-arbiter.md](mesh-arbiter.md) for identity, modes, and the buffer
boundary.
