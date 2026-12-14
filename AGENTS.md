# AGENTS.md — nullfield Architecture & Development Guide

`nullfield` is a Go arbiter for MCP (`tools/call`), LLM inference, REST/egress
APIs, and pod-level kernel posture. Model behavior stays non-deterministic;
`nullfield` constrains executable authority across five runtime facts:
**Workload**, **Authority + PoP**, **Posture**, **Intent**, and **Credential**.

## Start Here (Visual Architecture Exhibits)

Read these exhibits first before modifying gates, adapters, or CRDs:

- [`docs/diagrams/end-to-end-ensemble.md`](docs/diagrams/end-to-end-ensemble.md) — **Primary architecture exhibit**: 5-fact ensemble, full run sequence (LLM -> `Txn-Intent` -> Tetragon kernel window -> MCP), token/PoP cryptographic bindings, and multi-node `PostureSync` + `TracingPolicyNamespaced` loop.
- [`docs/diagrams/policy-eval.md`](docs/diagrams/policy-eval.md) — Gate evaluation order (`Proxy` vs `ext_authz`), CEL `request.*` fields (`Transports A–E`), and audit reason classes.
- [`docs/diagrams/traffic-flow.md`](docs/diagrams/traffic-flow.md) — Deployment shapes: local, bare K8s, standalone HTTP proxy, Istio ambient (`ext_authz` + `ext_proc`), Linkerd, and Cilium.
- [`docs/diagrams/mesh-arbiter.md`](docs/diagrams/mesh-arbiter.md) — Waypoint `io.istio.peer_principal` Lua bridge, `ext_proc` response framing, `observe` vs `enforce`, and body truncation boundaries.
- [`docs/architecture.md`](docs/architecture.md) — Package map, binaries, controller gRPC services, and failure modes.

## Binaries (`cmd/`)

- `cmd/nullfield` — HTTP reverse proxy (`:9090` traffic, `:9091` health/metrics). Mediates MCP (`Transport A`), REST (`Transport B`), and LLM inference (`Transport E`); verifies RFC 9421 PoP and `Txn-Intent` AND can mint `Txn-Intent` directly without Envoy.
- `cmd/nullfield-extauthz` — Envoy/Istio `ext_authz` gRPC server (`:9191` gRPC, `:9192` `/metrics`). Mirrors cluster taints over `PostureSync.WatchTaints` (stays `NOT_SERVING` until initial snapshot syncs).
- `cmd/nullfield-extproc` — Envoy `ext_proc` gRPC response processor (`:9193` gRPC, `:9194` health/metrics/JWKS). Strips spoofed `Txn-Intent` headers and mints `EdDSA`/`ES256` `Txn-Intent` JWS receipts over buffered JSON and SSE (`event: nullfield.intent`) LLM tool-call responses.
- `cmd/nullfield-tetragon` — Node-local DaemonSet (`:9192` health/metrics) reading Cilium Tetragon `unix:///var/run/tetragon/tetragon.sock` (`Transports B, C, D`), resolving `(namespace, pod, uid)` to SPIFFE ServiceAccount, and syncing taints with `nullfield-controller`.
- `cmd/nullfield-controller` — Cluster controller (`:9091` health/metrics, `:9092` `NullfieldController` + `PostureSync` gRPC, `:9093` `/admin/holds` + `/admin/posture`). Reconciles `AgenticFlow` into `ConfigMap/nullfield-flow-<name>` and generated controls (`NetworkPolicy`, Istio/Cilium/Linkerd authz, and Cilium Tetragon `TracingPolicyNamespaced`).
- `cmd/nullfield-compile` — Offline CLI compiler for `AgenticFlow` YAML.
- `cmd/nullfield-injector` — Kubernetes mutating admission webhook (`:8443`).

## Key Architectural Invariants

1. **Fixed core, edge adapters:** Keep provider-specific wire parsing inside edge packages (`pkg/mcp`, `pkg/operations`, `pkg/inference`, `pkg/tetragon`, `pkg/httpsig`, `pkg/intent`, `pkg/extauthz`, `pkg/extproc`, `pkg/proxy`). Never add provider-specific branches to `pkg/policy` or `pkg/gates`.
2. **Five Transports (`request.transport` in CEL):**
   - `A`: MCP JSON-RPC (`tools/call`)
   - `B`: Wire API / REST operation map / raw `tcp_connect` (`request.target_ip` + `cidr(...).containsIP(...)`)
   - `C`: File access (`security_file_open` / `file_open`)
   - `D`: Subprocess execution (`PROCESS_EXEC` / `security_bprm_check` / `bprm_check_security`)
   - `E`: LLM inference (`OpenAI`, `Anthropic`, `Ollama`, `Bedrock Converse`)
3. **Proof-of-possession & Intent security:**
   - RFC 7800 `cnf.jkt` pairs with RFC 9530 `Content-Digest` + RFC 9421 `Signature` (not RFC 9449 DPoP) so the HTTP body is cryptographically covered. Any token carrying `cnf.jkt` enforces RFC 9421 verification even if `httpSignature.required` is `false`.
   - `Txn-Intent` (`txnintent+jwt`) binds `jti` (single-use per tool slot), RFC 8785 JCS `args_sha256`, and symmetric `txn` + `req_wl`. Always strip inbound/upstream `Txn-Intent` headers at trust boundaries.
4. **Cloud & gateway portability:** Every feature must work identically across single-node `k3s` and multi-node EKS/GKE/AKS, and across Envoy AI Gateway, Istio ambient waypoints, bare Envoy, and standalone `cmd/nullfield`.
5. **Dependencies:** Prefer Go stdlib and existing modules in `go.mod`. Do not add external dependencies without explicit justification.

## Verification Commands

```bash
go test -race -count=1 ./...
go vet ./...
make build-all
./demos/run.sh --index
```

Runnable walkthroughs live in [`demos/01-*` through `demos/24-*`](demos/README.md) (Tier 1: Docker Compose, Tier 2: Kubernetes, Tier 3: Istio ambient + Cilium Tetragon + LLM inference).
