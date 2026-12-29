# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

## [0.13.0] — 2026-12-29

Rebuilding the demos so they assert what they describe, then extending the
arbiter across all five runtime facts — workload identity, run tokens + RFC 9421
proof-of-possession, Cilium Tetragon kernel posture + `TracingPolicyNamespaced`
compilation, `Txn-Intent` JWS receipts over LLM tool calls, and scoped
credentials — packaged for multi-arch Kubernetes and Amazon EKS rollouts.

### Added

- **Helm `0.13.0` chart, Amazon EKS deployment profiles, architecture exhibits, and multi-arch GHCR/OCI release automation**
  (`deploy/helm/nullfield`, `deploy/manifests/tetragon.yaml`, `examples/eks`,
  `AGENTS.md`, `docs/diagrams`, `.github/workflows/release.yml`,
  `Dockerfile*`). Upgrades `deploy/helm/nullfield` from `0.6.0` to `0.13.0` with
  bundled CRDs, `extauthz`, `extproc` (enforcing a shared PKCS#8 signing key
  Secret when `replicas > 1`), `tetragon` DaemonSet, `injector`, standalone
  `Txn-Intent` proxy settings, `AgenticFlow` cryptographic binding pass-through
  (`runToken`, `httpSignature`, `intentToken`, `circuitBreaker`), and starter
  EKS profiles (`values-ambient.yaml`, `values-standalone.yaml`,
  `agentic-flow-incident-responder.yaml`, `waypoint-wiring.yaml`). Publishes
  multi-arch (`linux/amd64` and AWS Graviton `linux/arm64`) container images to
  `ghcr.io/babywyrm/nullfield*`, the OCI Helm chart to
  `oci://ghcr.io/babywyrm/charts/nullfield`, and static CLI binaries on tagged
  releases.

- **Contract-compiled Cilium Tetragon kernel guards from `AgenticFlow` `spec.host`**
  (`pkg/flow`, `pkg/crdwatcher`, `pkg/policy`, `pkg/tetragon`,
  `internal/tetragonpb`, `cmd/nullfield-compile`, `cmd/nullfield-tetragon`,
  `deploy/crds/agenticflow-crd.yaml`, `deploy/manifests/rbac.yaml`,
  `deploy/helm/nullfield/templates/rbac.yaml`). Compiles `spec.host`
  (`allowedBinaries`, `denyPaths`, `denyRawEgress`, and `enforcement`:
  `monitor`, `sigkill`, or `lsm-override`) into both a pod-PID-namespaced
  (`Pid NotIn [host_ns]`) Cilium Tetragon `TracingPolicyNamespaced` CR
  (`security_bprm_check` / `bprm_check_security`, `security_file_open` /
  `file_open`, `tcp_connect` / `socket_connect`) and pod-label-scoped
  `Transport B/C/D` CEL rules on `NullfieldPolicy` (including Kubernetes CEL
  `ext.Network()` CIDR matching). `nullfield-controller` reconciles
  `TracingPolicyNamespaced` with `metadata.resourceVersion` preservation and
  poll-churn suppression when `generatedControls.apply` includes
  `TracingPolicyNamespaced`, while `nullfield-tetragon` decodes
  `linux_binprm_arg` and `process_lsm` events, filters OCI runtime `runc`/`crun`
  `memfd` `init` trampolines without hiding workload `memfd` execs, and mirrors
  controller taint clears over `WatchTaints`. Validated end-to-end in
  [`demos/24-compiled-kernel-guards/`](demos/24-compiled-kernel-guards/)
  ([docs](docs/agentic-flows.md)).

- **Signed inference intent (`Txn-Intent` JWS + RFC 8785 JCS) across Envoy `ext_proc` and standalone HTTP proxy**
  (`pkg/intent`, `pkg/extproc`, `cmd/nullfield-extproc`, `pkg/inference`,
  `pkg/extauthz`, `pkg/proxy`, `pkg/policy`, `pkg/audit`). Mints short-lived
  `EdDSA` or `ES256` `txnintent+jwt` receipts over model-proposed tool calls
  (OpenAI chat/responses, Anthropic `tool_use`, native Ollama `/api/chat`, and
  AWS Bedrock Converse) with RFC 8785 JSON Canonicalization Scheme SHA-256
  argument digests (`args_sha256`), delivering `Txn-Intent` headers on buffered
  JSON responses and zero-lag `event: nullfield.intent` SSE events before
  `data: [DONE]` on `text/event-stream` responses while always stripping
  upstream-spoofed `Txn-Intent` headers. `nullfield-extauthz` and standalone
  `cmd/nullfield` verify `Txn-Intent` via JWKS (`GateIntent`: `intent_missing`,
  `intent_invalid`, `intent_unbound`, `intent_mismatch`, `intent_replayed`),
  enforce single-use `(jti, slot)` replay bounds across multi-tool batches,
  expose `request.intent` (`jti`, `issuer`, `model`, `run_id`, `workload`) to
  CEL, strip `Txn-Intent` upstream, and export `nullfield_intent_receipts_total`
  on `:9194/metrics` (`nullfield-extproc`) and `:9091/metrics` (`nullfield`).
  Validated end-to-end in [`demos/23-signed-intent/`](demos/23-signed-intent/)
  ([docs](docs/signed-intent.md)).

- **Gateway-agnostic signed inference (`Transport E`) and unified arbiter/Tetragon metrics**
  (`pkg/inference`, `pkg/httpsig`, `pkg/identity`, `pkg/extauthz`, `pkg/proxy`,
  `pkg/audit`). Parses OpenAI (`/v1/chat/completions`, `/v1/responses`,
  `/v1/completions`, Azure deployments), Anthropic (`/v1/messages`), native
  Ollama (`/api/chat`, `/api/generate`), and AWS Bedrock Converse
  (`/model/{id}/converse*`) payloads into `Transport: "E"` CEL arguments
  (`model`, `stream`, `tool_names`, `max_tokens`), and verifies RFC 9530
  `Content-Digest` plus RFC 9421 `Signature` (`ed25519`, `ecdsa-p256-sha256`)
  with RFC 7800 `Txn-Token` `cnf.jkt` proof-of-possession key binding, bounded
  nonce replay protection, and upstream header stripping. Works identically on
  Istio ambient waypoints, Envoy AI Gateway, bare Envoy (`nullfield-extauthz`),
  and standalone `nullfield` HTTP reverse proxies with no Envoy or service mesh,
  sharing `perSession` run budgets across `Transport E` LLM completions and
  `Transport A` MCP `tools/call`. Exposes `nullfield_arbiter_decisions_total`
  and readiness-synced `/metrics` (`:9192/metrics` on `nullfield-extauthz` and
  `nullfield-tetragon`, `:9091/metrics` on `nullfield` and
  `nullfield-controller`) alongside Cilium Tetragon (`:2112/metrics`).
  Validated end-to-end in [`demos/22-signed-inference/`](demos/22-signed-inference/)
  ([docs](docs/signed-inference.md)).

- **Continuous host posture via Cilium Tetragon** (`pkg/posture`,
  `pkg/tetragon`, `internal/tetragonpb`, `cmd/nullfield-tetragon`). Pod-scoped
  kernel `PROCESS_EXEC` (`Transport: "D"`, including `in_init_tree` for
  `kubectl exec` detection), file kprobes (`Transport: "C"`), and socket
  kprobes (`Transport: "B"`) stream over Tetragon's node-local Unix socket
  through a zero-dependency `protowire` client, resolve `(namespace, pod, uid)`
  to an attested SPIFFE ServiceAccount (`attester: tetragon-ebpf`,
  `TeleportAttester` also added for `attester: teleport`), and evaluate against
  the existing CEL `policy.Engine`. `observe` mode logs `counterfactual: DENY`;
  `enforce` mode taints the run and workload principal (`GatePosture`,
  `reason_class: host_tainted`), emits a deduplicated `host.tainted` signal
  (`reason=HostTainted` Kubernetes Event and HMAC-signed webhook), and syncs
  across multi-node clusters (EKS, GKE, AKS, k3s) via `nullfield-controller`
  `PostureSync` (`ReportTaint`, `ClearTaint`, `WatchTaints`, plus
  `GET`/`DELETE /admin/posture`). `nullfield-extauthz` stays `NOT_SERVING`
  until its initial `WatchTaints` snapshot syncs and retains unexpired taints
  across controller disconnects. Validated end-to-end in
  [`demos/21-tetragon-posture/`](demos/21-tetragon-posture/) ([docs](docs/posture.md)).

- **Run tokens across MCP servers you own** (`runToken.forwardTo`,
  `runToken.delegates`). By default `ext_authz` strips `Txn-Token` on allow
  and requires `req_wl` to equal the immediate caller, which ended a run at
  the first hop. `runToken.forwardTo` lists full in-cluster Service names
  (`<name>.<ns>.svc.<domain>`) that keep `Txn-Token` when the destination VIP
  reverse-resolves to them; every other Service and every unverified
  destination (such as a `ServiceEntry` VIP) still strips it. For the second
  hop, deployments choose between policy delegation (`runToken.delegates`,
  exposing `request.run.presenter` to CEL and `run_workload` in audit/OTLP
  when a listed server presents an agent's token) and controller token
  exchange (the server trades the forwarded token for one bound to itself
  with the same `txn`). Both patterns share the run's `perSession` budget and
  per-run circuit breaker across hops.

### Security

- **ext_authz in enforce mode refuses `SCOPE` and response inspection**
  rather than passing calls through unmodified. Envoy's `ext_authz` filter
  sees requests only and cannot mutate bodies, so a `SCOPE` or
  `inspection.enabled` rule in `enforce` mode previously returned OK and
  forwarded the unstripped request and unredacted response. `nullfield-extauthz`
  now refuses to load such a policy in `enforce` mode (and `Server.Check`
  refuses a scoped decision as `gate: scope`, `reasonClass: scope_unsupported`
  as defence in depth). `observe` mode continues to load them and record
  `counterfactual: SCOPE`.

- **ext_authz checks Host against where the call is routed** (CWE-290).
  An Istio waypoint routes on the destination address and matches every
  Host (`domains: ["*"]`), but the target nullfield decided on was the
  Host header, which the caller writes. A workload could send a call to one
  Service under another's rules: on brainbox, `Host: mcp-echo` sent to
  `run-controller` was allowed by mcp-echo's operation-map rule and
  delivered to run-controller. Rules on `target`, operation maps, and
  anything later keyed on the destination were affected. ext_authz now
  reverse-resolves the destination address in cluster DNS and refuses a
  Host that names a different Service (`gate: target`,
  `reasonClass: target_mismatch`). A destination that does not resolve to
  a Service (a ServiceEntry VIP, a pod IP behind a sidecar) stays
  unverified, as before. A bracketed IPv6 Host (`[fd00::10]`) matches its
  own address. Demo 18 asserts it.

- **The controller verifies the API server** (CWE-295). Its CRD watcher
  connected with certificate verification off, so anything able to
  intercept its traffic could feed it policies or read the ConfigMaps it
  writes. It now verifies against the service account CA, and re-reads the
  projected token on every request instead of once at start. The Kubernetes
  client is one small package (`pkg/kube`), shared with signals. The unused
  Kubernetes secret provider in `pkg/credentials`, which had no callers and
  never loaded the CA, is removed.

- **Eight reachable dependency vulnerabilities patched.** `govulncheck`
  found eight advisories whose vulnerable functions are reachable from
  nullfield's own code — not merely present in the module graph. Seven are
  HTTP/2 server-side denial of service in `golang.org/x/net` and
  `google.golang.org/grpc`. Those land on the surface nullfield exposes by
  design: the proxy listener and the ext_authz gRPC server both sit in the
  request path, so a client able to open a connection could exhaust the
  process. In a mesh deployment that is an availability failure rather than a
  policy bypass — Istio's `envoyExtAuthzGrpc` defaults `failOpen` to false, so
  an authorizer that stops answering denies requests instead of admitting
  them — but an authorizer that can be taken down is still an outage of
  everything behind it.

  `golang.org/x/net` v0.60.0 is the lowest version carrying the fix and it
  declares `go 1.26.0`, so there is no patch-only path: the toolchain floor
  moves to 1.26 for the `go` directive, the builder images, and the CI matrix.

  CI now runs `govulncheck`, which is the control that would have caught all
  eight. It reports reachability rather than mere presence, and that is the
  distinction that separates an urgent finding from noise.

- **ext_authz `failOpen` and `timeout` are now set explicitly.** Both were
  inherited from Istio, and the pair ages badly. `failOpen: false` is already
  the default, so writing it down changes nothing today; it is there because it
  is the field someone flips while debugging a deny, and an explicit `false`
  makes that visible in review instead of invisible in a default.

  `timeout` is the real fix: it defaults to **600 seconds**. A policy decision
  is a local computation over a request Envoy has already parsed, so 1s is
  generous and anything slower is a fault rather than slowness. Left at the
  default, a wedged arbiter holds every request for ten minutes before failing
  closed — which presents as a mesh-wide hang and sends you debugging the
  network instead of the authorizer. Changed in all four places that define a
  provider, including the failure hint that tells an operator what to add by
  hand; a hint that disagrees with the script it substitutes for is worse than
  no hint.

- **ext_authz now runs the registry, budget and velocity gates**
  (`pkg/gates`). It evaluated policy alone, so a budgeted rule on the mesh
  path was unlimited and a tool the proxy refused as unregistered reached the
  rules. The proxy, the gateway and ext_authz now call one implementation of
  the gate sequence, so the same policy means the same thing whichever door a
  call used. On the mesh, budgets and velocity charge the attested workload
  principal. The registry applies to MCP calls only, and only when
  `NULLFIELD_REGISTRY_PATH` is set explicitly; a set path that cannot be read
  stops the arbiter from starting. The circuit breaker stays proxy-only, since
  it is keyed on an MCP session the mesh does not carry.

- **`maxCallsPerMinute` is now enforced** (gate `rate`). It was accepted on
  rules and registry entries, documented, and counted nowhere. It is a
  sliding one-minute window per subject, checked across every limit that
  applies before any is charged, so a refused call spends nothing. A call
  with no subject is refused rather than counted under a shared key.

- **Signals from the proxy.** The proxy and gateway take the same signed
  webhook (`NULLFIELD_SIGNAL_WEBHOOK_URL`). A session's trip is now one
  `circuit.tripped` event; later refusals in that session are `tool.denied`
  with `gate: circuit`. `nullfield_circuit_trips_total` therefore counts
  tripped sessions, not refused calls; the shipped alert (`increase > 0`)
  is unaffected. The proxy refuses `NULLFIELD_SIGNAL_KUBE_EVENTS`: a
  sidecar shares the agent's ServiceAccount, so the agent could forge
  Events. Demo 20 (tier 1).

- **Signals** (ext_authz). A run that trips its circuit breaker emits one
  `circuit.tripped` event, however many calls it then makes, carrying the run
  and its workload. `NULLFIELD_SIGNAL_KUBE_EVENTS=true` records it as a
  Kubernetes Event on the run's ServiceAccount, annotated with the run ID;
  `NULLFIELD_SIGNAL_WEBHOOK_URL` posts it signed with HMAC-SHA256 over
  timestamp and body, with retries. `NULLFIELD_SIGNAL_EVENTS` selects other
  types. Delivery is asynchronous; a channel that cannot be built refuses to
  start. `circuitBreaker.onTrip` stays DENY: ending the pod is the
  controller's job, so nullfield needs no pod permissions. See
  `docs/signals.md` and demo 19.

- **OTLP from ext_authz.** `NULLFIELD_AUDIT_ENDPOINT` now exports from the
  decision service too, and spans carry `run_id`, `action`,
  `workload_principal`, `attester`, `assurance`, `transport` and
  `counterfactual`.

- **Operation maps** (`NULLFIELD_OPERATIONS_DIR`, ext_authz). One YAML file
  per target names each `METHOD /path` (`repos.delete`) and its path
  parameters, exposed to CEL as `request.action` and `request.params` and
  audited as `action`. On a mapped target, an ambiguous path (trailing
  slash, dot segment, encoded slash) is refused, so a rule on a name cannot
  be dodged by another spelling. See `docs/operation-maps.md`.

- **Circuit breaker per run on the mesh.** With `runToken` set and
  `circuitBreaker` limits declared, ext_authz trips a breaker per run ID, so
  one runaway run stops without touching others on the same pod. It does not
  fall back to the environment default (5m per session), which would end
  every long run.

- **Run tokens on the mesh** (`spec.runToken`, ext_authz). Attestation
  says which pod is calling; every run of a flow shares that service
  account, so nothing could tell runs apart or know whom one acted for.
  The controller that launches a run now signs an IETF Transaction Token
  (`Txn-Token` header, `typ: txntoken+jwt`), and ext_authz verifies it and
  binds it to the caller: `req_wl` must equal the attested principal, so a
  token copied out of its pod fails everywhere else. The run ID (`txn`)
  keys per-session budgets and is recorded as `run_id`; `sub` becomes the
  identity; `tctx` reaches CEL as `request.run.context`, so a controller can
  narrow one run below what policy allows and never above it. A call with
  no token is refused unless `optional: true`; a bad token is always
  refused. The token is stripped before Envoy forwards the request. Bound
  calls report assurance `MEDIUM`. The proxy and gateway refuse a policy
  that sets `runToken`, since they have no attested workload to bind it
  to. The CRD schema gains `runToken`; without it the API server would
  have pruned the block silently. Reference in `docs/identity-policy.md`.

  Demo 17 proves it through a real waypoint: a stand-in controller (an RSA
  key, a JWKS on nginx, `openssl dgst -sign`) mints tokens, one run is held
  to one repo, a token minted for another pod and an access token posing as
  a run token are both refused, and the upstream never sees `Txn-Token`.
  The echo server now logs whether `Txn-Token` arrived, never its value.

- **`celExpression` is evaluated.** A rule can now match on any part of the
  normalized request (target, operation, arguments, identity, claims)
  without a new Go field per scenario. It is an extra match condition beside
  `mcpMethod`, `toolNames` and `when`. An expression that fails to compile
  refuses the policy at load; one that errors at runtime refuses the call,
  because skipping a DENY on a missing key would hand the call to a looser
  rule. Evaluation is cost-limited. Adds `cel.dev/cel-go`. Reference in
  `docs/diagrams/policy-eval.md`.

- **`examples/policy.yaml` allowed everything on the mesh.** Its OUTBOUND
  rules matched on `direction` and `destination`, which nothing evaluates, so
  under ext_authz they matched every request. Removed.

- **Identity validation is enforced.** `requireExpiry` and `maxLifetime` were
  parsed and ignored, so a token with no `exp` was accepted forever.
  `requireAudience` on a provider that lists no audiences now refuses to
  load instead of checking nothing.

- **A policy that asks for something nullfield does not do refuses to load.**
  Unknown keys are errors (a misspelled `requireIdentiy` used to drop the
  guard silently), and so are fields that parse but are not enforced:
  `direction`, `destination`, `injectCredential`,
  `paramRules`, `hold.notify`, `integrity.chainValidation`,
  `anomaly.sequences`, `onExhausted` other than `DENY`, and `onTrip` other
  than `DENY`/`REJECT`. `onTrip: KILL_POD` never killed anything. The CRD
  controller applies the same check and keeps the current ConfigMap rather
  than publish a policy its sidecars would refuse.

  **Migration:** a refused policy falls back to deny-all at startup and is
  ignored on hot reload. Before upgrading, run your policies through this
  build. Replace `onTrip: KILL_POD` with `DENY`; delete `chainValidation`
  blocks (use per-rule identity and delegation guards). The shipped
  policies are already changed.

- **A budget that cannot be charged now refuses the call.** Omitting
  `Mcp-Session-Id` skipped a `perSession` budget entirely, and a `perIdentity`
  budget with no subject was skipped the same way, so a caller could opt out
  of a limit by leaving out what it was keyed on. Such a call now gets
  `-32000` with reason class `budget_unattributable`. It is not a rate limit,
  because waiting does not help. On the mesh path, where there is never a
  session, a `perSession` budget therefore refuses every call: give mesh
  rules `perIdentity` budgets. Controller mode is unaffected, because the
  sidecar does not charge budgets there.

### Fixed

- **`NULLFIELD_JWKS_URL` validated nothing** (`pkg/identity/select.go`) —
  setting it selected `HeaderVerifier`, which never fetches the JWKS, never
  checks a signature, expiry, or issuer, and takes the raw bearer token as the
  subject. An operator setting a variable named `JWKS_URL` would reasonably
  believe they had turned on JWKS validation; they had turned on trusting
  whatever the caller claims. Real validation was only ever reachable through
  `spec.identity.providers`.

  It now builds a real `JWKSVerifier` from `NULLFIELD_JWKS_ISSUER` and the
  optional `NULLFIELD_JWKS_AUDIENCE`. An issuer is mandatory — the verifier
  matches on `iss` and a URL alone cannot validate anything — so a URL without
  one is a startup failure rather than a silent downgrade to trust. Asking for
  validation and header-trust together is likewise refused rather than resolved
  by precedence. Both exit non-zero so Kubernetes surfaces the misconfiguration
  instead of scheduling a pod that mediates nothing.

  The unverified path remains for local work but must be requested by a name
  that says what it does, `NULLFIELD_TRUST_HEADER_IDENTITY`, and warns when on.
  nullfield now logs which of the three identity paths it took at startup;
  "am I actually validating anything" was previously unanswerable from the
  outside.

  **Breaking** for any deployment setting `NULLFIELD_JWKS_URL` without an
  issuer. Those deployments were not validating tokens, so the failure is the
  point.

- **A policy's `circuitBreaker` block was ignored** (`pkg/circuit/limits.go`) —
  it parsed, and then the breaker was built from `NULLFIELD_CIRCUIT_MAX_CALLS`
  and `NULLFIELD_CIRCUIT_MAX_DURATION` regardless. A policy that set a tighter
  limit than the environment silently got the looser one. Policy now wins where
  it declares a limit and the environment remains the fallback where it does
  not, since most policies omit the block and every deployment sets the
  variables. Non-positive values are treated as unspecified. The resolved
  limits and their source are logged at startup.

- **Rewritten request bodies broke the upstream call** (`pkg/proxy`) — SCOPE
  rules that strip or inject arguments changed the body without updating
  `Content-Length`, and Go's reverse proxy would not send the result. Fixed in
  both the handler and the gateway with a helper that keeps body and length
  metadata consistent; covered by a regression test.

- **Same-length policy edits were dropped** (`pkg/crdwatcher`) — the
  active-target bridge compared a signature built from the serialized length
  plus the first 64 bytes, which are the `apiVersion`/`kind`/`metadata` header
  and never vary. Any edit preserving the document's length was silently
  ignored: `kubectl apply` reported success and the sidecar kept the old
  policy. It now hashes the whole document.

- **Container health checks never worked** (`internal/healthprobe`) — every
  Compose health check shelled out to `wget`, which is not in a distroless
  image, so services reported unhealthy indefinitely and `--wait` was useless.
  `nullfield` and `nullfield-controller` take a `-healthcheck` flag that probes
  in-process.

### Added

- **A demo contract and a runner** (`demos/run.sh`) — every demo declares its
  tier and requirements in its own script header, and the runner discovers
  them, audits the headers, runs a tier, records verified runs, and generates
  the index. Tier 1 needs Docker Compose, tier 2 a Kubernetes cluster, tier 3 a
  mesh. Tested against a synthetic demo tree so the runner is not validated by
  the demos it runs.

- **CI gates tier 1** — nine self-asserting demos on every push, plus a check
  that `demos/README.md` matches the script headers. A green build is now
  evidence the documented outcomes are the observed ones.

- **Automated dependency updates** (`.github/dependabot.yml`) — weekly PRs for
  Go modules, Docker base images, and GitHub Actions. The otel packages and the
  grpc/protobuf/genproto set are each grouped into a single PR because they are
  released against one another; a PR bumping one member alone does not compile,
  which reads as a broken dependency rather than an incomplete update.

  Dependabot rather than Renovate: native to GitHub, no app to install, and it
  covers every ecosystem this repo has. Renovate remains the better tool for
  digest-pinning base images and is the upgrade path if that becomes a
  requirement.

### Changed

- **Nine demos rebuilt to assert their own behaviour.** 06, 07, and 08 passed
  `-v` to `docker compose up`, where it means *verbose* rather than a volume
  mount, so HOLD, BUDGET, and SCOPE had each been running against the default
  policy rather than their own. 01 covers gate ordering, 02 proves tokens are
  verified rather than merely present, 03 covers session binding, replay, and
  velocity, 12 covers response inspection, and 10 times the CRD-to-sidecar
  chain on a real cluster.

- **Demos state what does not work.** Where a feature is absent, the script
  asserts its absence and fails when it lands, so the demo cannot quietly
  overstate things. Controller mode registers inventory and streams decisions
  but centralized holds and shared budgets are not wired, so a HOLD rule denies
  immediately; `circuitBreaker.onTrip` is parsed and never read; response
  inspection cannot select detection categories per rule; and replay detection
  skips any token without a `jti`, which means an IdP that does not mint them
  disables the feature with no error anywhere.

- **Demos 04, 05, and 11 retired**, now covered by the quickstart and the
  implementation guide.

- **Tiers 2 and 3 verified on a real cluster** — demos 10, 14, 15, and 16 all
  pass against k3s v1.35.5 with Istio 1.30.1 in ambient mode, recorded in
  `demos/VERIFIED.md`. Doing so found two more demos that had never actually
  worked:

  Demo 14 applied an AgenticFlow and waited for the ConfigMap a controller
  compiles it into, without deploying a controller. It could only have passed
  against a cluster that happened to have one left over from something else.

  Demo 16 flipped to enforce mode with `kubectl set env`, which writes an
  inline container env that outranks the ConfigMap and is not removed by a
  later `apply`. It was green exactly once per namespace; every rerun started
  in enforce and failed the observe assertion with a 403 that looked like a
  product regression. It also never built the image it deployed, so on a
  single-node cluster it tested whichever build was imported last — a binary
  from a different week, when this was checked.

  Demo 16 also waited out the config push with a fixed `sleep 10` where a
  readiness check belonged. The waypoint's `Programmed` condition cannot stand
  in for one: it is already true for a waypoint programmed before the policy
  existed, so waiting on it returns immediately and proves nothing about
  whether the `AuthorizationPolicy` is in the filter chain. Ten seconds held
  only while the provider was registered once, because a cold deploy pushes
  config sooner than an istiod that has just restarted — and changing the
  provider is what started restarting it. It now polls for the arbiter
  recording a decision, which cannot happen until the chain is live. The race
  previously surfaced as "no decision recorded" and read like a product bug
  rather than a demo that asked too early.

### Documentation

- **Design: demo harness and walkthroughs** (`docs/specs/2026-07-27-demo-harness-and-walkthroughs.md`)
  — sixteen demos ship, four of them assert anything, and several cannot work
  as written: 06, 07, and 08 pass `-v` to `docker compose up`, where it means
  *verbose* rather than a volume mount, so HOLD, BUDGET, and SCOPE each run
  against the default policy instead of their own. The spec defines a demo
  contract with infrastructure tiers, a runner that discovers demos from their
  own headers and generates the index, and three new flows with no coverage
  today: OBO delegation, credential brokering, and confused deputy. No code
  yet.

## [0.12.0] — 2026-07-27

The first tagged release. Everything below from 0.1.0 onward is documented but
was never tagged, so this is the repository's first entry in `git tag` and the
first build whose version string is something other than a commit SHA.

It covers three roadmap milestones that accumulated without a release: v0.10
(AgenticFlow authoring and CRD reconciliation), v0.11 (proxy mode re-verified
against a live cluster as a regression baseline), and v0.12 (the mesh-native
arbiter — nullfield as an Envoy `ext_authz` decision service with identity
attested by the mesh).

### Added

- **`ext_authz` decision service** (`pkg/extauthz`, `cmd/nullfield-extauthz`) — nullfield answers Envoy external authorization checks, a second inbound adapter onto the same decision core the HTTP proxy uses. Deployed and exercised against real waypoint traffic on a k3s + Istio 1.30.1 ambient cluster.

  Only enforce mode can deny; observe and no-op return OK unconditionally, and an unrecognised mode falls back to observe with a warning rather than failing to start, so a typo cannot begin refusing production traffic. Policy outcomes return a `CheckResponse` rather than a gRPC error, because an error makes Envoy apply its own failure-mode default and takes the decision out of nullfield's hands.

  MCP is detected by parsing the request body rather than by URL, since JSON-RPC is not distinguishable by path; anything else classifies as transport B with an operation of method plus path, which is what makes non-MCP traffic expressible in policy at all. The body is read from `raw_body` when `body` is empty, because Envoy populates the former under `pack_as_bytes` — reading only `body` would make every `tools/call` under that configuration parse as ordinary wire traffic, a silent total loss of MCP coverage rather than a visible failure.

  Assurance tops out at `ATTESTED`. `STRONG` and `MEDIUM` both presume a grant bound to the workload, so claiming either now would assert a binding that does not exist.

- **Workload attestation** (`pkg/identity`) — `WorkloadAttester` derives workload identity from transport evidence rather than a self-asserted claim, with the provenance record naming which attester answered. An interface from the first commit rather than a later refactor, because EKS brings IRSA and Pod Identity as independent attesters and, where two agree, the corroboration is worth more than either alone. `Attestation` is deliberately not an `Identity`: one answers what is running, the other whose authority is being exercised, and collapsing them is how a confused deputy happens.

- **Provenance on audit events** — `workload_principal`, `attester`, `assurance`, `transport`, and `counterfactual`, all `omitempty` so proxy-mode events serialize byte-identically and existing consumers see no new keys. The new `arbiter.decision` event type is distinct from `tool.allowed` and `tool.denied` on purpose: in observe mode the arbiter reaches a verdict without applying it, and reporting that as `tool.denied` would tell every dashboard traffic was blocked when none was.

- **Transport, target, and operation in policy requests** — the transport taxonomy previously existed only as a label on generated policy, so no rule could distinguish an MCP call from a wire API call to the same target. All additive with inert zero values.

### Fixed

- **Truncated request bodies are refused instead of authorized** — the reference `ext_authz` configuration pairs `maxRequestBytes: 8192` with `allowPartialMessage: true`, so a decision gets rendered on a body the arbiter cannot fully see. Put the dangerous arguments past the boundary and the gate approves what it never read. nullfield's provider sets `allowPartialMessage: false` and refuses before consulting the engine, trusting Envoy's own `x-envoy-auth-partial-body` header over any inference from `content-length` or the size attribute.

- **Mesh identity at ambient waypoints** (`deploy/manifests/peer-principal-envoyfilter.yaml`) — an ambient waypoint does not deliver peer identity to an external authorization service. Measured on brainbox, not inferred: ztunnel logs the caller's SPIFFE ID correctly while the `CheckRequest` arrives with an empty `source.principal`, no destination principal, and no `x-forwarded-client-cert`. Not a nullfield defect — the OPA provider in the same namespace receives the same empty source, which is why its policy reads an `x-principal` header rather than the peer certificate.

  Probing every source reachable from that filter chain located it: the waypoint terminates HBONE upstream of the listener running `ext_authz`, so there is no TLS object there at all, and Istio publishes the terminated connection's identity into Envoy **filter state** instead. That is how `AuthorizationPolicy` principals keep working at waypoints; `ext_authz` simply does not read filter state.

  A Lua filter ordered before `ext_authz` copies the filter-state principal into `x-nullfield-peer-principal`. nullfield does not trust that header: the filter strips any inbound value of the same name first, so a workload cannot assert its own identity by sending it. Because that property lives in the deployed filter rather than in cryptography, header-derived identity is a distinct `mesh-header` attester rather than a fallback inside `mesh-spiffe` — same identity, different binding, and the provenance record says which one answered.

  Rejected: resolving `source.address` through the Kubernetes API. Pod IPs are recycled and the lookup races pod churn, so a workload landing on a recently-freed address inherits another's attribution — weaker than the self-asserted claim this replaces.

- **Demo 15, proxy baseline** (`demos/15-proxy-baseline/`) — the in-path proxy in a namespace with no mesh, as the control for the mesh work. It proves nothing new by design: with two deployment shapes now sharing a decision core, the first question when the mesh path misbehaves is whether the core is broken or the integration is, and that should cost one command. The script refuses to run in a meshed namespace, since a waypoint in front of the traffic would change what is measured while every assertion still passed.

- **Demo 16, mesh-native arbiter** (`demos/16-mesh-arbiter/`) — the waypoint path end to end, in its own namespace with no other authorization provider. That isolation is what makes the central claim testable: sharing a waypoint with an enforcing provider means every request returns 403 regardless of what nullfield decided, so "observe mode does not block" cannot be distinguished from "observe blocks and something else got there first." Asserts attested SPIFFE identity for a specific service account, MCP recognised by body parse, a denied call returning 200 with a `DENY` counterfactual under observe, a truncated body refused but still attributed, and the same deployment returning 403 once flipped to enforce.

  Provider registration is opt-in via `APPLY_MESH_CONFIG=true`, because it is the only step that edits mesh-wide config and restarts istiod.

### Documentation

- **The mesh integration guide described the previous architecture.** `docs/mesh-integration.md` opened by defining nullfield as "a sidecar" complementary to meshes at the transport layer, listed four deployment profiles none of which was the one now shipping, and carried a section headed "Future: ext_authz and WASM". It now leads with the two front doors and what each can and cannot promise — attested identity and read-only operation on one side, response inspection and request modification on the other — and documents the `ext_authz` profile alongside the four silent failure modes found deploying it.

- **The audit trail was undocumented.** `docs/observability.md` gains the `arbiter.decision` event, the provenance fields (`workload_principal`, `attester`, `assurance`, `transport`, `counterfactual`), and how to read observe-mode results.

- **`docs/identity-policy.md` gains a workload attestation section.** The existing four levels all answer "whose authority is being exercised" from something the caller presents. Attestation answers "what is running" from evidence it cannot choose, which is the distinction the confused-deputy case turns on, and it was described nowhere outside the spec.

- **`docs/architecture.md` documents both front doors** and why the JSON-RPC envelope lives in `pkg/mcp` rather than in either one, and now carries an index of the diagram files — which nothing linked to before, so they were effectively unreachable.

- **Working plans are local-only** (`.gitignore`). They record lab specifics — node addresses, how to reach the test cluster, where credentials are read from — which are useful while implementing and do not belong in a public repository. Specs, guides and this changelog remain the durable record.

- **Secret scanning is configured** (`.gitleaks.toml`), with two narrow allowlists: `go build` lines for the ext_authz binary, which trip `generic-api-key` only because `extauthz` contains the substring `auth`, and SPIFFE IDs, which are workload identities rather than credentials. Scoped to matched lines rather than to paths on purpose — a `paths` entry excludes a file *before* its contents are scanned, so it would have silently hidden every future secret in that file while the report still said clean. Verified by planting a credential in a copy of the real Makefile and confirming it is still caught.

- **The flows are drawn, not only described.** `docs/diagrams/traffic-flow.md` gains the ambient profile, which was the one deployment shape missing from a file whose job is to have all of them. `docs/diagrams/policy-eval.md` gains the two entries into the chain and what each runs. A new `docs/diagrams/mesh-arbiter.md` covers the three things that took measurement to learn: where the caller's identity actually lives, how the three modes diverge, and what happens at the buffer boundary. The spec gains the funnel and the confused-deputy diagrams, having had none in 550 lines.

- **Roadmap corrected, and moved to [`ROADMAP.md`](ROADMAP.md).** v0.11 and v0.12 are complete. Recorded against v0.12: identity does not arrive as `source.principal` as the roadmap assumed, and the entry now says so rather than reading as though the plan went to plan.

- **README cut from 3,500 words to under 900.** It had accumulated into a reference manual: a roadmap and a directory tree took 41% of it, and the five actions, the policy and registry YAML, and the error codes were each duplicated from `docs/arbiter-model.md` — where the canonical copies had since drifted ahead. What a newcomer needs is a paragraph on what this is, one command that runs, the four deployment shapes, and a routed index; that is what remains. The environment variables moved to a new [`docs/configuration.md`](docs/configuration.md), which also documents the `ext_authz` binary's settings and the port map for the first time. The directory tree is gone rather than relocated: `docs/architecture.md` already carries a package table, and the tree was stale in both directions — it advertised twelve demos against sixteen on disk and listed seven of the eleven files in `docs/`.

- **The quickstart pointed at demos instead of showing anything.** Its steps read "Follow Demo 04", and three of them said "if available" about demos that have no test script and may not run. Someone evaluating nullfield had to pick a demo, run it, and infer the product from it. It is now self-contained: bring up compose, watch a call succeed, watch two different refusals, read what was recorded, and change policy on the running proxy. Every command and response in it was executed against the checked-in demo configuration rather than written from memory, which is how the wrong `reason_class` (`denied_by_rule`, actually `policy_denied`) was caught before shipping.

  It also states the dev-mode fail-open plainly rather than leaving it implicit. With no identity provider configured the noop verifier fabricates a `dev-user` for every request, so `requireIdentity: true` in the demo policy is satisfied by a caller presenting nothing at all. That is fine locally and is a gate that reviews as configured and enforces nothing in a cluster, so the production checklist now pairs "configure a JWKS provider" with "verify an unauthenticated call is actually refused" as one item.

- **`examples/tools.yaml` gains `github_delete_repo`**, registered and deliberately in no ALLOW rule. Every refusal the demo could previously produce came from the registry, so the policy engine was never observed saying no and `-32000` appeared in no example, test, or document. A known tool that nobody is authorized to call is what makes the two gates distinguishable — the registry answers whether a tool exists, policy answers whether you may call it, and telling those apart is what separates a client drifting out of sync from something probing for authority it does not have.

- **`docs/architecture.md` no longer implies the tool registry hot-reloads.** It described `pkg/registry` as "thread-safe for hot-reload", which is true about the type and misleading about the system: policy is polled every ten seconds and the registry is not watched at all, so a `tools.yaml` edit does nothing until restart. Both the asymmetry and the reason for it are now stated where each is relevant.

  Two stale claims fixed on the way. `-32007` was documented in the README but missing from the error table in `arbiter-model.md`, so the file everything now points to was the incomplete one. The `docs/plans/` scrub had left `make build` and the standalone `docker run` invocation with no home anywhere in the repository once they came out of the README; both are back, under a collapsed section, and every command in the new README was checked against the Makefile rather than copied forward.

### Fixed

- **The smoke test's last assertion had never been achievable.** It sent `GET /` and expected HTTP 200 to prove non-JSON-RPC traffic is passed through untouched. A GET carries no body, so the echo server cannot parse it as JSON-RPC and answers 400 — its own reply, which is *itself* the proof that nullfield forwarded rather than judged. The assertion was reading the upstream's opinion of an empty body and reporting it as a proxy failure, so the suite the README now points newcomers at opened with a red line for a reason unrelated to nullfield. Now asserted on the response body.

  The same suite gained the policy-denial case it never had: fourteen assertions, and until now a rule engine that denied nothing would have passed all of them, because every refusal it checked stopped at the registry.

- **Mesh config edited by string splicing could corrupt every CUSTOM policy in the mesh** — the first version of the demo's provider registration inserted YAML as formatted text, producing a list whose first item was indented and whose remaining items were not. istiod parsed `extensionProviders` as empty and logged `available providers are []`, at which point every `CUSTOM` AuthorizationPolicy mesh-wide silently converts to a deny — including ones unrelated to the demo. The patch itself succeeds, so the failure surfaces later as unexplained denials. Registration now parses and re-emits the document, verifies it round-trips before sending, and greps istiod's log afterwards rather than assuming.

### Known limits

- **`allowPartialMessage` must match the mode, or observe mode breaks traffic** — measured. With `allowPartialMessage: false`, Envoy rejects any body exceeding `maxRequestBytes` with a 413 *before* calling the check: nullfield never sees the request and cannot observe it, yet the traffic is already broken. A rollout declared read-only starts failing large requests. Observe and no-op therefore require `true`, where Envoy forwards what fit plus `x-envoy-auth-partial-body` and nullfield records a `body_truncated` counterfactual without touching the response. Enforce should use `false`, since failing closed at the proxy is stronger than denying after the fact, with the in-process guard remaining as defence in depth.

  The reference OPA provider in the test mesh runs `true` while enforcing, which is the live bypass this guard exists for: confirmed on real traffic, OPA rendered a decision having seen 8192 bytes of a 20109-byte request.

- **Deploying beside an existing provider needs a feature flag** — Istio rejects multiple `CUSTOM` authorization providers per workload unless `PILOT_ENABLE_MULTIPLE_CUSTOM_AUTHZ_PROVIDERS` is set on istiod. Without it the second policy is silently dropped and the incumbent decides alone.

- **`CUSTOM` policies must name the waypoint in `targetRefs`** — an unbound policy in ambient mode attaches to ztunnel, which is L4 only. The policy is accepted, reports healthy, and never fires.

- **Enforce mode no longer reports a counterfactual on a decision it applied.** `docs/observability.md` has always said the field is "present when the decision was **not** applied", and that one on an applied decision "would be a bug", but the emission was unconditional at both sites — the policy path and the truncated-body refusal. Caught on a live cluster: a call that genuinely received a 403 also logged `counterfactual: DENY`. The cost is interpretive rather than structural. An operator sizing up a rollout filters on this field to ask which calls a shadow deployment *would* have blocked, and enforce-mode events answering that query inflate the count with denials that already happened, implying shadowing that never occurred. Observe and no-op are unchanged. Now covered by tests for both sites and all three modes, which had only ever exercised observe.

- **`ext_authz` mode runs one gate, not nine.** `cmd/nullfield-extauthz` wires a policy engine and nothing else: no registry, integrity, circuit breaker, budget, or velocity. Identity is superseded rather than absent — attestation is a stronger claim established earlier — but the rest are genuinely not there. Registry needs wiring; the four stateful gates need per-session state this entrypoint does not keep. **Write policies for this mode assuming rules are the only gate**: an unregistered tool reaches the engine and is allowed unless a rule says otherwise, so default-deny comes from a `DENY *` fallthrough. `NULLFIELD_REGISTRY_PATH` is set in the manifests but not yet consumed, and is commented as such.

- **`deploy/manifests/extauthz.yaml` is a reference deployment, not a template.** It names a namespace and a waypoint, both of which must be changed. A `targetRefs` pointing at a waypoint that does not exist fails quietly. `demos/16-mesh-arbiter/arbiter.yaml` is a self-contained working copy.

- **The cross-compiled build path is not reproducible from a clean checkout.** `Dockerfile.prebuilt`, used to build an image from a locally cross-compiled binary on a machine with no Go toolchain, exists only on the test box. `make build-extauthz-linux` produces the binary; the Dockerfile that consumes it is not in the repository.

- **Design: mesh-native arbiter** (`docs/specs/2026-07-26-mesh-native-arbiter.md`) — nullfield becomes a policy *decision* point reached through the service mesh rather than a proxy agents must be configured to use. No code yet; the spec, roadmap, and known limits are recorded first.

  Three shifts. nullfield speaks `ext_authz` gRPC behind an Istio waypoint, so the mesh performs interception and nullfield decides — which extends coverage from MCP JSON-RPC to any HTTP-borne agentic traffic, since a CLI calling an API is just HTTP the mesh already sees. Workload identity is derived from mesh mTLS (`source.principal`) instead of the self-asserted `identity_type` claim, whose `openid`-scope fallback can classify a delegated agent as the human it acts for. And an `AgenticFlow` binding becomes required, making the contract the unit of authorization rather than the individual rule.

  The decision core needs no rewrite: `pkg/policy` already exposes a single `Evaluate(ctx, Request) Decision` interface and imports no `net/http`, as do `pkg/registry`, `pkg/budget`, and `pkg/circuit`. `ext_authz` is an adapter onto the same four calls `pkg/proxy/handler.go` already makes. Proxy and gateway modes remain the non-mesh deployment path.

  Recorded as known limits rather than future work, because they are properties of the approach: connection upgrades (`kubectl exec`, streaming MCP over SSE) are authorized once and then invisible; shared workers cap attribution, which is why decisions carry an assurance level instead of an unqualified claim; and attribution stops at the mesh boundary until credentials are brokered per principal.

  Verified against the target environment rather than assumed — Istio 1.30.1 in ambient mode with programmed waypoints, an `ext_authz` provider already serving for 35 days, and an Envoy AI Gateway fronting LLM egress. The architecture is proven there with a different decision engine plugged into it.

  Deployment targets are recorded with their asymmetries: two k3s v1.35.5 clusters on the same Istio build, one with camazotz ambient-enrolled and one without — the latter is what makes the proxy-mode regression baseline testable rather than aspirational, and it carries a live Teleport deployment so the Teleport non-goal can be verified instead of asserted. EKS should port, since the design depends on Istio capabilities rather than distribution specifics, with four caveats: Fargate cannot run ambient at all, `istio-cni` must chain with the AWS VPC CNI, apiserver mediation must be re-answered per platform, and `ghcr.io/babywyrm/nullfield` is not anonymously pullable so EKS needs a published image or a pull secret.

- **AgenticFlow least-privilege authoring layer** — new `AgenticFlow` YAML format compiles known acceptable paths into existing nullfield enforcement artifacts:
  - `cmd/nullfield-compile` emits multi-document YAML from an `AgenticFlow`
  - `pkg/flow` compiler emits `NullfieldPolicy`, `ToolRegistry`, optional `NetworkPolicy`, Istio `AuthorizationPolicy`, Cilium `CiliumNetworkPolicy`, and Linkerd `Server` / `ServerAuthorization`
  - Central `credentials:` declarations with per-tool `credentialRefs`; undeclared credential refs fail compilation
  - OAuth audience/scope metadata is preserved as rule audit labels
  - Network/mesh generation is opt-in and fail-closed: selectors, destinations, ports, methods, principals, and identities must be explicit
- **Decision context in audit events** — policy decisions now carry stable `gate`, `reason_class`, `rule_id`, `rule_index`, route/session/target context, and bounded audit labels through logs, metrics, OTLP, and controller events. Prometheus labels use low-cardinality `gate` and `reason_class` instead of raw denial reasons
- **AgenticFlow CRD reconciliation** — `deploy/crds/agenticflow-crd.yaml` and `pkg/crdwatcher` support `agenticflows.nullfield.io`; the controller compiles each flow into a managed `nullfield-flow-<name>` ConfigMap containing `compiled.yaml`, `policy.yaml`, and `tools.yaml`
- **AgenticFlow demos**:
  - Demo 13 — local compile demo proving ALLOW / SCOPE credential / HOLD / DENY / default-deny output
  - Demo 14 — Kubernetes runtime demo proving `AgenticFlow` CRD → controller compile → sidecar-mounted ConfigMap → real MCP ALLOW / DENY / registry-deny behavior

### Verified

- `go test ./...`
- `go run ./cmd/nullfield-compile examples/agentic-flow.yaml`
- NUC k3s: `bash demos/14-agentic-flow-kubernetes/test.sh camazotz` verifies live CRD reconciliation and runtime MCP enforcement through a nullfield sidecar

### Documented

- **`includeRequestBodyInCheck` truncation is a bypass, not a tuning knob.** The reference `ext_authz` configuration pairs `maxRequestBytes: 8192` with `allowPartialMessage: true`, so a body larger than the limit yields an authorization decision rendered on data the arbiter cannot see. The design spec requires `allowPartialMessage: false` so oversized bodies fail closed. This applies to any existing ext_authz deployment, independent of this work.

### Changed

- **Camazotz tool registry re-sync to 138 tools** — `integrations/camazotz/tools.yaml` and `policy.yaml` updated from 85 to 138 tools against live camazotz `tools/list` (2026-05-23). 53 new tools categorized: +21 read-only (tier 1), +22 write/action (tier 2), +10 high-risk deny (tier 3). New lab modules covered: agent HTTP bypass, chain delegation, code review, DPoP, exec gateway, LangChain tool injection, LLM chain, platform ops, pre-auth, RAG, rate limiting, schema probing, shell wrapper, and subchain spawning. All entries alpha-sorted within tiers. `sync-tools.sh` confirms 138/138 in sync

---

## [0.9.0] — 2026-05-22

### Added

- **Tool lifecycle + rug-pull detection** — `pkg/registry/lifecycle.go` implements continuous tool-set reconciliation against upstream `tools/list`. `LifecycleTracker` stores a `ComputeHash` of the registered tool set at init; `Reconcile` diffs periodically and emits a `DriftReport` when tools appear, disappear, or mutate schema post-startup. Detects MCP-T03 rug-pull attacks (tool behavior/definition changes after the session is established). 14 unit tests
- **Response inspection in handler pipeline** — inspection findings detected in upstream MCP responses (system prompt leakage, PII, sensitive patterns). Configurable per-rule via `onFinding:` with three actions: `DENY` (reject the response with `-32007`), `REDACT` (strip the finding and forward), `AUDIT` (log and forward unchanged). New `InspectionConfig` type in `api/v1alpha1/types.go`. New audit event types: `inspection.finding`, `inspection.redact`. New JSON-RPC error code `-32007` (inspection policy violation). 6 unit tests
- **Cost attribution** — `GetUsageReport` aggregates tool-call cost per identity and per session using `CostConfig` / `CostRate` definitions in policy. `GetToolCost` helper returns the cost of a single call. Reports sorted by highest cost first. 6 unit tests

- **Full camazotz tool coverage in starter bundle** — `integrations/camazotz/tools.yaml` and `policy.yaml` now register all 85 tools exposed by camazotz `tools/list` (was 57 of 85, with 28 silently default-denied). The 28 newly-tiered tools split as +11 read-only (tier 1), +8 write/action (tier 2), +9 high-risk (tier 3). High-risk additions cover bot-identity replay (`bot_identity_theft.read_tbot_secret`, `replay_identity`), cert replay (`cert_replay.replay_cert`), policy mutation (`policy_authoring.submit_policy`), SDK token-cache exposure (`sdk.get_cached_token`, `sdk.invoke_as_cached`), subprocess execution (`subprocess.invoke_worker`, Transport D), and Teleport role escalation (`teleport_role_escalation.{request_role,privileged_operation}`)
- **`integrations/camazotz/sync-tools.sh`** — portable diff-only sync script. Takes any MCP endpoint URL (Compose, K3s NodePort, EKS/GKE ingress, port-forward), fetches `tools/list`, and prints `added` / `removed` against the local registry. Exits 0 if in sync, 1 if drift. Does not auto-modify files — tier placement stays a human judgment
- **Camazotz K8s reference integration** — `brain-gateway-policed` Service exposes a nullfield-enforced entry point alongside the bypass path
  - NodePort `:30090` → sidecar listen `:9090` (policy enforcement on)
  - NodePort `:31591` → sidecar admin `:9091` (status, holds, metrics)
  - Default `:30080` remains the direct-to-`brain-gateway` bypass for comparison
  - Manifest in camazotz: `kube/brain-gateway-policed.yaml`
  - Smoke verification: `make smoke-k8s-policed` (`scripts/smoke_test.py --target k8s --require-policed`)
  - Live behavior on NUC: unauthenticated MCP requests via `:30090` return JSON-RPC `-32001 identity verification failed`; `:30080` returns 200
- **Per-rule guard primitives enforced** — `identity.requireActChain` (RFC 8693), `identity.audienceMustNarrow` (RFC 8707), and `delegation.maxDepth` are evaluated in `pkg/policy/rules.go` (`evaluateIdentityGuards`, `evaluateDelegationGuards`); failing guards short-circuit the rule and continue the match loop
- **Per-lane policy templates** — `policies/by-lane/lane-{1..5}-{name}.yaml` ship as starter `NullfieldPolicy` per agentic-identity lane; transport label `A`-`E` follows [camazotz ADR 0001](https://github.com/babywyrm/camazotz/blob/main/docs/adr/0001-five-transport-taxonomy.md)

### Documentation

- README marks the CRD bridge shipped (was "planned"), cites ADR 0001 for the five-transport taxonomy, and adds a per-lane templates table
- `docs/mesh-integration.md` adds a "K8s sidecar mode (camazotz reference)" section
- `docs/quickstart.md` references the camazotz `:30090` policed entry point as the canonical K8s sidecar smoke target
- `integrations/camazotz/README.md` refreshed to 52 lab modules / 138 tools (verified live), adds the policed `:30090` invocation, and updates the L4 delegation row to reflect `requireActChain` + `maxDepth` enforcement
- `policies/by-lane/README.md` confirms the three primitives are enforced as of 2026-05-01

---

## [0.8.0] — 2026-04-23

### Added

- **CRD controller** — NullfieldPolicy and ToolRegistry as native K8s Custom Resources
  - `deploy/crds/nullfieldpolicy-crd.yaml` — NullfieldPolicy CRD (`nfp` shortname)
  - `deploy/crds/toolregistry-crd.yaml` — ToolRegistry CRD (`nftr` shortname)
  - `pkg/crdwatcher/` — lightweight watcher, no client-go dependency
  - Polls CRDs on configurable interval (default 30s), syncs to ConfigMaps
  - ConfigMaps named `nullfield-policy-{name}` and `nullfield-registry-{name}`
  - Managed-by labels for GitOps identification
  - Opt-in via `NULLFIELD_CRD_WATCH=true` on the controller
  - `examples/crd/` — example NullfieldPolicy and ToolRegistry CRs
  - 5 unit tests (create, update, empty list, API error)

### Usage

```bash
kubectl apply -f deploy/crds/
kubectl apply -f examples/crd/policy-example.yaml
# Controller syncs to ConfigMap: nullfield-policy-camazotz-policy
```

---

## [0.7.0] — 2026-04-20

### Added

- **Credential injection** — SCOPE rules can now fetch real secrets at request time
  - Vault provider (HTTP API, K8s auth or token auth)
  - K8s Secret provider (in-cluster API, no client-go dependency)
  - Env provider (backward compatible with existing `injectArguments`)
  - MultiProvider router — `from: "vault"`, `from: "k8s"`, `from: "env"`
  - `injectCredentials` on SCOPE request config — resolve and inject as tool args
  - TTL cache (default 5 min) wraps external providers, configurable via `NULLFIELD_CREDENTIAL_CACHE_TTL`
  - Credential fetch failures fail closed (deny the request, never forward without the secret)
  - 9 unit tests (provider, cache, vault mock, multi-provider)
- **Gateway mode** — single nullfield instance proxying multiple MCP servers
  - Per-route policy engine and tool registry, shared identity verification
  - Tool routing by prefix match (`github.*`) or exact tool name list
  - Exact match takes priority over prefix match
  - `NULLFIELD_ROUTES_PATH` config, mutually exclusive with `NULLFIELD_UPSTREAM_ADDR`
  - Unmatched tools rejected with `-32003 no route for tool`
  - `docker-compose-gateway.yaml` with 2-upstream local dev example
  - Example routes config + per-route policy/registry in `examples/gateway/`
  - 5 unit tests (exact match, prefix match, priority, no match, all tools)
- **Mutating admission webhook** (`nullfield-injector`) for automatic sidecar injection
  - Annotation-driven: `nullfield.io/inject: "true"` to opt in
  - Auto-detects upstream port from first container, override with `nullfield.io/upstream-port`
  - Per-pod policy/registry via `nullfield.io/policy` and `nullfield.io/registry` annotations
  - Idempotent — skips pods with existing nullfield container or `nullfield.io/status: injected`
  - Hardened sidecar: nonroot UID 65534, read-only rootfs, all capabilities dropped
  - Zero k8s.io/api dependency — uses minimal admission review types and JSON Patch (RFC 6902)
  - TLS support for production, plaintext for dev mode
  - `Dockerfile.injector` — distroless container image
  - 9 unit tests (inject, skip, annotations, security context, idempotency)

### Verified On

- Docker Compose sidecar mode (macOS, Docker Desktop) — 11/12 smoke tests
- Docker Compose gateway mode (macOS, Docker Desktop) — 5/5 routing scenarios
- K3s v1.34.6+k3s1 (single-node, Ubuntu 24.04) — sidecar on camazotz brain-gateway, 57 tools

---

## [0.6.0] — 2026-04-19

### Added

- **Controller pod** — standalone control plane for stateful coordination
  - Centralized holds — all sidecars delegate HOLD decisions to the controller via gRPC
  - Shared budget state — per-identity/session counters are centralized (no N× budget with N replicas)
  - Webhook/Slack alerting — controller dispatches alerts with dedup and rate limiting
  - Admin dashboard — unified /admin API (holds, budgets, events, targets)
  - Sidecar registration — sidecars announce to controller on startup
  - Backward compatible — controller is opt-in via `NULLFIELD_CONTROLLER_ADDR`
- **Universal Helm chart** — target-agnostic distribution
  - `targets[]` list with per-target ConfigMaps for policy and registry
  - `files/` directory for bundled per-target policy/registry YAML
  - ServiceMonitor, PrometheusRule, Grafana dashboard as chart templates
  - Controller Deployment/Service/ConfigMap when `controller.enabled`
- **gRPC proto** — NullfieldController service: CheckBudget, CreateHold, ReportEvent, RegisterSidecar
- **Demos 04-09** — sidecar compose, sidecar kubernetes, hold action, budget action, scope action, controller mode
- **Quickstart guide** — `docs/quickstart.md`
- 24 new tests

---

## [0.5.0] — 2026-04-18

### Added

- **OTLP trace export** — OpenTelemetry spans for every decision (opt-in via `NULLFIELD_AUDIT_ENDPOINT`)
- **Tool-chain sequence detection** — configurable suspicious call patterns per session (8 tests)
- **Claims drift detection** — detect scope/group changes mid-session (8 tests)
- **Observability stack** (`deploy/operations/`): Grafana dashboard (8 panels), ServiceMonitor, 5 Alertmanager rules

---

## [0.4.0] — 2026-04-18

### Added

- **SCOPE action** — modify tool call requests and responses in transit. Strip dangerous arguments, inject scoped credentials, redact sensitive patterns in responses. Standalone action with full audit trail of what was modified. 9 unit tests.

---

## [0.3.0] — 2026-04-18

### Added

- **HOLD action** — park tool calls for human approval
  - `pkg/hold/manager.go` — hold state machine (pending -> approved/denied/timeout)
  - `pkg/hold/admin.go` — REST API: GET /admin/holds, POST approve/deny
  - `pkg/hold/notify.go` — webhook notification on hold creation
  - Hold config in policy YAML: timeout, onTimeout, notify.webhook
  - Error code -32005 (ErrCodeHoldTimeout) for timed-out holds
  - 9 unit tests covering approve, deny, timeout, list, history, double-approve
- **BUDGET enforcement** — per-identity and per-session call/token budgets. Attach `budget:` to any ALLOW rule to enforce hourly/daily call limits and daily token limits. `onExhausted: DENY` rejects with `-32004`.
- **Arbiter model** — `docs/arbiter-model.md` defining the five nullfield actions (ALLOW, DENY, HOLD, SCOPE, BUDGET), decision chain, YAML spec, error codes

---

## [0.2.0] — 2026-04-17

### Added

- **L2: Identity-aware policy** — opt-in identity validation and conditional policy rules
  - JWT/JWKS verification with multi-provider support (RS256, ES256, key caching)
  - `when:` blocks on rules — match by identity type (human/agent/autonomous), provider, and claims
  - Session binding — detect mid-session identity swaps
  - Token replay detection — reject reused JTI claims
  - All features off by default — existing policies work unchanged
  - `docs/identity-policy.md` — four-level configuration guide
  - 15 unit tests
- **Prometheus metrics** — `/metrics` endpoint on admin port (tool call counters, deny counters, identity failures, circuit trips, anomaly alerts)
- **Velocity detection** — per-identity tool call rate tracking with configurable threshold and alertAction
- **Demos** — `demos/` directory with runnable walkthroughs (basic filtering, JWT identity tracking, anomaly detection)
- **Observability guide** — `docs/observability.md`
- **Repo restructure** — `integrations/`, `meshes/`, `docs/` as top-level concerns
- **Camazotz integration** — 57 tools registered, three-tier policy, 15-point integration test
- **Architecture docs** — `docs/architecture.md` (request lifecycle, decision chain, package map, L1-L4 security model)
- **Diagrams** — `docs/diagrams/traffic-flow.md` and `docs/diagrams/policy-eval.md`
- **Service mesh overlays** — Istio, Linkerd, Cilium in `meshes/`
- **Mesh integration guide** — `docs/mesh-integration.md`
- **Helm mesh support** — `mesh.provider` value
- **Kustomize base** — `deploy/manifests/kustomization.yaml`

---

## [0.1.0] — 2026-04-17

Initial release. MCP/agentic traffic sidecar proxy with default-deny posture.

### Added

- **MCP JSON-RPC proxy** — intercepts `tools/call`, `tools/list`, `resources/read`, `initialize`, `ping` and all other MCP methods
- **Tool registry** — file-backed allowlist loaded from YAML at startup
- **Policy engine** — first-match rule evaluation (ALLOW/DENY) per tool name, per MCP method
- **Identity verification** — extracts Bearer token from configurable header. Noop verifier for dev mode.
- **Circuit breaker** — per-session tool call count and duration limits
- **Structured audit logging** — every proxied action emits a JSON audit event
- **Admin endpoints** — `/healthz` and `/readyz` on a separate port
- **Docker Compose** — local dev environment with nullfield proxy + echo MCP server
- **K8s manifests** — namespace, deployment (sidecar pattern), service, RBAC, ConfigMaps
- **Helm chart** — sidecar template helper, ConfigMap template, values file
- **Smoke tests** — 12-point test script
- **Echo MCP server** — test fixture for local and CI testing
- **Implementation guide** — cluster adoption guide

### Security

- Distroless container image (`gcr.io/distroless/static-debian12:nonroot`)
- Runs as UID 65534 (nonroot), read-only root filesystem, all capabilities dropped
- Default-deny posture — no rules loaded means all `tools/call` requests are rejected
- 1 MiB request body cap to prevent payload abuse

### Verified On

- Docker Compose (macOS, Docker Desktop)
- K3s v1.34.5 (single-node, Ubuntu 24.04)
