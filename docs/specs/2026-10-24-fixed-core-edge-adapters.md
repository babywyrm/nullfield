# Fixed Core, Edge Adapters — Design

**Date:** 2026-10-24
**Status:** Steps 1–6 done; upstream token deferred
**Related:**
- [`2026-07-26-mesh-native-arbiter.md`](2026-07-26-mesh-native-arbiter.md) — the three facts and authority grants this builds on

---

## Goal

One decision core that every scenario reaches through adapters. A new
scenario adds an adapter at the edge; it never adds a special case in the
middle.

```text
  normalize at the edge        decide in the middle        act at the edge
  ─────────────────────        ────────────────────        ───────────────
  MCP, HTTP API, CLI       ──►  gates + policy engine  ──►  allow, deny, hold,
  any issuer's token            same answer whichever        scope, audit,
  mesh attestation              door the call used           signal a controller
```

## Acceptance scenarios

The architecture is right when all three are configuration over the same core,
with no code specific to any one of them.

1. **Scheduled run.** A controller launches one pod per run, nobody in the loop.
   The pod reads credentials from Secrets that External Secrets Operator
   materializes, and calls MCP servers and SaaS APIs directly. Authority is the
   flow: run R of flow F at contract version V, owned by team T.
2. **Human on-behalf-of.** A person asks in chat; an agent acts for them through
   an RFC 8693 `act` chain from Okta.
3. **CI.** A GitHub Actions job presents its OIDC token and calls the same
   targets.

## Invariants

These hold in every deployment and are not configurable. Flexibility lives in
adapters; these are what keep a flexible product from being configurable into
one that mediates nothing.

- A rule that requires identity, presented with none, denies.
- A run token narrows what its contract allows. It never widens it.
- A token is bound to the workload it was issued for.
- Observe and enforce are always explicit.
- Half-configured security refuses to start.
- A dangerous mode is named for what it does.
- **A limit that cannot be charged refuses the call.** A per-identity budget
  with no subject to charge, or a per-session budget with no session, is not a
  budget.

## Gaps this closes, in order

### 1. One gate sequence for every front door

The proxy runs registry, circuit breaker, policy, budget, breaker accounting and
velocity, in that order. The gateway runs its own copy. ext_authz runs policy
only. So one policy means different things depending on how a call arrived, and
every new front door would add a third copy.

`pkg/gates` holds the sequence once. Each front door calls it and keeps only its
presentation: JSON-RPC error codes for the proxy and gateway, an Envoy response
for ext_authz.

- `Admit` runs before policy: the registry, when the call names a tool, then
  the circuit breaker.
- `Charge` runs after an allowing decision: budget, breaker accounting, then
  velocity.

On the mesh path the breaker and per-session budgets have no session to key on
until run identity lands in step 3. Per-identity budgets and velocity charge the
attested workload principal; an unattested caller has nothing to charge, and by
the invariant above a budgeted rule refuses it.

Found while doing this, recorded rather than fixed here:

- ext_authz deployments set `NULLFIELD_REGISTRY_PATH` and nothing read it.
  Fixed by this step.
- A SCOPE rule on the mesh path returns allowed and the call passes
  **unmodified**. ext_authz cannot rewrite a body, so stripping arguments or
  injecting credentials silently does not happen. Fixed: `nullfield-extauthz`
  refuses `SCOPE` and `inspection.enabled` rules in `enforce` mode at load
  and in `Server.Check` (`gate: scope`, `reason_class: scope_unsupported`),
  while keeping `observe` mode for shadow diffs.
- HOLD on the mesh path fails closed, which is correct, but cannot wait for a
  human: the provider timeout is 1s.
- Omitting `Mcp-Session-Id` skipped per-session budgets on the proxy. Fixed by
  the invariant above.

### 2. Rules over the whole normalized request

`Target` and `Operation` are populated for HTTP traffic and no rule reads them.
`celExpression` is accepted by the schema and evaluated nowhere. Wire CEL over
the normalized request, so target, operation and run-token narrowing are
expressible without a new Go field per scenario. Until then, reject policies
that set `celExpression`.

**2a (done):** auditing for the rejection found the problem was wider than
CEL. Every policy field is now either enforced or refused at load, including
by the CRD controller. Newly enforced: `maxCallsPerMinute` (rule and
registry), `requireExpiry`, `maxLifetime`. Refused: unknown keys and the
fields listed in the CHANGELOG. Still accepted but advisory: `selector`,
`audit.emitTo`, `audit.logLevel`, `inspection.detectPaths`.

**2b (done):** `celExpression` is a match predicate over `request`
(method, tool, arguments, transport, target, operation, identity). Compile
errors refuse the policy; runtime errors refuse the call. Target and
operation are populated by ext_authz only; the proxy sees MCP alone.

### 3. Identity composed from several sources

A request gets one `Identity` from one verifier. The three facts need several:
the mesh attests the workload, a run token supplies authority, an upstream
token may ride alongside. The run token is the first plugin: signed by the
launching controller, its subject bound to the attested workload, carrying the
run ID that budgets, the breaker and audit key on.

**3a design.** The run token is an IETF Transaction Token
([draft-ietf-oauth-transaction-tokens-11](https://datatracker.ietf.org/doc/draft-ietf-oauth-transaction-tokens/)),
so a controller can mint it with existing libraries and other services can
read it.

| Draft element                | nullfield use                                                     |
| ---------------------------- | ----------------------------------------------------------------- |
| `Txn-Token` header, bare JWT | where the token is read                                           |
| `typ: txntoken+jwt`          | required; an ordinary access token cannot stand in                |
| `aud` (trust domain)         | required, must equal `runToken.audience`                          |
| `exp`, `iat`                 | required; `maxLifetime` bounds the difference                     |
| `txn`                        | the run ID: per-session budgets, audit `run_id`, `request.run.id` |
| `req_wl`                     | must equal the attested workload principal: the binding           |
| `sub`                        | the principal; becomes `request.identity`                         |
| `tctx`                       | `request.run.context`; where a controller narrows one run         |

Binding is on `req_wl`, not `sub`: in an on-behalf-of run `sub` is the human,
and the pod is the workload that holds the token.

Narrowing is a policy pattern, not a mechanism. Rules grant; a CEL condition
reading `request.run.context` can only make a rule match less, so a token can
narrow what policy allows and never widen it:
`request.arguments.repo in request.run.context.repos`.

Decisions:

- **ext_authz only.** The proxy and gateway see no attested workload, so they
  could not bind the token. They refuse a policy that sets `runToken` rather
  than accept it unbound.
- **Required by default.** With `runToken` set, a call without one is refused.
  `optional: true` admits tokenless calls, which rules can tell apart with
  `has(request.run)`.
- **Stripped on allow.** ext_authz tells Envoy to remove `Txn-Token` before
  forwarding, so it never reaches a SaaS API. Propagation through MCP servers
  you own is not supported yet.
- **Rates stay per workload; per-session budgets become per run.**

**3a (done).** As designed above. Bound calls report assurance `MEDIUM`.
Demo 17 verifies it on brainbox through a real waypoint, including the
binding, narrowing by `tctx`, and the strip.
Found on the way: the CRD schema does not preserve unknown fields at `spec`,
so a new top-level block is pruned silently unless the schema names it.

**3b.** Circuit breaker keyed on run ID: done. It runs only when the policy
declares limits, since the environment default (5m) would end long runs. The
empty-session concern above was unfounded: the breaker already ignores an
empty session. Header propagation through MCP servers you own is covered by
step 6 below; an upstream token riding alongside (the third identity source)
waits for a scenario that needs it.

### 4. Integration operation maps as data

Mapping `DELETE /repos/acme/widgets` on `api.github.com` to "delete repository
`acme/widgets`" is per integration. It ships as a data file per target, not
code, so integrations are added by writing YAML.

**Done.** `pkg/operations`, loaded by ext_authz from
`NULLFIELD_OPERATIONS_DIR`; reference in
[`docs/operation-maps.md`](../operation-maps.md). Decisions:

- **A name, not a new matcher.** CEL already matches; a map only adds
  `request.action` and `request.params`, so rules stay one language.
- **Ambiguous paths are refused on mapped targets.** A trailing slash, dot
  or empty segment, or encoded slash would otherwise leave a call unnamed
  that the upstream routes to a named operation, and a DENY on the name
  would not fire. Unmapped targets are untouched: they have no names to
  dodge.
- **Segments are decoded before matching,** because the upstream acts on the
  decoded path.
- **Separate files, not a policy field.** A map describes an integration and
  is shared by every policy that calls it; a policy describes one workload.
- **First match wins.** Simple and predictable; specific paths go first.

Known ceiling: case handling of literal segments is the upstream's. Maps
are meant as an allowlist vocabulary over a default DENY. Verified
through a real waypoint by demo 18 on brainbox.

### 5. Outward events

`circuitBreaker.onTrip` is parsed and read nowhere. Decisions become events a
controller can subscribe to, so the controller that owns a run's pod can end it.

**Done.** `pkg/signals`; reference in [`docs/signals.md`](../signals.md);
verified through a real waypoint by demo 19 on brainbox. Decisions:

- **Channels are emitters.** Kubernetes Events, the webhook and OTLP are
  `audit.Emitter`s at the edge; the decision core did not change shape.
- **A trip signals once per run.** The breaker remembers it reported a
  session, so a runaway loop is one signal, not one per refused call. That
  memory is swept with the session.
- **nullfield refuses; the controller ends the pod.** `onTrip` stays DENY.
  Killing pods would need delete rights on every workload namespace, for a
  decision the run's owner is better placed to make.
- **Events regard the ServiceAccount.** The arbiter knows the attested
  ServiceAccount, not the pod; the run ID annotation lets the controller
  map it to its pod.
- **Webhooks are always signed,** with a timestamp in the MAC so receivers
  can refuse replays. An unsigned webhook refuses to start.
- **Asynchronous with a bounded queue.** A slow receiver never slows a
  decision; the ceiling (drops when full, loss on exit) is documented, and
  the audit stream is the source to reconcile from.

Signals from the proxy: done (demo 20). The proxy's `circuit.tripped` is
now once per session too, fixed in the one function both proxy entries
share. The proxy gets the webhook but not Kubernetes Events: Events carry
no creator, and a sidecar's ServiceAccount is the agent's, so the agent
could forge them. That also applies to any Event consumer; `signals.md`
says to act on Events only where a forged one is harmless.

### 6. Run tokens across MCP servers you own

An agent calls an MCP server you own, which calls GitHub. Today the run
ends at the first hop: ext_authz strips `Txn-Token`, and a forwarded token
would be refused anyway, because `req_wl` names the agent, not the server.
Both remedies ship, chosen per deployment:

- **Delegation.** Policy lists which workloads may present a token issued
  to which others (`runToken.delegates`). No new service; narrowing by
  `tctx` still holds; audit records the presenter and `req_wl`. Ceiling: a
  compromised server can replay tokens it received until they expire,
  limited to runs that passed through it.
- **Exchange.** The server trades the token for one bound to itself with
  the same `txn`, from the controller or a token service, as the draft
  describes. nullfield verifies that as any bound token. Only the issuer
  can guarantee the new token narrows the old one; that is its contract.

Both need the token to reach the server and nothing else
(`runToken.forwardTo`), so forwarding is keyed on where the call is routed,
not on Host. Calls through the server count against the same run's budget
and breaker: one agent call that leads to one GitHub call is two.

**6a (done): Host checked against the destination.** Measured on brainbox
first: the waypoint's routes match every Host and route on the address, so
Host is only the caller's claim. That was already a bypass: `Host:
mcp-echo` sent to run-controller was allowed by mcp-echo's operation-map
rule. ext_authz now reverse-resolves the destination address, which is the
Service VIP at a waypoint, and refuses a Host that names a different
Service. Decisions:

- **Reverse DNS, not a Service watch.** CoreDNS answers PTR for ClusterIPs
  by default; no RBAC, no cache to keep coherent.
- **Only Service-shaped names verify** (`name.ns.svc.<domain>`). A pod IP
  also reverse-resolves, behind a sidecar or a headless Service, while Host
  names the Service; refusing there would break honest traffic.
- **Unresolvable is unverified, not refused.** ServiceEntry VIPs have no
  PTR. Forwarding will treat unverified as "do not forward".

Demo 18 check 7 asserts it, and fails on the prior image.

**6b (done): `runToken.forwardTo`.** Policy lists full Service DNS names
(`name.ns.svc.<domain>`); loader refuses short names, wildcards, and
non-Service hosts because only a Service VIP reverse-resolves to a Service
name at the waypoint. `ext_authz` keeps `Txn-Token` on `OkResponse` only
when `Translated.Service` is in `forwardTo`, and strips it everywhere else,
unverified destinations included.

**6c (done): Delegation (`runToken.delegates`).** Each entry pairs an exact
SPIFFE `workload` (the MCP server) with one or more `for` patterns (exact
SPIFFE ID or prefix ending in `/*`). `Run` carries both `Workload` (`req_wl`)
and `Presenter` (the attested caller on this hop), exposed to CEL as
`request.run.workload` and `request.run.presenter`. Audit events and OTLP
spans record `run_workload` when `Presenter != Workload`.

**6d (done): Token exchange contract.** An MCP server that receives the
forwarded token via `forwardTo` exchanges it at the controller for a new
`txntoken+jwt` bound to its own SPIFFE ID with the same `txn` and narrowed
`tctx`. `nullfield` verifies that token with no `delegates` entry, strips it
toward unlisted upstreams, and charges both hops to the same run's
`perSession` budget and circuit breaker. Reference in
[`docs/identity-policy.md`](../identity-policy.md#multi-hop-runs-across-mcp-servers-you-own).

## Out of scope

Egress mediation for SaaS calls (roadmap v0.14), credential brokering, and
enforcement mode per flow and target. Each depends on the steps above.
