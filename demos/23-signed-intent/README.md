# Demo 23: Signed Inference Intent (`Txn-Intent`) Across Mesh and Standalone Proxies

Demonstrates cryptographic `Txn-Intent` JWS receipts minted over model-proposed `tool_calls` (both non-streaming JSON and streaming SSE `text/event-stream`), verified via RFC 8785 JSON Canonicalization Scheme (JCS) SHA-256 digests and single-use `(jti, slot)` replay tracking across both Envoy (`nullfield-extproc` + `nullfield-extauthz`) and standalone `nullfield` HTTP reverse proxies.

## What It Proves

1. **Unprompted MCP `tools/call` refused (`403`)** — calling a `requireIntent: true` tool without `Txn-Intent` fails at `gate=intent` (`intent_missing`).
2. **Buffered JSON response receipt** — `nullfield-extproc` signs model-proposed `tool_calls` into a `Txn-Intent` response header (`typ: txnintent+jwt`, `EdDSA`).
3. **Argument tampering refused (`403`)** — modifying tool arguments fails RFC 8785 JCS digest comparison (`intent_mismatch`) without burning the valid slot.
4. **Exact execution + CEL `request.intent.model`** — matching `tools/call` succeeds (`200`), evaluates `request.intent.model` in CEL, and strips `Txn-Intent` upstream.
5. **Single-use slot replay protection (`403`)** — replaying a spent `Txn-Intent` fails (`intent_replayed`).
6. **Zero-lag SSE streaming receipt** — `stream: true` tool deltas stream immediately and splice `event: nullfield.intent` right before `data: [DONE]`.
7. **Standalone HTTP proxy parity (no Envoy, no mesh)** — `cmd/nullfield` (`NULLFIELD_INTENT_SIGNER_ENABLED=true`) mints and verifies `Txn-Intent` directly over HTTP.
8. **Unified Prometheus `/metrics`** — scrapes `nullfield_intent_receipts_total`, `nullfield_arbiter_decisions_total{gate="intent",...}`, and Cilium Tetragon `tetragon_events_total`.

## Running

```bash
APPLY_MESH_CONFIG=true ./demos/16-mesh-arbiter/test.sh
BUILD_IMAGES=true ./demos/23-signed-intent/test.sh
```
