# Demo 22: Signed Inference, Shared Run Budgets, and Unified Metrics

Demonstrates gateway-agnostic LLM inference mediation (`Transport E`), RFC 9530 `Content-Digest` + RFC 9421 `Signature` proof-of-possession bound to `Txn-Token` `cnf.jkt`, shared per-run budgets across inference and MCP tool calls, and live Prometheus metrics across `nullfield` and Cilium Tetragon.

## What It Proves

1. **Unsigned inference refused (`403`)** — `POST /v1/chat/completions` carrying a valid `Txn-Token` without an HTTP signature is refused at `gate=http_signature` (`digest_missing`).
2. **PoP-bound Ed25519 inference accepted (`200`)** — signing `@method`, `@path`, `content-digest`, and `txn-token` with the Ed25519 key matching `Txn-Token.cnf.jkt` evaluates `Transport E` CEL policy (`request.arguments.model`) and forwards to the LLM backend (real Ollama on nodes running Ollama, or deterministic in-cluster responder on cloud CI).
3. **Tampered payload refused (`403`)** — mutating the JSON body after signing fails `Content-Digest` verification (`digest_mismatch`).
4. **Key substitution refused (`403`)** — signing with a different JWKS key whose RFC 7638 thumbprint does not match `Txn-Token.cnf.jkt` fails (`signature_invalid`).
5. **Model allowlist enforced (`403`)** — properly signed requests for unapproved models fail `Transport E` CEL policy (`policy_denied`).
6. **Header stripping** — `Txn-Token`, `Signature`, and `Signature-Input` are stripped before reaching the LLM upstream.
7. **Shared run budget across `Transport E` and `Transport A`** — one `perSession` budget tracks LLM inference calls and MCP `tools/call` invocations under the same `run_id`.
8. **Standalone HTTP proxy parity (no Envoy, no mesh)** — `cmd/nullfield` mediates signed `/v1/chat/completions` directly without Istio or Envoy AI Gateway.
9. **Nullfield Prometheus `/metrics`** — scrapes `nullfield_arbiter_decisions_total` from both `nullfield-extauthz` (`:9192/metrics`) and standalone `nullfield` (`:9091/metrics`).
10. **Cilium Tetragon Prometheus `/metrics`** — scrapes `tetragon_events_total` from `:2112/metrics` when Tetragon is installed.

## Running

```bash
# Ensure demo 16 has registered the Istio extensionProvider once:
APPLY_MESH_CONFIG=true ./demos/16-mesh-arbiter/test.sh

# Build images (if developing locally on k3s) and run Demo 22:
BUILD_IMAGES=true ./demos/22-signed-inference/test.sh
```
