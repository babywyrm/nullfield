# Signed Inference and Proof-of-Possession (`Transport E`)

Agentic workloads invoke LLMs across varied deployment topologies: Envoy AI
Gateway, Istio ambient waypoints, bare Envoy proxies, or standalone HTTP reverse
proxies with no service mesh at all. Across every one of those topologies,
bearer tokens alone leave two gaps:

1. **Token theft and replay** — a stolen `Authorization` or `Txn-Token` header
   can be replayed from another process or with modified prompts and model
   parameters.
2. **Split accounting** — LLM completions and MCP tool invocations consume
   separate quotas unless both pass through the same run identity and gate
   sequence.

`nullfield` closes both gaps in a gateway-agnostic way through `pkg/inference`
and `pkg/httpsig`, enforced identically in `nullfield-extauthz` and in the
standalone `nullfield` HTTP reverse proxy.

---

## Supported Topologies and LLM Wire Formats

Neither `pkg/inference` nor `pkg/httpsig` depends on Envoy AI Gateway CRDs.
You can deploy signed inference mediation on:

- **Istio ambient waypoints** (`nullfield-extauthz`) fronting Ollama, vLLM,
  LiteLLM, or external LLM egress gateways
- **Envoy AI Gateway (`aigw`) or bare Envoy** (`SecurityPolicy` / `ext_authz`
  filter pointing at `nullfield-extauthz`)
- **Standalone `nullfield` HTTP reverse proxy** (`cmd/nullfield`), requiring no
  Envoy and no service mesh

`pkg/inference` normalizes four standard LLM HTTP APIs into
`Transport: "E"` (`policy.TransportModelFunctions`) CEL arguments:

| Wire Family                            | Matched `POST` Paths                                                                                       | Extracted `request.arguments`                                                                                                  |
| -------------------------------------- | ---------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| OpenAI / vLLM / LiteLLM / Azure OpenAI | `/v1/chat/completions`, `/v1/responses`, `/v1/completions`, `.../openai/deployments/<id>/chat/completions` | `model`, `stream`, `tool_names`, `max_tokens` (`max_completion_tokens` / `max_output_tokens`)                                  |
| Anthropic Messages                     | `/v1/messages`                                                                                             | `model`, `stream`, `tool_names`, `max_tokens`                                                                                  |
| Native Ollama                          | `/api/chat`, `/api/generate`                                                                               | `model`, `stream` (defaults to `true` per Ollama wire default), `tool_names`, `max_tokens` (`options.num_predict`)             |
| AWS Bedrock Converse                   | `/model/<modelId>/converse`, `/model/<modelId>/converse-stream`                                            | URL-unescaped `model`, `stream`, `tool_names` (`toolConfig.tools[].toolSpec.name`), `max_tokens` (`inferenceConfig.maxTokens`) |

---

## Policy Configuration

Add `httpSignature` to `NullfieldPolicy.spec` and write CEL rules on
`request.transport == "E"`:

```yaml
apiVersion: nullfield.io/v1alpha1
kind: NullfieldPolicy
metadata:
  name: signed-inference
spec:
  # Optional on standalone proxy; recommended on mesh ext_authz for cnf.jkt PoP
  runToken:
    jwksUri: http://run-controller.agents.svc.cluster.local/.well-known/jwks.json
    audience: cluster.local
    maxLifetime: 15m

  httpSignature:
    jwksUri: http://run-controller.agents.svc.cluster.local/.well-known/jwks.json
    required: true
    algorithms: [ed25519, ecdsa-p256-sha256]
    maxAge: 60s
    clockSkew: 5s

  rules:
    - id: allow-approved-models
      action: ALLOW
      celExpression: 'request.transport == "E" && request.arguments.model in ["qwen3:4b", "claude-sonnet-4-6"]'
      budget:
        perSession:
          maxCallsPerHour: 20

    - id: deny-unapproved-models
      action: DENY
      celExpression: 'request.transport == "E"'
      reason: "model is not on the approved inference allowlist"

    - id: allow-mcp-tools
      action: ALLOW
      mcpMethod: tools/call
      toolNames: [jira_get_issue]
      budget:
        perSession:
          maxCallsPerHour: 20
```

Because `perSession` budgets key on the verified `run_id` (`c.Session`), a
single run quota governs both `Transport E` LLM completions and `Transport A`
MCP tool calls.

---

## RFC 9530 + RFC 9421 Verification Rules

When `httpSignature` is configured, `nullfield` verifies every signed request
(and refuses unsigned requests when `required: true`) at
`gate: "http_signature"`:

1. **`Content-Digest` (RFC 9530)** — requires `sha-256=:<base64>:` matching the
   exact raw HTTP request body (`digest_missing` or `digest_mismatch` on
   failure).
2. **`Signature-Input` and `Signature` (RFC 9421)** — requires `ed25519` or
   `ecdsa-p256-sha256` (IEEE P1363 64-byte `r || s`) covering at least
   `("@method" "@path" "content-digest")`, plus `"txn-token"` whenever a
   `Txn-Token` header is present (`signature_missing`, `signature_invalid`, or
   `signature_expired` on failure).
3. **Freshness and replay protection** — `created` (and optional `expires`) must
   fall within `maxAge` ± `clockSkew`. When `nonce` is supplied, `(keyid, nonce)`
   is recorded in a bounded replay cache (`16384` entries) after cryptographic
   verification succeeds.
4. **Proof-of-possession (`cnf.jkt`)** — when `Txn-Token` includes an RFC 7800
   `cnf.jkt` claim, the public key resolved via `keyid` from `httpSignature.jwksUri`
   must produce the matching RFC 7638 JWK thumbprint. A stolen `Txn-Token`
   signed by any other key fails with `signature_invalid`.
5. **Upstream header stripping** — on `ALLOW`, `Signature` and `Signature-Input`
   are stripped before the request reaches the LLM or MCP upstream (unless the
   verified in-cluster Service is listed in `httpSignature.forwardTo` or
   `runToken.forwardTo` on `nullfield-extauthz`).

---

## End-to-End Walkthrough

See [`demos/22-signed-inference/`](../demos/22-signed-inference/) for a runnable
verification covering Istio ambient waypoints, standalone `nullfield` HTTP proxy
parity, real Ollama completions, shared `Transport E` + `Transport A` run
budgets, and Prometheus `/metrics` across `nullfield` and Cilium Tetragon.
