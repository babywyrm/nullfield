# Signed Inference Intent (`Txn-Intent` JWS + RFC 8785 JCS)

Even when an agent presents a valid `Txn-Token` and signs its LLM request with
RFC 9421, a compromised or prompt-injected process inside the pod can still
fabricate an MCP `tools/call` that the LLM never proposed, alter tool arguments
between inference and execution, or replay a previously authorized tool call.

`nullfield` closes that gap with **signed inference intent** (`pkg/intent`):

1. At the **inference front door**, `nullfield-extproc` (for Envoy AI Gateway,
   Istio ambient waypoints, or bare Envoy) or the standalone `nullfield` HTTP
   reverse proxy (`NULLFIELD_INTENT_SIGNER_ENABLED=true`) inspects model
   responses, extracts proposed tool invocations, canonicalizes each argument
   object under **RFC 8785 JSON Canonicalization Scheme (JCS)**, and signs a
   short-lived `Txn-Intent` JWS (`typ: "txnintent+jwt"`, `EdDSA` or `ES256`).
2. At the **tool front door**, `nullfield-extauthz` or the standalone
   `nullfield` HTTP proxy verifies the `Txn-Intent` signature via JWKS, binds
   `req_wl` and `txn` to the caller's attested identity and active run, hashes
   the incoming MCP `tools/call` arguments with RFC 8785 JCS SHA-256, and spends
   the matching `(jti, slot)` entry once before stripping `Txn-Intent` upstream.

---

## Supported Topologies and Response Formats

`pkg/intent` and `pkg/inference` require zero Envoy AI Gateway CRDs:

- **Istio ambient waypoints / Envoy AI Gateway / bare Envoy:** run
  `nullfield-extproc` (`:9193` gRPC `ExternalProcessor`, `:9194` HTTP
  `/.well-known/jwks.json` + `/metrics`) on the inference gateway and configure
  `spec.intentToken` on `nullfield-extauthz`.
- **Standalone `nullfield` HTTP reverse proxy (no Envoy, no service mesh):** set
  `NULLFIELD_INTENT_SIGNER_ENABLED=true` on the `nullfield` instance fronting
  the LLM (publishing `/.well-known/jwks.json` on `:9091`) and configure
  `spec.intentToken` on the `nullfield` instance fronting MCP servers.

Supported LLM response shapes (`pkg/inference/response.go`):

| Wire Family                                                               | Non-Streaming JSON                                              | Streaming SSE (`text/event-stream`)                                                                  |
| ------------------------------------------------------------------------- | --------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| OpenAI / vLLM / LiteLLM / Ollama `/v1/chat/completions` & `/v1/responses` | `choices[].message.tool_calls` and `output[type=function_call]` | `choices[].delta.tool_calls` and `response.output_item.*` / `response.function_call_arguments.delta` |
| Anthropic `/v1/messages`                                                  | `content[type=tool_use]`                                        | `content_block_start` + `input_json_delta` + `message_stop`                                          |
| Native Ollama `/api/chat`                                                 | `message.tool_calls`                                            | NDJSON / SSE `message.tool_calls`                                                                    |
| AWS Bedrock Converse                                                      | `output.message.content[].toolUse`                              | Buffered JSON                                                                                        |

### Delivery Modes

- **Buffered JSON (`stream: false`):** `Txn-Intent: <compact-jws>` is set as an
  HTTP response header (any upstream-supplied `Txn-Intent` header is stripped
  first so an untrusted model backend cannot spoof a receipt).
- **Streaming SSE (`stream: true`):** Intermediate SSE chunks flush immediately
  with zero token buffering delay. Once `[DONE]` or `message_stop` arrives,
  `nullfield` splices a terminal SSE event immediately before `data: [DONE]`:

  ```text
  event: nullfield.intent
  data: {"txn_intent":"<compact-jws>"}
  ```

---

## Policy Configuration

```yaml
apiVersion: nullfield.io/v1alpha1
kind: NullfieldPolicy
metadata:
  name: mcp-signed-intent
spec:
  runToken:
    jwksUri: http://run-controller.agents.svc.cluster.local/.well-known/jwks.json
    audience: cluster.local
    maxLifetime: 15m

  intentToken:
    jwksUri: http://nullfield-extproc.zerotrust.svc.cluster.local:9194/.well-known/jwks.json
    audience: cluster.local
    issuer: https://extproc.nullfield.internal
    maxLifetime: 60s
    optional: true   # enforce per-rule via requireIntent: true, or set false for all tools

  rules:
    - id: allow-echo-from-approved-models
      action: ALLOW
      mcpMethod: tools/call
      toolNames: [echo]
      requireIntent: true
      celExpression: 'has(request.intent) && request.intent.model in ["qwen3:4b", "qwen3.8:27b"]'

    - id: default-deny
      action: DENY
```

CEL expressions receive `request.intent` whenever a verified `Txn-Intent` is
present:

| Field                     | Type     | Description                                   |
| ------------------------- | -------- | --------------------------------------------- |
| `request.intent.jti`      | `string` | Unique `Txn-Intent` token ID                  |
| `request.intent.issuer`   | `string` | Verified `iss` claim                          |
| `request.intent.model`    | `string` | Model identifier recorded in the LLM response |
| `request.intent.run_id`   | `string` | Bound `txn` run identifier                    |
| `request.intent.workload` | `string` | Bound `req_wl` caller principal               |

---

## Gate and Refusal Reasons (`gate: "intent"`)

| `reason_class`    | Condition                                                                                                                       |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `intent_missing`  | `Txn-Intent` header absent when `intentToken.optional: false` or matching rule sets `requireIntent: true`                       |
| `intent_invalid`  | Malformed JWS, wrong `typ` (`!= txnintent+jwt`), unknown `kid`, bad `iss`/`aud`, expired `exp`, or `exp - iat > maxLifetime`    |
| `intent_unbound`  | `req_wl` does not match caller principal (or listed `runToken.delegates`) or `txn` does not match active `run_id`               |
| `intent_mismatch` | Tool name or RFC 8785 JCS SHA-256 of `arguments` does not match any proposed slot in `intents` (does **not** spend valid slots) |
| `intent_replayed` | All matching `(jti, slot)` entries for `(tool, args_sha256)` have already been consumed                                         |

---

## End-to-End Walkthrough

See [`demos/23-signed-intent/`](../demos/23-signed-intent/) for a live
Kubernetes verification covering Envoy `ext_proc` + `ext_authz`, standalone
`nullfield` HTTP proxies, buffered JSON and SSE streams, argument tampering,
replay defense, and Prometheus `/metrics`.
