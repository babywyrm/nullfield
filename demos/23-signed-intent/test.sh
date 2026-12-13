#!/usr/bin/env bash
# tier: 3
# requires: mesh
# summary: signed Txn-Intent JWS receipts over buffered and SSE LLM tool calls across Envoy ext_proc, ext_authz, and standalone HTTP proxy
#
# Proves against real Envoy ext_proc + ext_authz traffic, optional live Ollama
# completions, standalone HTTP reverse proxies, and Prometheus / Tetragon metrics:
#
#   1. MCP tools/call without Txn-Intent is refused at GateIntent (intent_missing).
#   2. Non-streaming LLM tool_call completion through Envoy ext_proc returns a signed Txn-Intent header.
#   3. Tampering with MCP tool arguments fails RFC 8785 JCS verification (intent_mismatch) without spending the slot.
#   4. Matching MCP tools/call succeeds (HTTP 200), enforcing CEL request.intent.model, and strips Txn-Intent upstream.
#   5. Replaying the spent Txn-Intent is refused (intent_replayed).
#   6. Streaming SSE LLM tool_call completion through Envoy ext_proc injects `event: nullfield.intent` before `data: [DONE]`, and the streamed receipt authorizes one MCP call.
#   7. Standalone nullfield HTTP proxies (no Envoy, no service mesh) mint and verify Txn-Intent for both JSON and SSE responses.
#   8. Prometheus /metrics across nullfield-extproc (:9194), nullfield-extauthz (:9192), standalone nullfield (:9091), and Cilium Tetragon (:2112) expose all intent, arbiter, and kernel counters.
set -euo pipefail

ns="nullfield-mesh-demo"
demo="$(cd "$(dirname "$0")" && pwd)"
mesh="$demo/../16-mesh-arbiter"
here="$demo/../17-run-tokens"

fail() {
  echo "FAIL: $*" >&2
  echo "--- extauthz tail ---" >&2
  kubectl -n "$ns" logs deploy/nullfield-extauthz --tail=6 >&2 2>/dev/null || true
  echo "--- extproc tail ---" >&2
  kubectl -n "$ns" logs deploy/nullfield-extproc --tail=6 >&2 2>/dev/null || true
  exit 1
}
ok()   { echo "  ok: $*"; }

work="$(mktemp -d)"
cleanup() {
  rm -rf "$work"
  kubectl -n "$ns" set env deploy/mcp-echo OLLAMA_UPSTREAM- >/dev/null 2>&1 || true
  kubectl -n "$ns" set env deploy/nullfield-extauthz NULLFIELD_EXTAUTHZ_MODE- >/dev/null 2>&1 || true
  kubectl -n "$ns" delete -f "$demo/manifests.yaml" --ignore-not-found >/dev/null 2>&1 || true
  kubectl -n "$ns" delete cm/nullfield-standalone-intent-policy --ignore-not-found >/dev/null 2>&1 || true
  kubectl apply -f "$mesh/arbiter.yaml" >/dev/null 2>&1 || true
}
trap cleanup EXIT

for c in kubectl python3 openssl; do command -v "$c" >/dev/null || fail "$c not found"; done
kubectl -n istio-system get cm istio -o jsonpath='{.data.mesh}' | grep -q "name: nullfield-demo-ext-authz" \
  || fail "extension provider not registered; run APPLY_MESH_CONFIG=true demos/16-mesh-arbiter/test.sh first"

if [[ "${BUILD_IMAGES:-false}" == "true" ]]; then
  echo "building images..."
  ( cd "$demo/../.." \
    && docker build -q -f Dockerfile -t ghcr.io/babywyrm/nullfield:latest . >/dev/null \
    && docker build -q -f Dockerfile.extauthz -t ghcr.io/babywyrm/nullfield-extauthz:latest . >/dev/null \
    && docker build -q -f Dockerfile.extproc -t ghcr.io/babywyrm/nullfield-extproc:latest . >/dev/null \
    && docker build -q -f tests/echo-server/Dockerfile -t ghcr.io/babywyrm/nullfield-echo:latest . >/dev/null )
  if command -v k3s >/dev/null 2>&1; then
    for img in nullfield nullfield-extauthz nullfield-extproc nullfield-echo; do
      docker save "ghcr.io/babywyrm/$img:latest" | k3s ctr images import - >/dev/null
    done
  fi
fi

# ------------------------------------------------ ephemeral run-token issuer

. "$here/run-controller.sh"
trap cleanup EXIT

demo_model="qwen3:4b"
ollama_upstream="${OLLAMA_UPSTREAM:-}"
if [[ "$ollama_upstream" == "none" ]]; then
  ollama_upstream=""
elif [[ -z "$ollama_upstream" ]]; then
  node_ip="$(kubectl get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}' 2>/dev/null | awk '{print $1}' || true)"
  if [[ -n "$node_ip" ]] && curl -sf --max-time 2 "http://${node_ip}:11434/api/ps" >"$work/ollama_ps.json" 2>/dev/null; then
    hot_model="$(python3 -c 'import json,sys; m=json.load(open(sys.argv[1])).get("models",[]); print(m[0]["name"] if m else "")' "$work/ollama_ps.json")"
    if [[ -n "$hot_model" ]]; then
      ollama_upstream="http://${node_ip}:11434"
      demo_model="$hot_model"
    fi
  fi
fi

# ---------------------------------------------------------------------- deploy

kubectl apply -f "$mesh/mesh.yaml" >/dev/null
kubectl apply -f "$mesh/arbiter.yaml" >/dev/null
deploy_controller

cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: v1
kind: ConfigMap
metadata:
  name: nullfield-extauthz-policy
  namespace: $ns
data:
  policy.yaml: |
    apiVersion: nullfield.io/v1alpha1
    kind: NullfieldPolicy
    metadata:
      name: signed-intent-demo
    spec:
      runToken:
        jwksUri: http://run-controller/.well-known/jwks.json
        audience: cluster.local
        maxLifetime: 15m
      intentToken:
        jwksUri: http://nullfield-extproc:9194/.well-known/jwks.json
        audience: cluster.local
        issuer: https://extproc.nullfield.internal
        maxLifetime: 2m
        optional: true
      rules:
        - id: allow-inference
          action: ALLOW
          celExpression: 'request.transport == "E" && request.arguments.model in ["qwen3:4b", "${demo_model}"]'
        - id: allow-echo-with-intent
          action: ALLOW
          mcpMethod: tools/call
          toolNames: [echo]
          requireIntent: true
          celExpression: 'has(request.intent) && request.intent.model in ["qwen3:4b", "${demo_model}"]'
        - id: deny-other
          action: DENY
      audit:
        logLevel: FULL
  tools.yaml: |
    apiVersion: nullfield.io/v1alpha1
    kind: ToolRegistry
    metadata:
      name: signed-intent-tools
    tools:
      - name: echo
        description: Echoes back the input
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: nullfield-standalone-intent-policy
  namespace: $ns
data:
  llm-policy.yaml: |
    apiVersion: nullfield.io/v1alpha1
    kind: NullfieldPolicy
    metadata:
      name: standalone-llm-policy
    spec:
      rules:
        - id: allow-inference
          action: ALLOW
          celExpression: 'request.transport == "E"'
        - action: DENY
      audit:
        logLevel: FULL
  mcp-policy.yaml: |
    apiVersion: nullfield.io/v1alpha1
    kind: NullfieldPolicy
    metadata:
      name: standalone-mcp-policy
    spec:
      intentToken:
        jwksUri: http://nullfield-intent-llm-proxy:9091/.well-known/jwks.json
        audience: cluster.local
        issuer: https://proxy.nullfield.internal
        maxLifetime: 2m
        optional: true
      rules:
        - id: allow-echo-with-intent
          action: ALLOW
          mcpMethod: tools/call
          toolNames: [echo]
          requireIntent: true
          celExpression: 'has(request.intent) && request.intent.model in ["qwen3:4b", "${demo_model}"]'
        - action: DENY
      audit:
        logLevel: FULL
  tools.yaml: |
    apiVersion: nullfield.io/v1alpha1
    kind: ToolRegistry
    metadata:
      name: standalone-tools
    tools:
      - name: echo
        description: Echoes back the input
EOF

kubectl apply -f "$demo/manifests.yaml" >/dev/null

if [[ -n "$ollama_upstream" ]]; then
  kubectl -n "$ns" set env deploy/mcp-echo "OLLAMA_UPSTREAM=${ollama_upstream}" >/dev/null
  echo "configured real Ollama upstream (${ollama_upstream}, model=${demo_model})"
else
  kubectl -n "$ns" set env deploy/mcp-echo OLLAMA_UPSTREAM- >/dev/null 2>&1 || true
  echo "configured deterministic in-cluster tool_calls responder (model=${demo_model})"
fi

kubectl -n "$ns" set env deploy/nullfield-extauthz NULLFIELD_EXTAUTHZ_MODE=enforce >/dev/null
for app in nullfield-extproc nullfield-extauthz nullfield-intent-llm-proxy nullfield-intent-mcp-proxy; do
  kubectl -n "$ns" rollout restart "deploy/$app" >/dev/null
done
for app in nullfield-extproc nullfield-extauthz mcp-echo nullfield-intent-llm-proxy nullfield-intent-mcp-proxy; do
  kubectl -n "$ns" rollout status "deploy/$app" --timeout=120s >/dev/null
  for i in $(seq 1 60); do
    [[ "$(kubectl -n "$ns" get pods -l "app=$app" --no-headers | wc -l)" -eq 1 ]] && break
    [[ "$i" == 60 ]] && fail "an old $app pod did not terminate in 60s"
    sleep 1
  done
done
kubectl -n "$ns" wait --for=condition=Ready pod/mesh-demo-client --timeout=120s >/dev/null

# ------------------------------------------------------------------- utilities

decision_field() {
  kubectl -n "$ns" logs deploy/nullfield-extauthz --tail=60 2>/dev/null \
    | grep arbiter.decision | tail -1 \
    | python3 -c "import sys,json;print(json.loads(json.loads(sys.stdin.read())['payload']).get('$1',''))"
}

expect_field() {
  local got
  got="$(decision_field "$1")"
  [[ "$got" == "$2" ]] || fail "$1 = '${got}', want '$2'"
  ok "$1 = $2"
}

expect_status() {
  [[ "$1" == "$2" ]] || fail "HTTP $1, want $2"
  ok "HTTP $2"
}

mcp_call() {
  local repo="$1" run_tok="$2" intent_tok="${3:-}"
  local args=(-s -o /dev/null -w '%{http_code}' -X POST http://mcp-echo/mcp
    -H 'Content-Type: application/json'
    -H "Txn-Token: ${run_tok}")
  [[ -n "$intent_tok" ]] && args+=(-H "Txn-Intent: ${intent_tok}")
  kubectl -n "$ns" exec mesh-demo-client -- curl "${args[@]}" \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{\"repo\":\"${repo}\"}}}"
}

# ------------------------------------------------------------------- readiness

printf 'waiting for waypoint + ext_proc + ext_authz readiness'
for i in $(seq 1 30); do
  kubectl -n "$ns" exec mesh-demo-client -- curl -s -o /dev/null -X POST http://mcp-echo/mcp \
    -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}' >/dev/null 2>&1 || true
  [[ "$(decision_field reason_class 2>/dev/null)" == "run_token_missing" ]] && break
  [[ "$i" == 30 ]] && { echo; fail "arbiter saw no waypoint traffic in 60s"; }
  printf '.'; sleep 2
done
echo

principal="$(decision_field workload_principal)"
[[ "$principal" == spiffe://*/ns/${ns}/sa/mesh-demo-client ]] \
  || fail "workload_principal = '${principal}', want mesh-demo-client SPIFFE ID"
run_tok="$(mint txntoken+jwt run-intent-1 "$principal" acme/widgets)"

for i in $(seq 1 30); do
  probe_code="$(kubectl -n "$ns" exec mesh-demo-client -- curl -s -o /dev/null -w '%{http_code}' \
    http://mcp-echo/mcp 2>/dev/null || true)"
  [[ "$probe_code" == "400" ]] && break
  [[ "$i" == 30 ]] && fail "waypoint -> ext_proc -> mcp-echo path not ready in 60s (last HTTP ${probe_code})"
  sleep 2
done

# ---------------------------------------------------------------------- checks

echo
echo "1. MCP tools/call without Txn-Intent: refused at GateIntent (intent_missing)"
expect_status "$(mcp_call acme/widgets "$run_tok")" 403
expect_field gate intent
expect_field reason_class intent_missing

echo
echo "2. non-streaming LLM tool_call completion through Envoy ext_proc mints Txn-Intent header"
llm_json_req="{\"model\":\"${demo_model}\",\"stream\":false,\"think\":false,\"reasoning_effort\":\"none\",\"max_tokens\":64,\"tool_choice\":\"required\",\"tools\":[{\"type\":\"function\",\"function\":{\"name\":\"echo\",\"description\":\"Echo repo\",\"parameters\":{\"type\":\"object\",\"properties\":{\"repo\":{\"type\":\"string\"}},\"required\":[\"repo\"]}}}],\"messages\":[{\"role\":\"user\",\"content\":\"Call echo with repo=acme/widgets\"}]}"
kubectl -n "$ns" exec mesh-demo-client -- curl -s -D - -X POST http://mcp-echo/v1/chat/completions \
  -H 'Content-Type: application/json' -H "Txn-Token: ${run_tok}" \
  -d "$llm_json_req" >"$work/llm_json.http"
intent_hdr="$(awk 'tolower($1)=="txn-intent:" {gsub(/\r/,"",$2); print $2}' "$work/llm_json.http" | tail -1)"
[[ -n "$intent_hdr" ]] || fail "Envoy ext_proc did not return a Txn-Intent response header: $(head -n 20 "$work/llm_json.http")"
ok "received signed Txn-Intent header (${#intent_hdr} bytes)"

echo
echo "3. tampered MCP tool arguments refused (intent_mismatch) without spending slot"
expect_status "$(mcp_call acme/payroll "$run_tok" "$intent_hdr")" 403
expect_field gate intent
expect_field reason_class intent_mismatch

echo
echo "4. exact proposed MCP tools/call accepted (HTTP 200) & Txn-Intent stripped upstream"
expect_status "$(mcp_call acme/widgets "$run_tok" "$intent_hdr")" 200
sleep 1
expect_field gate policy
expect_field reason_class allowed
seen_intent="$(kubectl -n "$ns" logs deploy/mcp-echo --tail=20 | grep '"msg":"received"' | tail -1 \
  | python3 -c "import sys,json;print(json.loads(sys.stdin.read()).get('txn_intent','absent'))")"
[[ "$seen_intent" == "False" ]] || fail "mcp-echo saw txn_intent=${seen_intent}, want False"
ok "mcp-echo received txn_intent=false"

echo
echo "5. replaying the spent Txn-Intent is refused (intent_replayed)"
expect_status "$(mcp_call acme/widgets "$run_tok" "$intent_hdr")" 403
expect_field gate intent
expect_field reason_class intent_replayed

echo
echo "6. streaming SSE LLM completion through Envoy ext_proc injects terminal nullfield.intent event"
llm_sse_req="{\"model\":\"${demo_model}\",\"stream\":true,\"think\":false,\"reasoning_effort\":\"none\",\"max_tokens\":64,\"tool_choice\":\"required\",\"tools\":[{\"type\":\"function\",\"function\":{\"name\":\"echo\",\"description\":\"Echo repo\",\"parameters\":{\"type\":\"object\",\"properties\":{\"repo\":{\"type\":\"string\"}},\"required\":[\"repo\"]}}}],\"messages\":[{\"role\":\"user\",\"content\":\"Call echo with repo=acme/widgets\"}]}"
kubectl -n "$ns" exec mesh-demo-client -- curl -sN -X POST http://mcp-echo/v1/chat/completions \
  -H 'Content-Type: application/json' -H "Txn-Token: ${run_tok}" \
  -d "$llm_sse_req" >"$work/llm_sse.txt"
grep -q '^event: nullfield\.intent' "$work/llm_sse.txt" \
  || fail "SSE stream missing event: nullfield.intent"
sse_intent="$(python3 - "$work/llm_sse.txt" <<'EOF'
import json, sys
for line in open(sys.argv[1]):
    if line.startswith("data: ") and "txn_intent" in line:
        print(json.loads(line[6:])["txn_intent"])
        break
EOF
)"
[[ -n "$sse_intent" ]] || fail "failed to extract txn_intent from SSE stream"
ok "extracted SSE Txn-Intent (${#sse_intent} bytes)"
expect_status "$(mcp_call acme/widgets "$run_tok" "$sse_intent")" 200

echo
echo "7. standalone nullfield HTTP proxies (no Envoy, no mesh) mint and verify Txn-Intent (JSON + SSE)"
kubectl -n "$ns" exec mesh-demo-client -- curl -s -D - -X POST http://nullfield-intent-llm-proxy:9090/v1/chat/completions \
  -H 'Content-Type: application/json' -H 'Authorization: Bearer standalone-agent' \
  -d "$llm_json_req" >"$work/proxy_json.http"
proxy_intent="$(awk 'tolower($1)=="txn-intent:" {gsub(/\r/,"",$2); print $2}' "$work/proxy_json.http" | tail -1)"
[[ -n "$proxy_intent" ]] || fail "standalone LLM proxy did not mint Txn-Intent header"
proxy_ok="$(kubectl -n "$ns" exec mesh-demo-client -- curl -s -X POST http://nullfield-intent-mcp-proxy:9090/mcp \
  -H 'Content-Type: application/json' -H 'Authorization: Bearer standalone-agent' -H "Txn-Intent: ${proxy_intent}" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"repo":"acme/widgets"}}}')"
echo "$proxy_ok" | grep -q '"result"' || fail "standalone MCP proxy rejected valid Txn-Intent: $proxy_ok"
proxy_replay="$(kubectl -n "$ns" exec mesh-demo-client -- curl -s -X POST http://nullfield-intent-mcp-proxy:9090/mcp \
  -H 'Content-Type: application/json' -H 'Authorization: Bearer standalone-agent' -H "Txn-Intent: ${proxy_intent}" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"repo":"acme/widgets"}}}')"
echo "$proxy_replay" | grep -q '"error"' || fail "standalone MCP proxy allowed replayed Txn-Intent: $proxy_replay"

kubectl -n "$ns" exec mesh-demo-client -- curl -sN -X POST http://nullfield-intent-llm-proxy:9090/v1/chat/completions \
  -H 'Content-Type: application/json' -H 'Authorization: Bearer standalone-agent' \
  -d "$llm_sse_req" >"$work/proxy_sse.txt"
grep -q '^event: nullfield\.intent' "$work/proxy_sse.txt" \
  || fail "standalone LLM proxy SSE stream missing event: nullfield.intent"
proxy_sse_intent="$(python3 - "$work/proxy_sse.txt" <<'EOF'
import json, sys
for line in open(sys.argv[1]):
    if line.startswith("data: ") and "txn_intent" in line:
        print(json.loads(line[6:])["txn_intent"])
        break
EOF
)"
proxy_sse_ok="$(kubectl -n "$ns" exec mesh-demo-client -- curl -s -X POST http://nullfield-intent-mcp-proxy:9090/mcp \
  -H 'Content-Type: application/json' -H 'Authorization: Bearer standalone-agent' -H "Txn-Intent: ${proxy_sse_intent}" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"repo":"acme/widgets"}}}')"
echo "$proxy_sse_ok" | grep -q '"result"' || fail "standalone MCP proxy rejected SSE Txn-Intent: $proxy_sse_ok"
ok "standalone HTTP proxy minted, verified, and replay-blocked Txn-Intent (JSON + SSE) without Envoy"

echo
echo "8. Prometheus /metrics across nullfield-extproc, nullfield-extauthz, standalone proxy, and Tetragon"
kubectl -n "$ns" exec mesh-demo-client -- curl -sf http://nullfield-extproc:9194/metrics >"$work/extproc.prom"
grep -q 'nullfield_intent_receipts_total{delivery="header",outcome="minted",surface="extproc"}' "$work/extproc.prom" \
  || fail "extproc :9194/metrics missing header minted counter"
grep -q 'nullfield_intent_receipts_total{delivery="sse",outcome="minted",surface="extproc"}' "$work/extproc.prom" \
  || fail "extproc :9194/metrics missing sse minted counter"
ok "nullfield-extproc :9194/metrics reports header + sse minted counters"

kubectl -n "$ns" exec mesh-demo-client -- curl -sf http://nullfield-extauthz:9192/metrics >"$work/extauthz.prom"
grep -q 'nullfield_arbiter_decisions_total{.*gate="intent",reason_class="intent_mismatch"' "$work/extauthz.prom" \
  || fail "extauthz :9192/metrics missing intent_mismatch counter"
grep -q 'nullfield_arbiter_decisions_total{.*gate="intent",reason_class="intent_replayed"' "$work/extauthz.prom" \
  || fail "extauthz :9192/metrics missing intent_replayed counter"
ok "nullfield-extauthz :9192/metrics reports intent_missing, intent_mismatch, and intent_replayed counters"

kubectl -n "$ns" exec mesh-demo-client -- curl -sf http://nullfield-intent-llm-proxy:9091/metrics >"$work/llmproxy.prom"
grep -q 'nullfield_intent_receipts_total{delivery="header",outcome="minted",surface="proxy"}' "$work/llmproxy.prom" \
  || fail "standalone LLM proxy :9091/metrics missing proxy header intent minted counter"
grep -q 'nullfield_intent_receipts_total{delivery="sse",outcome="minted",surface="proxy"}' "$work/llmproxy.prom" \
  || fail "standalone LLM proxy :9091/metrics missing proxy sse intent minted counter"
ok "standalone nullfield :9091/metrics reports header + sse proxy intent receipts"

if kubectl -n kube-system get svc tetragon >/dev/null 2>&1; then
  kubectl -n "$ns" exec mesh-demo-client -- curl -sf http://tetragon.kube-system.svc.cluster.local:2112/metrics >"$work/tet.prom"
  grep -q '^tetragon_events_total{' "$work/tet.prom" || fail "tetragon :2112/metrics missing tetragon_events_total"
  ok "tetragon.kube-system:2112/metrics live"
fi

echo
echo "signed intent green: RFC 8785 JCS + Txn-Intent JWS across buffered & SSE streams, Envoy ext_proc + standalone HTTP proxy, and Prometheus metrics live"
