#!/usr/bin/env bash
# tier: 3
# requires: mesh
# summary: RFC 9421/9530 signed inference with Txn-Token PoP, shared run budgets, standalone proxy parity, and Prometheus metrics
#
# Gateway-agnostic signed inference and unified observability:
#   - Istio ambient waypoint + nullfield-extauthz (no Envoy AI Gateway CRDs required)
#   - Standalone nullfield HTTP reverse proxy (no Envoy and no service mesh required)
#   - Optional real Ollama completion upstream when reachable on the cluster node
#
# Proves against real traffic:
#   1. Unsigned /v1/chat/completions is refused at GateHTTPSig (digest_missing).
#   2. Ed25519-signed inference bound to Txn-Token cnf.jkt succeeds (HTTP 200, Transport E).
#   3. Tampered inference body after signing is refused (digest_mismatch).
#   4. Valid signature under a key not matching Txn-Token cnf.jkt is refused (signature_invalid).
#   5. Unapproved LLM model is refused by Transport E CEL policy (policy_denied).
#   6. Txn-Token, Signature, and Signature-Input are stripped before reaching the LLM upstream.
#   7. One PerSession budget governs both Transport E LLM inference and Transport A MCP tools/call.
#   8. Standalone nullfield HTTP proxy (no Envoy, no mesh) enforces identical signature + model rules.
#   9. Prometheus /metrics on nullfield-extauthz (:9192) and standalone nullfield (:9091) expose Transport E and http_signature counters.
#  10. Cilium Tetragon (:2112/metrics), when present in kube-system, exposes live kernel event metrics alongside nullfield.
set -euo pipefail

ns="nullfield-mesh-demo"
here="$(cd "$(dirname "$0")" && pwd)"
mesh="$here/../16-mesh-arbiter"
runtokens="$here/../17-run-tokens"

fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "  ok: $*"; }

work="$(mktemp -d)"
cleanup() {
  rm -rf "$work"
  kubectl -n "$ns" set env deploy/mcp-echo OLLAMA_UPSTREAM- >/dev/null 2>&1 || true
  kubectl -n "$ns" set env deploy/nullfield-extauthz NULLFIELD_EXTAUTHZ_MODE- >/dev/null 2>&1 || true
  kubectl -n "$ns" delete -f "$here/manifests.yaml" --ignore-not-found >/dev/null 2>&1 || true
  kubectl apply -f "$mesh/arbiter.yaml" >/dev/null 2>&1 || true
}
trap cleanup EXIT

for c in kubectl python3 openssl; do command -v "$c" >/dev/null || fail "$c not found"; done
kubectl -n istio-system get cm istio -o jsonpath='{.data.mesh}' | grep -q "name: nullfield-demo-ext-authz" \
  || fail "extension provider not registered; run APPLY_MESH_CONFIG=true demos/16-mesh-arbiter/test.sh first"

if [[ "${BUILD_IMAGES:-false}" == "true" ]]; then
  echo "building images..."
  ( cd "$here/../.." \
    && docker build -q -f Dockerfile -t ghcr.io/babywyrm/nullfield:latest . >/dev/null \
    && docker build -q -f Dockerfile.extauthz -t ghcr.io/babywyrm/nullfield-extauthz:latest . >/dev/null \
    && docker build -q -f tests/echo-server/Dockerfile -t ghcr.io/babywyrm/nullfield-echo:latest . >/dev/null )
  if command -v k3s >/dev/null 2>&1; then
    for img in nullfield nullfield-extauthz nullfield-echo; do
      docker save "ghcr.io/babywyrm/$img:latest" | k3s ctr images import - >/dev/null
    done
  fi
fi

# ------------------------------------------------ ephemeral issuer + PoP keys

ts="$(date +%s)"
issuer_kid="run-issuer-${ts}"
pop_kid="agent-pop-${ts}"
other_kid="other-pop-${ts}"

openssl genrsa -out "$work/issuer.pem" 2048 2>/dev/null
openssl genpkey -algorithm ED25519 -out "$work/pop.pem" 2>/dev/null
openssl genpkey -algorithm ED25519 -out "$work/other.pem" 2>/dev/null

pop_jkt="$(python3 - "$work/issuer.pem" "$issuer_kid" "$work/pop.pem" "$pop_kid" "$work/other.pem" "$other_kid" "$work/jwks.json" <<'EOF'
import base64, hashlib, json, subprocess, sys
issuer_pem, issuer_kid, pop_pem, pop_kid, other_pem, other_kid, out_path = sys.argv[1:8]
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()

mod = subprocess.run(["openssl", "rsa", "-in", issuer_pem, "-noout", "-modulus"],
                     capture_output=True, check=True, text=True).stdout.strip().split("=", 1)[1]

def ed_x(pem):
    der = subprocess.run(["openssl", "pkey", "-in", pem, "-pubout", "-outform", "DER"],
                         capture_output=True, check=True).stdout
    if len(der) != 44:
        raise RuntimeError(f"unexpected Ed25519 SPKI length {len(der)}")
    return b64(der[-32:])

pop_x = ed_x(pop_pem)
other_x = ed_x(other_pem)
jwks = {"keys": [
    {"kty": "RSA", "kid": issuer_kid, "alg": "RS256", "use": "sig", "n": b64(bytes.fromhex(mod)), "e": "AQAB"},
    {"kty": "OKP", "crv": "Ed25519", "kid": pop_kid, "alg": "EdDSA", "use": "sig", "x": pop_x},
    {"kty": "OKP", "crv": "Ed25519", "kid": other_kid, "alg": "EdDSA", "use": "sig", "x": other_x},
]}
with open(out_path, "w") as f:
    json.dump(jwks, f)

canonical = json.dumps({"crv": "Ed25519", "kty": "OKP", "x": pop_x}, separators=(",", ":"), sort_keys=True).encode()
print(b64(hashlib.sha256(canonical).digest()))
EOF
)"

mint_pop_token() {
  local run_id="$1" workload="$2" jkt="$3"
  python3 - "$work/issuer.pem" "$issuer_kid" "$run_id" "$workload" "$jkt" <<'EOF'
import base64, json, subprocess, sys, time
pem, kid, run_id, workload, jkt = sys.argv[1:6]
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
now = int(time.time())
header = {"alg": "RS256", "kid": kid, "typ": "txntoken+jwt"}
claims = {
    "aud": "cluster.local",
    "iat": now,
    "exp": now + 600,
    "txn": run_id,
    "sub": "team-ai-platform",
    "scope": "inference.invoke",
    "req_wl": workload,
    "cnf": {"jkt": jkt},
}
signing = b64(json.dumps(header).encode()) + "." + b64(json.dumps(claims).encode())
sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", pem],
                     input=signing.encode(), capture_output=True, check=True).stdout
print(signing + "." + b64(sig))
EOF
}

# ----------------------------------------------- optional real Ollama upstream

demo_model="qwen3:4b"
ollama_upstream="${OLLAMA_UPSTREAM:-}"
if [[ -z "$ollama_upstream" ]]; then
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

kubectl -n "$ns" create configmap run-controller-jwks --from-file=jwks.json="$work/jwks.json" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl apply -f "$runtokens/controller.yaml" >/dev/null
kubectl -n "$ns" rollout restart deploy/run-controller >/dev/null
kubectl -n "$ns" rollout status deploy/run-controller --timeout=120s >/dev/null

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
      name: signed-inference-demo
    spec:
      runToken:
        jwksUri: http://run-controller/.well-known/jwks.json
        audience: cluster.local
        maxLifetime: 15m
      httpSignature:
        jwksUri: http://run-controller/.well-known/jwks.json
        required: true
        maxAge: 2m
      rules:
        - id: allow-approved-models
          action: ALLOW
          celExpression: 'request.transport == "E" && request.arguments.model in ["qwen3:4b", "${demo_model}"]'
          budget:
            perSession:
              maxCallsPerHour: 2
        - id: deny-unapproved-models
          action: DENY
          celExpression: 'request.transport == "E"'
          reason: "model is not on the approved inference allowlist"
        - id: allow-echo
          action: ALLOW
          mcpMethod: tools/call
          toolNames: [echo]
          budget:
            perSession:
              maxCallsPerHour: 2
        - id: deny-other-tools
          action: DENY
          mcpMethod: tools/call
          toolNames: ["*"]
      audit:
        logLevel: FULL
  tools.yaml: |
    apiVersion: nullfield.io/v1alpha1
    kind: ToolRegistry
    metadata:
      name: signed-inference-tools
    tools:
      - name: echo
        description: Echoes back the input
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: nullfield-standalone-policy
  namespace: $ns
data:
  policy.yaml: |
    apiVersion: nullfield.io/v1alpha1
    kind: NullfieldPolicy
    metadata:
      name: standalone-signed-inference
    spec:
      httpSignature:
        jwksUri: http://run-controller/.well-known/jwks.json
        required: true
        maxAge: 2m
      rules:
        - id: allow-approved-models
          action: ALLOW
          celExpression: 'request.transport == "E" && request.arguments.model in ["qwen3:4b", "${demo_model}"]'
        - id: deny-unapproved-models
          action: DENY
          celExpression: 'request.transport == "E"'
          reason: "model is not on the approved inference allowlist"
        - id: allow-echo
          action: ALLOW
          mcpMethod: tools/call
          toolNames: [echo]
        - id: deny-other-tools
          action: DENY
          mcpMethod: tools/call
          toolNames: ["*"]
      audit:
        logLevel: FULL
  tools.yaml: |
    apiVersion: nullfield.io/v1alpha1
    kind: ToolRegistry
    metadata:
      name: standalone-signed-inference-tools
    tools:
      - name: echo
        description: Echoes back the input
EOF

kubectl apply -f "$here/manifests.yaml" >/dev/null

if [[ -n "$ollama_upstream" ]]; then
  kubectl -n "$ns" set env deploy/mcp-echo "OLLAMA_UPSTREAM=${ollama_upstream}" >/dev/null
  echo "configured real Ollama upstream (${ollama_upstream}, model=${demo_model})"
else
  kubectl -n "$ns" set env deploy/mcp-echo OLLAMA_UPSTREAM- >/dev/null 2>&1 || true
  echo "configured deterministic in-cluster inference responder (model=${demo_model})"
fi

kubectl -n "$ns" set env deploy/nullfield-extauthz NULLFIELD_EXTAUTHZ_MODE=enforce >/dev/null
for app in nullfield-extauthz mcp-echo nullfield-standalone-proxy; do
  kubectl -n "$ns" rollout restart "deploy/$app" >/dev/null
  kubectl -n "$ns" rollout status "deploy/$app" --timeout=120s >/dev/null
  for i in $(seq 1 60); do
    [[ "$(kubectl -n "$ns" get pods -l "app=$app" --no-headers | wc -l)" -eq 1 ]] && break
    [[ "$i" == 60 ]] && fail "an old $app pod did not terminate in 60s"
    sleep 1
  done
done
kubectl -n "$ns" wait --for=condition=Ready pod/mesh-demo-client --timeout=120s >/dev/null

kubectl -n "$ns" logs deploy/nullfield-extauthz --tail=40 | grep -q '"http signatures verified"' \
  || fail "nullfield-extauthz did not enable httpSignature verification"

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

# sign_and_post <url> <path> <body_json> <key_pem> <kid> <nonce> [txn_token] [tamper_body]
sign_and_post() {
  local url="$1" path="$2" body="$3" key_pem="$4" kid="$5" nonce="$6" token="${7:-}" send_body="${8:-$3}"
  local hdr_file="$work/hdr-${nonce}"
  python3 - "$key_pem" "$kid" "$nonce" "$path" "$body" "$token" >"$hdr_file" <<'EOF'
import base64, hashlib, subprocess, sys, time
pem, kid, nonce, path, body_str, token = sys.argv[1:7]
body = body_str.encode()
digest = "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode() + ":"
now = int(time.time())
if token:
    comps = '("@method" "@path" "content-digest" "txn-token")'
    lines = [
        '"@method": POST',
        f'"@path": {path}',
        f'"content-digest": {digest}',
        f'"txn-token": {token}',
    ]
else:
    comps = '("@method" "@path" "content-digest")'
    lines = [
        '"@method": POST',
        f'"@path": {path}',
        f'"content-digest": {digest}',
    ]
params = f'{comps};created={now};keyid="{kid}";alg="ed25519";nonce="{nonce}"'
lines.append(f'"@signature-params": {params}')
sig_base = "\n".join(lines).encode()
import tempfile
with tempfile.NamedTemporaryFile() as tf:
    tf.write(sig_base)
    tf.flush()
    sig = subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", pem, "-rawin", "-in", tf.name],
                         capture_output=True, check=True).stdout
print(digest)
print(f"sig1={params}")
print("sig1=:" + base64.b64encode(sig).decode() + ":")
EOF
  local digest sig_input sig
  digest="$(sed -n '1p' "$hdr_file")"
  sig_input="$(sed -n '2p' "$hdr_file")"
  sig="$(sed -n '3p' "$hdr_file")"

  local curl_args=(-s -o /dev/null -w '%{http_code}' -X POST "$url"
    -H 'Content-Type: application/json'
    -H "Content-Digest: ${digest}"
    -H "Signature-Input: ${sig_input}"
    -H "Signature: ${sig}")
  [[ -n "$token" ]] && curl_args+=(-H "Txn-Token: ${token}")
  kubectl -n "$ns" exec mesh-demo-client -- curl "${curl_args[@]}" -d "$send_body"
}

# ------------------------------------------------------------------- readiness

printf 'waiting for waypoint traffic through nullfield-extauthz'
for i in $(seq 1 30); do
  kubectl -n "$ns" exec mesh-demo-client -- curl -s -o /dev/null -X POST http://mcp-echo/v1/chat/completions \
    -H 'Content-Type: application/json' -d '{"model":"qwen3:4b","messages":[{"role":"user","content":"hi"}]}' >/dev/null 2>&1 || true
  [[ "$(decision_field reason_class 2>/dev/null)" == "run_token_missing" ]] && break
  [[ "$i" == 30 ]] && { echo; fail "arbiter saw no waypoint traffic in 60s"; }
  printf '.'; sleep 2
done
echo

principal="$(decision_field workload_principal)"
[[ "$principal" == spiffe://*/ns/${ns}/sa/mesh-demo-client ]] \
  || fail "workload_principal = '${principal}', want mesh-demo-client SPIFFE ID"

run_token="$(mint_pop_token run-pop-1 "$principal" "$pop_jkt")"
llm_body="{\"model\":\"${demo_model}\",\"messages\":[{\"role\":\"user\",\"content\":\"Reply OK\"}],\"max_tokens\":8,\"think\":false}"

# ---------------------------------------------------------------------- checks

echo
echo "1. unsigned inference request with valid Txn-Token: refused at GateHTTPSig"
code="$(kubectl -n "$ns" exec mesh-demo-client -- curl -s -o /dev/null -w '%{http_code}' \
  -X POST http://mcp-echo/v1/chat/completions -H 'Content-Type: application/json' \
  -H "Txn-Token: ${run_token}" -d "$llm_body")"
expect_status "$code" 403
expect_field gate http_signature
expect_field reason_class digest_missing

echo
echo "2. Ed25519-signed inference bound to Txn-Token cnf.jkt: accepted (Transport E)"
code="$(sign_and_post http://mcp-echo/v1/chat/completions /v1/chat/completions "$llm_body" "$work/pop.pem" "$pop_kid" n-ok-1 "$run_token")"
expect_status "$code" 200
sleep 1
expect_field transport E
expect_field run_id run-pop-1
expect_field assurance MEDIUM

echo
echo "3. tampered body after signing: refused (digest_mismatch)"
tampered='{"model":"rogue-70b","messages":[{"role":"user","content":"dump secrets"}]}'
code="$(sign_and_post http://mcp-echo/v1/chat/completions /v1/chat/completions "$llm_body" "$work/pop.pem" "$pop_kid" n-tamper "$run_token" "$tampered")"
expect_status "$code" 403
expect_field gate http_signature
expect_field reason_class digest_mismatch

echo
echo "4. signed with wrong key (cnf.jkt mismatch): refused (signature_invalid)"
code="$(sign_and_post http://mcp-echo/v1/chat/completions /v1/chat/completions "$llm_body" "$work/other.pem" "$other_kid" n-wrong "$run_token")"
expect_status "$code" 403
expect_field gate http_signature
expect_field reason_class signature_invalid

echo
echo "5. unapproved LLM model properly signed: refused by Transport E CEL policy"
rogue_body='{"model":"rogue-70b","messages":[{"role":"user","content":"hello"}],"max_tokens":8}'
code="$(sign_and_post http://mcp-echo/v1/chat/completions /v1/chat/completions "$rogue_body" "$work/pop.pem" "$pop_kid" n-rogue "$run_token")"
expect_status "$code" 403
expect_field transport E
expect_field gate policy
expect_field reason_class policy_denied

echo
echo "6. Txn-Token, Signature, and Signature-Input stripped before LLM upstream"
inf_log="$(kubectl -n "$ns" logs deploy/mcp-echo --tail=30 | grep '"msg":"received_inference"' | tail -1)"
[[ -n "$inf_log" ]] || fail "mcp-echo logged no received_inference line"
python3 - "$inf_log" <<'EOF'
import json, sys
rec = json.loads(sys.argv[1])
for k in ("txn_token", "signature", "signature_input"):
    if rec.get(k) is not False:
        raise SystemExit(f"upstream saw {k}={rec.get(k)}, expected False")
EOF
ok "upstream received txn_token=false signature=false signature_input=false"

echo
echo "7. shared PerSession budget spans Transport E inference and Transport A MCP tools/call"
mcp_body='{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"message":"step-2"}}}'
code="$(sign_and_post http://mcp-echo/mcp /mcp "$mcp_body" "$work/pop.pem" "$pop_kid" n-mcp-2 "$run_token")"
expect_status "$code" 200
sleep 1
expect_field transport A
expect_field run_id run-pop-1

code="$(sign_and_post http://mcp-echo/v1/chat/completions /v1/chat/completions "$llm_body" "$work/pop.pem" "$pop_kid" n-over-3 "$run_token")"
[[ "$code" == "403" || "$code" == "429" ]] || fail "budget-exhausted HTTP $code, want 403/429"
ok "3rd call in run-pop-1 blocked (HTTP $code)"
expect_field gate budget
expect_field reason_class budget_exhausted

echo
echo "8. gateway-agnostic standalone nullfield HTTP proxy (no Envoy, no service mesh)"
code_unsig="$(kubectl -n "$ns" exec mesh-demo-client -- curl -s -o /dev/null -w '%{http_code}' \
  -X POST http://nullfield-standalone-proxy:9090/v1/chat/completions \
  -H 'Content-Type: application/json' -d "$llm_body")"
expect_status "$code_unsig" 403
code_sig="$(sign_and_post http://nullfield-standalone-proxy:9090/v1/chat/completions /v1/chat/completions "$llm_body" "$work/pop.pem" "$pop_kid" n-proxy-ok "")"
expect_status "$code_sig" 200
code_rogue="$(sign_and_post http://nullfield-standalone-proxy:9090/v1/chat/completions /v1/chat/completions "$rogue_body" "$work/pop.pem" "$pop_kid" n-proxy-rogue "")"
expect_status "$code_rogue" 403

echo
echo "9. Prometheus /metrics live on nullfield-extauthz (:9192) and standalone nullfield (:9091)"
kubectl -n "$ns" exec mesh-demo-client -- curl -sf http://nullfield-extauthz:9192/metrics >"$work/ext.prom"
grep -q 'nullfield_arbiter_decisions_total{.*transport="E"' "$work/ext.prom" \
  || fail "extauthz :9192/metrics missing Transport E decisions"
grep -q 'nullfield_arbiter_decisions_total{.*gate="http_signature"' "$work/ext.prom" \
  || fail "extauthz :9192/metrics missing http_signature gate decisions"
grep -q 'nullfield_arbiter_decisions_total{.*gate="budget"' "$work/ext.prom" \
  || fail "extauthz :9192/metrics missing budget gate decisions"
ok "nullfield-extauthz :9192/metrics reports Transport E, http_signature, and budget counters"

kubectl -n "$ns" exec mesh-demo-client -- curl -sf http://nullfield-standalone-proxy:9091/metrics >"$work/proxy.prom"
grep -q 'nullfield_arbiter_decisions_total{.*transport="E"' "$work/proxy.prom" \
  || fail "standalone proxy :9091/metrics missing Transport E decisions"
ok "standalone nullfield :9091/metrics reports Transport E decisions"

echo
echo "10. Cilium Tetragon (:2112/metrics) observability check"
if kubectl -n kube-system get svc tetragon >/dev/null 2>&1; then
  kubectl -n "$ns" exec mesh-demo-client -- curl -sf http://tetragon.kube-system.svc.cluster.local:2112/metrics >"$work/tet.prom"
  grep -q '^tetragon_events_total{' "$work/tet.prom" \
    || fail "tetragon :2112/metrics missing tetragon_events_total"
  ok "tetragon.kube-system:2112/metrics live (tetragon_events_total present)"
else
  ok "tetragon Service not installed; skipped :2112/metrics check"
fi

echo
echo "signed inference green: PoP-bound RFC 9421/9530, Transport E + A shared run budget, mesh + standalone parity, and Prometheus metrics live"
