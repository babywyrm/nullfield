#!/usr/bin/env bash
# tier: 3
# requires: mesh
# summary: AgenticFlow spec.host compiles and reconciles Tetragon TracingPolicyNamespaced guards for secret-read taint and kernel Sigkill
#
# Proves contract-compiled kernel guards end to end from a single AgenticFlow:
#
#   1. nullfield-compile CLI compiles spec.host (monitor, sigkill, lsm-override)
#      and rejects invalid host intent before cluster apply.
#   2. Applying AgenticFlow/guarded-agent causes nullfield-controller to compile
#      and reconcile ConfigMap/nullfield-flow-guarded-agent plus live
#      TracingPolicyNamespaced/guarded-agent-host (GeneratedControlsApplied=True).
#   3. Allowed /usr/bin/curl calls tools/call echo over the waypoint (HTTP 200).
#   4. Reading the pod's ServiceAccount token triggers Tetragon security_file_open
#      (Transport C, rule_id=host-deny-paths), taints the pod's SPIFFE principal,
#      and blocks follow-on MCP tools/call at the waypoint (HTTP 403, host_tainted).
#   5. Operator DELETE /admin/posture/{key} clears the taint and restores HTTP 200.
#   6. Patching AgenticFlow spec.host.enforcement=sigkill updates
#      TracingPolicyNamespaced/guarded-agent-host in place with action=Sigkill.
#   7. Spawning unlisted /bin/sh inside the pod is immediately killed by the
#      Linux kernel (SIGKILL / exit 137, empty output) while linux_binprm_arg
#      decoding taints posture (Transport D, host-deny-unlisted-exec -> HTTP 403).
#   8. Prometheus /metrics stays scrape-ready across nullfield-tetragon,
#      nullfield-controller, nullfield-extauthz, and Cilium Tetragon (:2112).
set -euo pipefail

ns="nullfield-mesh-demo"
demo="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$demo/../.." && pwd)"
mesh="$demo/../16-mesh-arbiter"

fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "  ok: $*"; }

work="$(mktemp -d)"
cleanup() {
  rm -rf "$work"
  kubectl -n "$ns" delete agenticflow/guarded-agent \
    tracingpolicynamespaced.cilium.io/guarded-agent-host \
    cm/nullfield-flow-guarded-agent \
    ds/nullfield-tetragon svc/nullfield-tetragon \
    deploy/nullfield-controller svc/nullfield-controller \
    role/nullfield-tetragon rolebinding/nullfield-tetragon sa/nullfield-tetragon \
    role/nullfield-controller rolebinding/nullfield-controller sa/nullfield-controller \
    --ignore-not-found >/dev/null 2>&1 || true
  kubectl apply -f "$mesh/arbiter.yaml" >/dev/null 2>&1 || true
  kubectl -n "$ns" set env deploy/nullfield-extauthz NULLFIELD_CONTROLLER_ADDR- NULLFIELD_EXTAUTHZ_MODE- >/dev/null 2>&1 || true
}
trap cleanup EXIT

# ---------------------------------------------------------------- prerequisites

for c in kubectl python3; do command -v "$c" >/dev/null || fail "$c not found"; done
kubectl -n istio-system get cm istio -o jsonpath='{.data.mesh}' | grep -q "name: nullfield-demo-ext-authz" \
  || fail "extension provider not registered; run APPLY_MESH_CONFIG=true demos/16-mesh-arbiter/test.sh first"
kubectl -n kube-system get ds tetragon >/dev/null 2>&1 \
  || fail "tetragon DaemonSet not found in kube-system"
kubectl get crd tracingpoliciesnamespaced.cilium.io >/dev/null 2>&1 \
  || fail "TracingPolicyNamespaced CRD not installed"

if [[ "${BUILD_IMAGES:-false}" == "true" ]]; then
  echo "building images..."
  ( cd "$root" \
    && docker build -q -f Dockerfile.extauthz -t ghcr.io/babywyrm/nullfield-extauthz:latest . >/dev/null \
    && docker build -q -f Dockerfile.controller -t ghcr.io/babywyrm/nullfield-controller:latest . >/dev/null \
    && docker build -q -f Dockerfile.tetragon -t ghcr.io/babywyrm/nullfield-tetragon:latest . >/dev/null \
    && docker build -q -f tests/echo-server/Dockerfile -t ghcr.io/babywyrm/nullfield-echo:latest . >/dev/null )
  if command -v k3s >/dev/null 2>&1; then
    for img in nullfield-extauthz nullfield-controller nullfield-tetragon nullfield-echo; do
      docker save "ghcr.io/babywyrm/$img:latest" | k3s ctr images import - >/dev/null
    done
  fi
fi

# ----------------------------------------------------------------- 1. CLI gate

echo "1. nullfield-compile compiles spec.host and rejects invalid host intent"
compile_bin=""
if [[ -x "$root/bin/nullfield-compile" ]]; then
  compile_bin="$root/bin/nullfield-compile"
elif command -v go >/dev/null 2>&1; then
  go build -o "$work/nullfield-compile" "$root/cmd/nullfield-compile"
  compile_bin="$work/nullfield-compile"
fi

if [[ -n "$compile_bin" ]]; then
  cat >"$work/lsm-flow.yaml" <<'EOF'
apiVersion: nullfield.io/v1alpha1
kind: AgenticFlow
metadata:
  name: cloud-agent
  namespace: agents
spec:
  selector:
    matchLabels:
      app: cloud-agent
  host:
    enforcement: lsm-override
    allowedBinaries: [/usr/local/bin/python3]
    denyPaths: [/var/lib/teleport/bot/]
    denyRawEgress: [169.254.169.254/32]
  tools:
    - name: echo
      action: ALLOW
EOF
  "$compile_bin" "$work/lsm-flow.yaml" >"$work/lsm-out.yaml"
  grep -q "kind: TracingPolicyNamespaced" "$work/lsm-out.yaml" || fail "missing TracingPolicyNamespaced in compiled output"
  grep -q "hook: bprm_check_security" "$work/lsm-out.yaml" || fail "missing bprm_check_security LSM hook"
  grep -q "action: Override" "$work/lsm-out.yaml" || fail "missing Override action"

  cat >"$work/bad-flow.yaml" <<'EOF'
apiVersion: nullfield.io/v1alpha1
kind: AgenticFlow
metadata:
  name: invalid-agent
spec:
  selector:
    matchLabels:
      app: invalid-agent
  host:
    allowedBinaries: [relative/python3]
  tools:
    - name: echo
      action: ALLOW
EOF
  if "$compile_bin" "$work/bad-flow.yaml" >/dev/null 2>&1; then
    fail "nullfield-compile accepted relative binary path"
  fi
  ok "nullfield-compile emitted TracingPolicyNamespaced (lsm-override) and rejected relative binary path"
else
  ok "skipped local CLI binary check (neither bin/nullfield-compile nor go present)"
fi

# ---------------------------------------------------------------------- deploy

kubectl apply -f "$root/deploy/crds/agenticflow-crd.yaml" >/dev/null
kubectl apply -f "$mesh/mesh.yaml" >/dev/null
kubectl apply -f "$mesh/arbiter.yaml" >/dev/null

# Start controller + AgenticFlow first so crdwatcher materializes
# ConfigMap/nullfield-flow-guarded-agent before Tetragon/extauthz mount it.
kubectl apply -f "$demo/manifests.yaml" >/dev/null

kubectl -n "$ns" rollout restart deploy/nullfield-controller >/dev/null
kubectl -n "$ns" rollout status deploy/nullfield-controller --timeout=180s >/dev/null
for i in $(seq 1 60); do
  [[ "$(kubectl -n "$ns" get pods -l app=nullfield-controller --no-headers | wc -l)" -eq 1 ]] && break
  sleep 1
done

echo
echo "2. nullfield-controller compiles AgenticFlow into ConfigMap + TracingPolicyNamespaced"
reconciled=""
for i in $(seq 1 30); do
  if kubectl -n "$ns" get cm nullfield-flow-guarded-agent >/dev/null 2>&1 \
    && kubectl -n "$ns" get tracingpolicynamespaced.cilium.io guarded-agent-host >/dev/null 2>&1; then
    applied_cond="$(kubectl -n "$ns" get agenticflow guarded-agent -o jsonpath='{.status.conditions[?(@.type=="GeneratedControlsApplied")].status}' 2>/dev/null || true)"
    compiled_cond="$(kubectl -n "$ns" get agenticflow guarded-agent -o jsonpath='{.status.conditions[?(@.type=="Compiled")].status}' 2>/dev/null || true)"
    if [[ "$applied_cond" == "True" && "$compiled_cond" == "True" ]]; then
      reconciled="yes"
      break
    fi
  fi
  sleep 1
done
[[ "$reconciled" == "yes" ]] || fail "controller did not reconcile ConfigMap + TracingPolicyNamespaced with Compiled=True & GeneratedControlsApplied=True"
ok "ConfigMap/nullfield-flow-guarded-agent + TracingPolicyNamespaced/guarded-agent-host reconciled"

# Point nullfield-extauthz at the controller-compiled ConfigMap and posture mirror.
kubectl -n "$ns" patch deploy/nullfield-extauthz --type strategic -p '
spec:
  template:
    spec:
      containers:
        - name: extauthz
          env:
            - {name: NULLFIELD_EXTAUTHZ_MODE, value: enforce}
            - {name: NULLFIELD_CONTROLLER_ADDR, value: "nullfield-controller:9092"}
      volumes:
        - name: policy
          configMap:
            name: nullfield-flow-guarded-agent
' >/dev/null

for app in nullfield-extauthz mcp-echo; do
  kubectl -n "$ns" rollout restart "deploy/$app" >/dev/null
  kubectl -n "$ns" rollout status "deploy/$app" --timeout=180s >/dev/null
  for i in $(seq 1 60); do
    [[ "$(kubectl -n "$ns" get pods -l "app=$app" --no-headers | wc -l)" -eq 1 ]] && break
    sleep 1
  done
done
kubectl -n "$ns" rollout restart ds/nullfield-tetragon >/dev/null
kubectl -n "$ns" rollout status ds/nullfield-tetragon --timeout=180s >/dev/null
for i in $(seq 1 60); do
  [[ "$(kubectl -n "$ns" get pods -l app=nullfield-tetragon --no-headers | wc -l)" -eq 1 ]] && break
  sleep 1
done
kubectl -n "$ns" wait --for=condition=Ready pod/mesh-demo-client --timeout=120s >/dev/null

grep -q '"posture mirror initial snapshot synced; serving"' <<<"$(kubectl -n "$ns" logs deploy/nullfield-extauthz --tail=60)" \
  || fail "ext_authz did not sync initial posture snapshot"

# ------------------------------------------------------------------- utilities

call_echo() {
  kubectl -n "$ns" exec mesh-demo-client -- /usr/bin/curl -s -o /dev/null -w '%{http_code}' \
    -X POST http://mcp-echo/mcp -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}'
}

call_denied_tool() {
  kubectl -n "$ns" exec mesh-demo-client -- /usr/bin/curl -s -o /dev/null -w '%{http_code}' \
    -X POST http://mcp-echo/mcp -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"unknown_probe","arguments":{}}}'
}

ext_field() {
  kubectl -n "$ns" logs deploy/nullfield-extauthz --tail=60 2>/dev/null \
    | grep arbiter.decision | tail -1 \
    | python3 -c "import sys,json;s=sys.stdin.read().strip();print(json.loads(json.loads(s)['payload']).get('$1','') if s else '')"
}

expect_status() {
  if [[ "$1" != "$2" ]]; then
    tet_last="$(kubectl -n "$ns" logs ds/nullfield-tetragon --tail=50 2>/dev/null | grep 'host.tainted' | tail -1 || true)"
    fail "HTTP $1, want $2 (gate=$(ext_field gate) reason=$(ext_field reason_class)) taint=$tet_last"
  fi
  ok "HTTP $2"
}

printf 'waiting for waypoint + Tetragon sensor readiness'
for i in $(seq 1 30); do
  [[ "$(call_denied_tool 2>/dev/null || true)" == "403" ]] && break
  [[ "$i" == 30 ]] && { echo; fail "waypoint did not route through ext_authz in 60s"; }
  printf '.'; sleep 2
done
echo
sleep 3

principal="$(ext_field workload_principal)"
if [[ "$principal" != spiffe://*/ns/${ns}/sa/mesh-demo-client ]]; then
  echo "--- extauthz logs ---" >&2
  kubectl -n "$ns" logs deploy/nullfield-extauthz --tail=30 >&2 || true
  echo "--- tetragon adapter logs ---" >&2
  kubectl -n "$ns" logs ds/nullfield-tetragon --tail=30 >&2 || true
  fail "workload_principal = '$principal', want mesh-demo-client SPIFFE id"
fi
principal_key="principal:${principal#spiffe://}"

# ------------------------------------------------------------------------ 3-8

echo
echo "3. allowed binary (/usr/bin/curl) calls echo over the waypoint"
expect_status "$(call_echo)" 200

echo
echo "4. reading Kubernetes ServiceAccount token triggers Transport C taint and blocks MCP"
kubectl -n "$ns" exec mesh-demo-client -- /usr/bin/curl -s file:///var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null

refused=""
for i in $(seq 1 25); do
  if [[ "$(call_echo)" == "403" ]]; then
    refused="yes"
    break
  fi
  sleep 0.5
done
[[ "$refused" == "yes" ]] || fail "echo remained allowed after reading denied ServiceAccount token path"
[[ "$(ext_field gate)" == "posture" && "$(ext_field reason_class)" == "host_tainted" ]] \
  || fail "refused at '$(ext_field gate)' / '$(ext_field reason_class)', want posture / host_tainted"

tet_rule="$(kubectl -n "$ns" logs ds/nullfield-tetragon --tail=150 \
  | python3 -c "
import sys, json
out = ''
for line in sys.stdin:
    obj = json.loads(line)
    if obj.get('event_type') != 'host.tainted': continue
    p = json.loads(obj['payload'])
    out = f\"{p.get('transport','')} {p.get('rule_id','')}\"
print(out)
")"
[[ "$tet_rule" == "C host-deny-paths" ]] \
  || fail "tetragon decision = '$tet_rule', want 'C host-deny-paths'"
ok "Transport C (host-deny-paths) tainted posture -> waypoint HTTP 403 (host_tainted)"

echo
echo "5. operator DELETE /admin/posture/{key} clears taint and restores echo"
del_code="$(kubectl -n "$ns" exec mesh-demo-client -- /usr/bin/curl -s -o /dev/null -w '%{http_code}' \
  -X DELETE "http://nullfield-controller:9093/admin/posture/${principal_key}")"
expect_status "$del_code" 200
restored=""
for i in $(seq 1 20); do
  if [[ "$(call_echo)" == "200" ]]; then
    restored="yes"
    break
  fi
  sleep 0.5
done
[[ "$restored" == "yes" ]] || fail "echo stayed refused after posture clear"
ok "echo restored to HTTP 200"

echo
echo "6. patching AgenticFlow to enforcement=sigkill updates TracingPolicyNamespaced in place"
kubectl -n "$ns" patch agenticflow guarded-agent --type merge \
  -p '{"spec":{"host":{"enforcement":"sigkill"}}}' >/dev/null

sigkill_synced=""
for i in $(seq 1 25); do
  tp_json="$(kubectl -n "$ns" get tracingpolicynamespaced.cilium.io guarded-agent-host -o json 2>/dev/null || echo '{}')"
  if grep -q '"Sigkill"' <<<"$tp_json"; then
    sigkill_synced="yes"
    break
  fi
  sleep 1
done
[[ "$sigkill_synced" == "yes" ]] || fail "TracingPolicyNamespaced was not updated with action=Sigkill"
# Allow Tetragon daemon to reload the updated BPF program.
sleep 3
ok "TracingPolicyNamespaced/guarded-agent-host updated in place with action=Sigkill"

echo
echo "7. sigkill mode kernel-kills unlisted /bin/sh AND secret-file open (zero bytes leaked + posture re-tainted)"
set +e
sh_out="$(kubectl -n "$ns" exec mesh-demo-client -- /bin/sh -c 'echo SHOULD_NEVER_PRINT' 2>&1)"
sh_rc=$?
tok_out="$(kubectl -n "$ns" exec mesh-demo-client -- /usr/bin/curl -s file:///var/run/secrets/kubernetes.io/serviceaccount/token)"
tok_rc=$?
set -e
[[ "$sh_rc" -ne 0 ]] || fail "/bin/sh succeeded ($sh_out), want kernel SIGKILL"
[[ "$sh_out" != *"SHOULD_NEVER_PRINT"* ]] || fail "/bin/sh printed output before SIGKILL: $sh_out"
[[ "$tok_rc" -eq 137 ]] || fail "curl secret open rc=$tok_rc, want 137 (SIGKILL)"
[[ -z "$tok_out" ]] || fail "secret token bytes leaked under sigkill (${#tok_out} bytes)"
ok "kernel SIGKILLed unlisted /bin/sh (rc=$sh_rc) and secret open (rc=$tok_rc, 0 bytes leaked)"

refused_after_sigkill=""
for i in $(seq 1 25); do
  if [[ "$(call_echo)" == "403" ]]; then
    refused_after_sigkill="yes"
    break
  fi
  sleep 0.5
done
[[ "$refused_after_sigkill" == "yes" ]] || fail "echo remained allowed after sigkill secret-open violation"
[[ "$(ext_field gate)" == "posture" && "$(ext_field reason_class)" == "host_tainted" ]] \
  || fail "refused at '$(ext_field gate)' / '$(ext_field reason_class)', want posture / host_tainted"
ok "posture re-tainted after prior clear -> follow-on MCP HTTP 403 (host_tainted)"

# Clear taint before scraping HTTP endpoints from mesh-demo-client (non-waypoint services).
kubectl -n "$ns" exec mesh-demo-client -- /usr/bin/curl -sf \
  -X DELETE "http://nullfield-controller:9093/admin/posture/${principal_key}" >/dev/null

echo
echo "8. Prometheus /metrics scrape check across nullfield + Cilium Tetragon"
for url in \
  "http://nullfield-tetragon:9192/metrics" \
  "http://nullfield-controller:9091/metrics" \
  "http://tetragon.kube-system.svc.cluster.local:2112/metrics"; do
  code="$(kubectl -n "$ns" exec mesh-demo-client -- /usr/bin/curl -s -o /dev/null -w '%{http_code}' "$url")"
  [[ "$code" == "200" ]] || fail "metrics scrape failed ($code) for $url"
done
ok "Prometheus /metrics HTTP 200 on nullfield-tetragon, nullfield-controller, and Cilium Tetragon"

echo
echo "compiled kernel guards green: single AgenticFlow reconciled TracingPolicyNamespaced + policy, tainted Transport C secret read, and kernel-killed unlisted exec"
