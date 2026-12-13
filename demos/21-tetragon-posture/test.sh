#!/usr/bin/env bash
# tier: 3
# requires: mesh
# summary: kernel exec inside a pod taints its SPIFFE principal via Tetragon and fails closed at the waypoint
#
# Continuous host posture across the multi-node topology:
#   Tetragon eBPF -> nullfield-tetragon DaemonSet -> nullfield-controller PostureSync
#                 -> nullfield-extauthz Mirror -> Istio ambient waypoint
#
# Proves against real kernel eBPF events and real Envoy waypoint traffic:
#
#   1. Clean workload calls tools/call echo over the waypoint (HTTP 200).
#   2. In observe mode, spawning a shell inside the pod logs counterfactual=DENY
#      with attester=tetragon-ebpf and leaves MCP traffic allowed (HTTP 200).
#   3. In enforce mode, spawning a shell taints the pod's SPIFFE principal and
#      the next tools/call echo fails closed at GatePosture (HTTP 403, host_tainted).
#   4. Duplicate shell execs within the taint window emit one host.tainted event.
#   5. One HostTainted Kubernetes Event is attached to ServiceAccount/mesh-demo-client.
#   6. One HMAC-signed host.tainted webhook post is verified by signal-receiver.
#   7. nullfield-controller /admin/posture lists the active taint.
#   8. Operator DELETE /admin/posture/{key} clears the taint across WatchTaints
#      and restores MCP traffic (HTTP 200).
set -euo pipefail

ns="nullfield-mesh-demo"
demo="$(cd "$(dirname "$0")" && pwd)"
mesh="$demo/../16-mesh-arbiter"
signals="$demo/../19-signals"

fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "  ok: $*"; }

work="$(mktemp -d)"
cleanup() {
  rm -rf "$work"
  kubectl -n "$ns" set env deploy/nullfield-extauthz NULLFIELD_CONTROLLER_ADDR- NULLFIELD_EXTAUTHZ_MODE- >/dev/null 2>&1 || true
  kubectl -n "$ns" delete ds/nullfield-tetragon deploy/nullfield-controller svc/nullfield-controller \
    role/nullfield-tetragon rolebinding/nullfield-tetragon sa/nullfield-tetragon \
    --ignore-not-found >/dev/null 2>&1 || true
}
trap cleanup EXIT

# ---------------------------------------------------------------- prerequisites

for c in kubectl python3 openssl; do command -v "$c" >/dev/null || fail "$c not found"; done
kubectl -n istio-system get cm istio -o jsonpath='{.data.mesh}' | grep -q "name: nullfield-demo-ext-authz" \
  || fail "extension provider not registered; run APPLY_MESH_CONFIG=true demos/16-mesh-arbiter/test.sh first"
kubectl -n kube-system get ds tetragon >/dev/null 2>&1 \
  || fail "tetragon DaemonSet not found in kube-system"

if [[ "${BUILD_IMAGES:-false}" == "true" ]]; then
  echo "building images..."
  ( cd "$demo/../.." \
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

# ---------------------------------------------------------------------- deploy

kubectl apply -f "$mesh/mesh.yaml" >/dev/null
kubectl apply -f "$mesh/arbiter.yaml" >/dev/null
kubectl -n "$ns" create configmap signal-receiver --from-file=receiver.py="$signals/receiver.py" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null

openssl rand -hex 32 >"$work/secret"
kubectl -n "$ns" create secret generic signal-webhook --from-file=secret="$work/secret" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null

kubectl apply -f "$demo/manifests.yaml" >/dev/null

kubectl -n "$ns" patch deploy/nullfield-extauthz --type strategic -p '
spec:
  template:
    spec:
      containers:
        - name: extauthz
          env:
            - {name: NULLFIELD_EXTAUTHZ_MODE, value: enforce}
            - {name: NULLFIELD_CONTROLLER_ADDR, value: "nullfield-controller:9092"}
' >/dev/null

for app in nullfield-controller signal-receiver nullfield-extauthz mcp-echo; do
  kubectl -n "$ns" rollout restart "deploy/$app" >/dev/null
  kubectl -n "$ns" rollout status "deploy/$app" --timeout=180s >/dev/null
  for i in $(seq 1 60); do
    [[ "$(kubectl -n "$ns" get pods -l "app=$app" --no-headers | wc -l)" -eq 1 ]] && break
    [[ "$i" == 60 ]] && fail "an old $app pod did not terminate in 60s"
    sleep 1
  done
done
kubectl -n "$ns" rollout restart ds/nullfield-tetragon >/dev/null
kubectl -n "$ns" rollout status ds/nullfield-tetragon --timeout=180s >/dev/null
kubectl -n "$ns" wait --for=condition=Ready pod/mesh-demo-client --timeout=120s >/dev/null

ext_log="$(kubectl -n "$ns" logs deploy/nullfield-extauthz --tail=60)"
grep -q '"posture mirror initial snapshot synced; serving"' <<<"$ext_log" \
  || fail "ext_authz did not sync initial posture snapshot from controller"

echo "deployed to $ns (controller + WatchTaints mirror + nullfield-tetragon DaemonSet)"

# ------------------------------------------------------------------- utilities

call_echo() {
  kubectl -n "$ns" exec mesh-demo-client -- curl -s -o /dev/null -w '%{http_code}' \
    -X POST http://mcp-echo/mcp -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}'
}

call_denied_tool() {
  kubectl -n "$ns" exec mesh-demo-client -- curl -s -o /dev/null -w '%{http_code}' \
    -X POST http://mcp-echo/mcp -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"unknown_probe","arguments":{}}}'
}

ext_field() {
  kubectl -n "$ns" logs deploy/nullfield-extauthz --tail=60 2>/dev/null \
    | grep arbiter.decision | tail -1 \
    | python3 -c "import sys,json;print(json.loads(json.loads(sys.stdin.read())['payload']).get('$1',''))"
}

expect_status() {
  [[ "$1" == "$2" ]] || fail "HTTP $1, want $2"
  ok "HTTP $2"
}

# ------------------------------------------------------------------- readiness

printf 'waiting for waypoint + Tetragon stream readiness'
for i in $(seq 1 30); do
  [[ "$(call_denied_tool 2>/dev/null || true)" == "403" ]] && break
  [[ "$i" == 30 ]] && { echo; fail "waypoint did not route through ext_authz in 60s"; }
  printf '.'; sleep 2
done
echo

principal="$(ext_field workload_principal)"
[[ "$principal" == spiffe://*/ns/${ns}/sa/mesh-demo-client ]] \
  || fail "workload_principal = '${principal}', want mesh-demo-client SPIFFE id"
principal_key="principal:${principal#spiffe://}"

# Give nullfield-tetragon a moment to finish opening the Tetragon GetEvents stream.
sleep 2

# ------------------------------------------------------------------------ 1-8

echo
echo "1. clean workload calls echo over the waypoint"
expect_status "$(call_echo)" 200

echo
echo "2. observe mode logs counterfactual DENY on shell exec without tainting"
kubectl -n "$ns" exec mesh-demo-client -- /bin/sh -c true
obs_seen=""
for i in $(seq 1 20); do
  if kubectl -n "$ns" logs ds/nullfield-tetragon --tail=100 2>/dev/null \
    | grep arbiter.decision | grep -q 'counterfactual.*DENY'; then
    obs_seen="yes"
    break
  fi
  sleep 1
done
[[ "$obs_seen" == "yes" ]] || fail "nullfield-tetragon did not log counterfactual=DENY on /bin/sh exec"
tet_attester="$(kubectl -n "$ns" logs ds/nullfield-tetragon --tail=100 \
  | grep arbiter.decision | grep 'counterfactual.*DENY' | tail -1 \
  | python3 -c "import sys,json;p=json.loads(json.loads(sys.stdin.read())['payload']);print(p.get('attester',''),p.get('transport',''))")"
[[ "$tet_attester" == "tetragon-ebpf D" ]] \
  || fail "attester/transport = '$tet_attester', want 'tetragon-ebpf D'"
ok "counterfactual=DENY, attester=tetragon-ebpf, transport=D"
expect_status "$(call_echo)" 200

echo
echo "3. enforce mode taints posture on shell exec and refuses follow-on MCP calls"
event_mark="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
kubectl -n "$ns" set env ds/nullfield-tetragon NULLFIELD_TETRAGON_MODE=enforce >/dev/null
kubectl -n "$ns" rollout status ds/nullfield-tetragon --timeout=180s >/dev/null
for i in $(seq 1 60); do
  [[ "$(kubectl -n "$ns" get pods -l app=nullfield-tetragon --no-headers | wc -l)" -eq 1 ]] && break
  sleep 1
done
sleep 3

# Execute twice inside the taint window to verify signal deduplication.
kubectl -n "$ns" exec mesh-demo-client -- /bin/sh -c true
kubectl -n "$ns" exec mesh-demo-client -- /bin/sh -c true

refused=""
for i in $(seq 1 20); do
  if [[ "$(call_echo)" == "403" ]]; then
    refused="yes"
    break
  fi
  sleep 0.5
done
[[ "$refused" == "yes" ]] || fail "echo remained allowed after enforce-mode shell exec"
[[ "$(ext_field gate)" == "posture" && "$(ext_field reason_class)" == "host_tainted" ]] \
  || fail "refused at '$(ext_field gate)' / '$(ext_field reason_class)', want posture / host_tainted"
ok "HTTP 403 at gate=posture, reason_class=host_tainted"

echo
echo "4. duplicate shell execs emit a single host.tainted event"
sleep 2
taints="$(kubectl -n "$ns" logs ds/nullfield-tetragon --tail=200 | grep -c '"event_type":"host.tainted"' || true)"
[[ "$taints" == "1" ]] || fail "$taints host.tainted events, want 1"
ok "one host.tainted event across two shell execs"

echo
echo "5. Kubernetes Event (HostTainted) attached to ServiceAccount/mesh-demo-client"
kevents="$(kubectl -n "$ns" get events.events.k8s.io --field-selector reason=HostTainted -o json \
  | python3 -c "
import sys, json
items = [e for e in json.load(sys.stdin)['items']
         if e.get('eventTime','') >= '$event_mark']
for e in items:
    r = e['regarding']
    print(r['kind'], r['name'])
")"
[[ "$kevents" == "ServiceAccount mesh-demo-client" ]] \
  || fail "HostTainted Events since $event_mark: '$kevents', want 'ServiceAccount mesh-demo-client'"
ok "one HostTainted Event regarding ServiceAccount/mesh-demo-client"

echo
echo "6. signed host.tainted webhook verified by receiver"
verified="$(kubectl -n "$ns" logs deploy/signal-receiver --tail=50 | grep '"verified"' | grep -c '"host.tainted"' || true)"
[[ "$verified" == "1" ]] || fail "$verified verified host.tainted webhook posts, want 1"
ok "receiver verified one host.tainted webhook post"

echo
echo "7. controller /admin/posture lists the active taint"
active="$(kubectl -n "$ns" exec mesh-demo-client -- curl -sf http://nullfield-controller:9093/admin/posture)"
python3 -c "
import json, sys
items = json.loads(sys.argv[1])
keys = [x['key'] for x in items]
assert sys.argv[2] in keys, f'{sys.argv[2]} not in {keys}'
" "$active" "$principal_key"
ok "/admin/posture lists $principal_key"

echo
echo "8. operator DELETE /admin/posture/{key} clears taint across WatchTaints and restores traffic"
del_code="$(kubectl -n "$ns" exec mesh-demo-client -- curl -s -o /dev/null -w '%{http_code}' \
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
[[ "$restored" == "yes" ]] || fail "echo stayed refused after DELETE /admin/posture/${principal_key}"
ok "echo restored to HTTP 200 after posture clear"

echo
echo "tetragon posture green: kernel exec attested, synced via controller, failed closed at waypoint, cleared on demand"
