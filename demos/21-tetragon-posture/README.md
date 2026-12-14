# Demo 21 — Continuous Host Posture with Tetragon

Proves that a host-level violation inside a pod (`execve` of an interactive shell outside the container init tree) taints the pod's SPIFFE workload principal via Cilium Tetragon and causes the Istio ambient waypoint to fail closed on subsequent MCP calls across nodes.

## Topology

```text
mesh-demo-client pod (/bin/sh)
  │
  ▼ (kernel tracepoint)
Tetragon DaemonSet (/var/run/tetragon/tetragon.sock)
  │
  ▼ (unix:// GetEvents stream)
nullfield-tetragon DaemonSet
  ├── Kubernetes Event (reason=HostTainted on ServiceAccount/mesh-demo-client)
  ├── HMAC-SHA256 signed webhook (host.tainted -> signal-receiver)
  └── gRPC PostureSync.ReportTaint
        │
        ▼
      nullfield-controller (:9092 gRPC / :9093 /admin/posture)
        │
        ▼ (gRPC PostureSync.WatchTaints server stream)
      nullfield-extauthz (unprivileged, in-memory Mirror;
        │                 holds NOT_SERVING until initial snapshot syncs)
        ▲ (ext_authz Check)
      mesh-demo-waypoint (HTTP 403, gate=posture, reason_class=host_tainted)
```

Because `nullfield-extauthz` mirrors taints over `WatchTaints` instead of mounting a node-local socket, it stays unprivileged (`runAsNonRoot: true`, `uid: 65532`) and enforces taints consistently across multi-node EKS, GKE, AKS, and k3s clusters even when the waypoint and workload run on different nodes.

## Prerequisites

- An Istio ambient cluster with `nullfield-demo-ext-authz` registered (`APPLY_MESH_CONFIG=true ./demos/16-mesh-arbiter/test.sh`).
- Cilium Tetragon installed in `kube-system` exposing `/var/run/tetragon/tetragon.sock`.

## Running

```bash
BUILD_IMAGES=true ./demos/21-tetragon-posture/test.sh
```

## What `test.sh` Verifies

1. Clean workload calls `tools/call` `echo` through the waypoint (`HTTP 200`).
2. In `observe` mode, running `/bin/sh -c true` inside `mesh-demo-client` logs `arbiter.decision` with `transport="D"`, `attester="tetragon-ebpf"`, and `counterfactual="DENY"`, while `echo` remains `HTTP 200`.
3. In `enforce` mode, running `/bin/sh -c true` taints `principal:cluster.local/ns/nullfield-mesh-demo/sa/mesh-demo-client`, and the next `tools/call` `echo` fails closed with `HTTP 403` (`gate=posture`, `reason_class=host_tainted`).
4. Duplicate shell executions within the taint window emit a single `host.tainted` event.
5. One `HostTainted` Kubernetes `Event` is recorded on `ServiceAccount/mesh-demo-client`.
6. One HMAC-signed `host.tainted` webhook delivery is verified by `signal-receiver`.
7. `GET /admin/posture` on `nullfield-controller` lists the active taint.
8. `DELETE /admin/posture/{key}` clears the taint across `WatchTaints` and restores `echo` to `HTTP 200`.
