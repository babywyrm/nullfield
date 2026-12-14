# Continuous Host Posture

Network mediation sees requests between pods, not what ran inside a pod before
it made one. Continuous posture connects Cilium Tetragon's kernel eBPF stream
(`PROCESS_EXEC` and `PROCESS_KPROBE`) to `nullfield`'s policy engine and gates
so a host-level violation taints the workload or run and fails closed on its
next outbound call.

## How it works

1. **Kernel observation:** Tetragon emits pod-scoped `PROCESS_EXEC` (`execve`,
   `in_init_tree`), file kprobes (`security_file_open`), and socket kprobes
   (`tcp_connect`) over its node-local Unix socket
   (`unix:///var/run/tetragon/tetragon.sock`). Kubernetes exec liveness and
   readiness probes (`maybe_exec_probe: true`) and control-plane namespaces are
   skipped automatically.
2. **Pod ServiceAccount resolution:** `pkg/tetragon.PodResolver` resolves
   `(namespace, pod, uid)` to `spec.serviceAccountName` once per pod UID via
   `pkg/kube`, verifies the UID matches to prevent pod-name reuse
   misattribution, and produces an attested SPIFFE principal
   (`attester: tetragon-ebpf`, `assurance: ATTESTED`).
3. **Policy evaluation:** Host events enter the same CEL `policy.Engine` as
   HTTP/MCP calls:
   - `PROCESS_EXEC` -> `request.transport == "D"`, `operation: "execve"`,
     `target: <binary>`, `arguments.in_init_tree`, `arguments.argv`
   - File kprobes -> `request.transport == "C"`, `operation: "file.open"`,
     `target: <path>`, `arguments.flags`
   - Socket kprobes -> `request.transport == "B"`, `operation: "tcp.connect"`,
     `target: <ip:port>`
4. **Observe or enforce:**
   - `observe` logs `arbiter.decision` with `counterfactual: "DENY"` without
     blocking traffic or writing taints.
   - `enforce` writes a TTL-bounded taint (`run:<txn>` when labelled with
     `nullfield.io/run-id`, and `principal:<spiffe>`), emits `host.tainted`
     once per taint window (audit, Prometheus `nullfield_anomaly_alerts_total{type="host_tainted"}`,
     Kubernetes `Event` `reason=HostTainted`, and signed webhook), and causes
     `Gates.Admit` to refuse follow-on calls with `gate: posture`,
     `reason_class: host_tainted`.

## Single-node vs multi-node (EKS, GKE, AKS, k3s)

Two deployment topologies share the same packages:

| Topology                     | How it runs                                                                                                                                                                                                                                  | Use when                                                                                                                                         |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Multi-node (recommended)** | `nullfield-tetragon` DaemonSet reads `/var/run/tetragon/tetragon.sock` on each worker node and calls `PostureSync.ReportTaint` on `nullfield-controller`. Unprivileged `nullfield-extauthz` replicas subscribe to `PostureSync.WatchTaints`. | Multi-node EKS, GKE, AKS, or k3s where waypoints and workloads can land on different nodes, or where `ext_authz` must stay `runAsNonRoot: true`. |
| **Single-node co-located**   | Set `NULLFIELD_TETRAGON_ADDR=unix:///var/run/tetragon/tetragon.sock` directly on `nullfield-extauthz`.                                                                                                                                       | Single-node lab clusters without `nullfield-controller`.                                                                                         |

### Multi-node invariants

- **Zero network hops on `CheckAuthorization`:** `nullfield-extauthz` checks its
  in-memory `posture.Mirror` on the request path.
- **No cold-start bypass:** When `NULLFIELD_CONTROLLER_ADDR` (or
  `NULLFIELD_POSTURE_CONTROLLER_ADDR`) is set, `nullfield-extauthz` holds its
  gRPC health check at `NOT_SERVING` until the initial `WatchTaints` snapshot
  is applied.
- **Fail-closed on controller partition:** If `WatchTaints` disconnects,
  `nullfield-extauthz` retains all unexpired taints in memory while
  reconnecting with bounded backoff.
- **No unauthenticated TCP to Tetragon:** Tetragon serves `AddTracingPolicy`
  and `DeleteTracingPolicy` on the same gRPC server as `GetEvents`. Both
  `nullfield-tetragon` and `nullfield-extauthz` refuse non-`unix://`
  `NULLFIELD_TETRAGON_ADDR` values unless mutual TLS (`NULLFIELD_TETRAGON_TLS_{CERT,KEY,CA}`)
  is configured.

## Configuration

| Variable                              | Binary                                     | Default                                                                                   | Meaning                                                         |
| ------------------------------------- | ------------------------------------------ | ----------------------------------------------------------------------------------------- | --------------------------------------------------------------- |
| `NULLFIELD_TETRAGON_ADDR`             | `nullfield-tetragon`, `nullfield-extauthz` | `unix:///var/run/tetragon/tetragon.sock` (`tetragon`), empty (`extauthz`)                 | Tetragon gRPC socket (`unix://` or mutual TLS)                  |
| `NULLFIELD_TETRAGON_MODE`             | `nullfield-tetragon`, `nullfield-extauthz` | `observe` (or matches `NULLFIELD_EXTAUTHZ_MODE`)                                          | `observe` or `enforce`                                          |
| `NULLFIELD_TAINT_TTL`                 | `nullfield-tetragon`, `nullfield-extauthz` | `15m`                                                                                     | Duration a taint stays active unless cleared                    |
| `NULLFIELD_TRUST_DOMAIN`              | `nullfield-tetragon`, `nullfield-extauthz` | `cluster.local`                                                                           | SPIFFE trust domain for pod ServiceAccount resolution           |
| `NULLFIELD_TETRAGON_ALLOW_NAMESPACES` | `nullfield-tetragon`, `nullfield-extauthz` | _(all non-denied)_                                                                        | Comma-separated namespaces passed to Tetragon's `allow_list`    |
| `NULLFIELD_TETRAGON_DENY_NAMESPACES`  | `nullfield-tetragon`, `nullfield-extauthz` | `kube-system,istio-system,gatekeeper-system,envoy-gateway-system,envoy-ai-gateway-system` | Comma-separated namespaces excluded in Tetragon's `deny_list`   |
| `NULLFIELD_CONTROLLER_ADDR`           | `nullfield-tetragon`, `nullfield-extauthz` | _(empty)_                                                                                 | `nullfield-controller` gRPC address (`:9092`) for `PostureSync` |

## Operator inspection and remediation

`nullfield-controller` exposes active taints on its admin HTTP port (`:9093`):

```bash
# List active taints
curl -s http://nullfield-controller:9093/admin/posture | jq .

# Clear a principal or run taint immediately across all ext_authz and tetragon replicas
curl -X DELETE \
  "http://nullfield-controller:9093/admin/posture/principal:cluster.local/ns/agents/sa/runner"
```

Runnable end-to-end walkthroughs:
- [`demos/21-tetragon-posture/`](../demos/21-tetragon-posture/) — continuous posture tainting, `HostTainted` Kubernetes Events, signed webhooks, and `/admin/posture` remediation.
- [`demos/24-compiled-kernel-guards/`](../demos/24-compiled-kernel-guards/) — compiling `AgenticFlow` `spec.host` (`monitor`, `sigkill`, `lsm-override`) into Cilium Tetragon `TracingPolicyNamespaced` + `NullfieldPolicy` host rules.
