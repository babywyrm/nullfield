# Demo 24: Contract-Compiled Kernel Guards (`AgenticFlow` `spec.host`)

Proves that a single `AgenticFlow` contract compiles and reconciles both L7 MCP policy (`ConfigMap/nullfield-flow-<name>`) and kernel-enforced Cilium Tetragon `TracingPolicyNamespaced` guards (`<name>-host`) without hand-authoring eBPF selectors.

## What It Verifies

1. **`nullfield-compile` CLI contract gate:** Compiles `spec.host` (`monitor`, `sigkill`, `lsm-override`) into `TracingPolicyNamespaced` + `NullfieldPolicy` `Transport B/C/D` rules, and rejects invalid host intent (such as relative binary paths).
2. **Controller reconciliation:** Applying `AgenticFlow/guarded-agent` with `generatedControls: {mode: apply, apply: [TracingPolicyNamespaced]}` causes `nullfield-controller` (`NULLFIELD_CRD_WATCH=true`) to materialize both `ConfigMap/nullfield-flow-guarded-agent` and `TracingPolicyNamespaced/guarded-agent-host` (`Compiled=True`, `GeneratedControlsApplied=True`).
3. **Allowed binary execution:** `/usr/bin/curl` (listed in `spec.host.allowedBinaries`) calls `tools/call` `echo` over the Istio ambient waypoint (`HTTP 200`).
4. **Transport C (`denyPaths`) secret-read taint:** Reading `/var/run/secrets/kubernetes.io/serviceaccount/token` inside the pod fires Tetragon `security_file_open`, evaluates `host-deny-paths` (`Transport C`), taints the pod's SPIFFE principal via `PostureSync`, and blocks follow-on MCP calls at the waypoint (`HTTP 403`, `gate=posture`, `reason_class=host_tainted`).
5. **Posture clear:** `DELETE /admin/posture/{key}` clears the taint across `WatchTaints` and restores `HTTP 200`.
6. **In-place transition to `sigkill`:** Patching `AgenticFlow` `spec.host.enforcement` to `sigkill` updates `TracingPolicyNamespaced/guarded-agent-host` in place (`PUT` with `metadata.resourceVersion`).
7. **Kernel `SIGKILL` + posture re-taint after clear:** Spawning unlisted `/bin/sh` (`security_bprm_check`) and opening `/var/run/secrets/kubernetes.io/serviceaccount/token` (`security_file_open`) are both terminated immediately by the Linux kernel (`SIGKILL` / exit 137, zero token bytes returned), while `nullfield-tetragon` re-taints posture after the earlier clear (`HTTP 403`, `gate=posture`, `reason_class=host_tainted`).
8. **Observability:** Verifies Prometheus `/metrics` (`HTTP 200`) across `nullfield-tetragon`, `nullfield-controller`, and Cilium Tetragon (`:2112/metrics`).

## Run

```bash
chmod +x demos/24-compiled-kernel-guards/test.sh
./demos/24-compiled-kernel-guards/test.sh
```
