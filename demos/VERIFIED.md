# Verified Runs

Tiers 2 and 3 need a cluster or an Istio ambient mesh and are never run in CI,
so their status is a claim a human made on a specific substrate rather than
something a badge covers. Each line below was appended by
`demos/run.sh --tier N --record`.

A stale line here is possible. That is the trade: a dated claim about a named
substrate is weaker than CI and considerably stronger than silence.

```bash
NULLFIELD_SUBSTRATE="k3s 1.34 / Istio 1.30.1 ambient" ./demos/run.sh --tier 3 --record
```

| Date | Demo | Tier | Result | Substrate |
|---|---|---|---|---|
| 2026-07-27 | 01-basic-tool-filtering | 1 | PASS | unspecified |
| 2026-07-27 | 02-jwt-identity-tracking | 1 | PASS | unspecified |
| 2026-07-27 | 03-anomaly-detection | 1 | PASS | unspecified |
| 2026-07-27 | 06-hold-action | 1 | PASS | unspecified |
| 2026-07-27 | 07-budget-action | 1 | PASS | unspecified |
| 2026-07-27 | 08-scope-action | 1 | PASS | unspecified |
| 2026-07-27 | 09-controller-mode | 1 | PASS | unspecified |
| 2026-07-27 | 12-response-inspection | 1 | PASS | unspecified |
| 2026-07-27 | 13-agentic-flow-local | 1 | PASS | unspecified |
| 2026-07-27 | 10-crd-policy | 2 | PASS | k3s v1.35.5 / Istio 1.30.1 ambient (brainbox) |
| 2026-07-27 | 14-agentic-flow-kubernetes | 2 | PASS | k3s v1.35.5 / Istio 1.30.1 ambient (brainbox) |
| 2026-07-27 | 15-proxy-baseline | 2 | PASS | k3s v1.35.5 / Istio 1.30.1 ambient (brainbox) |
| 2026-07-27 | 16-mesh-arbiter | 3 | PASS | k3s v1.35.5 / Istio 1.30.1 ambient (brainbox) |
| 2026-10-24 | 10-crd-policy | 2 | PASS | k3s v1.36.3 / Istio 1.30.1 ambient (brainbox), grpc 1.84 |
| 2026-10-24 | 14-agentic-flow-kubernetes | 2 | PASS | k3s v1.36.3 / Istio 1.30.1 ambient (brainbox), grpc 1.84 |
| 2026-10-24 | 15-proxy-baseline | 2 | PASS | k3s v1.36.3 / Istio 1.30.1 ambient (brainbox), grpc 1.84 |
| 2026-10-24 | 16-mesh-arbiter | 3 | PASS | k3s v1.36.3 / Istio 1.30.1 ambient (brainbox), grpc 1.84 |
| 2026-10-25 | 10, 14, 15, 16, 17, 18, 19 | 2–3 | PASS | k3s v1.36.5 / Istio 1.30.1 ambient (brainbox); full regression after the IPv6 Host fix, images rebuilt |
| 2026-10-25 | 18-operation-maps | 3 | PASS | k3s v1.36.5 / Istio 1.30.1 ambient (brainbox); check 7 (Host checked against destination) fails on the prior image; 16, 17, 19 re-run green |
| 2026-10-25 | 20-proxy-signals | 1 | PASS | Docker Desktop, macOS (all ten tier-1 demos green) |
| 2026-10-25 | 19-signals | 3 | PASS | k3s v1.36.5 / Istio 1.30.1 ambient (brainbox); re-run after the receiver moved to receiver.py |
| 2026-10-25 | 19-signals | 3 | PASS | k3s v1.36.5 / Istio 1.30.1 ambient (brainbox); 17, 18, 16 re-run green after it |
| 2026-10-25 | 18-operation-maps | 3 | PASS | k3s v1.36.5 / Istio 1.30.1 ambient (brainbox); 17 and 16 re-run green after it |
| 2026-10-25 | 17-run-tokens | 3 | PASS | k3s v1.36.5 / Istio 1.30.1 ambient (brainbox) |
| 2026-10-25 | 16-mesh-arbiter | 3 | PASS | k3s v1.36.5 / Istio 1.30.1 ambient (brainbox), run after 17 |
| 2026-12-13 | 16, 17, 18, 19 | 3 | PASS | k3s v1.37.3 / Istio 1.30.1 ambient (brainbox); nullfield 3ac9264, images rebuilt; 17 check 7 (forwardTo, delegates) green |
| 2026-12-13 | 21-tetragon-posture | 3 | PASS | k3s v1.37.3 / Istio 1.30.1 ambient / Tetragon v1.8.0 (brainbox); checks 1–8 green (observe counterfactual, enforce taint, GatePosture 403, HostTainted K8s Event + signed webhook, controller /admin/posture clear); 16, 17, 18, 19 re-run green after |
| 2026-12-13 | 22-signed-inference | 3 | PASS | k3s v1.37.3 / Istio 1.30.1 ambient / Tetragon v1.8.0 / Ollama qwen3.8:27b (brainbox); checks 1–10 green (RFC 9421/9530 + Txn-Token cnf.jkt PoP, Transport E + A shared PerSession budget, standalone HTTP proxy parity without Envoy/mesh, extauthz :9192/metrics + proxy :9091/metrics + Tetragon :2112/metrics); 21, 16, 17, 18, 19 re-run green after |
| 2026-12-13 | 23-signed-intent | 3 | PASS | k3s v1.37.3 / Istio 1.30.1 ambient / Tetragon v1.8.0 / Ollama qwen3.8:27b + deterministic mode (brainbox); checks 1–8 green (RFC 8785 JCS + Txn-Intent JWS across buffered JSON & SSE streams, Envoy ext_proc + ext_authz + standalone HTTP proxy parity, extproc :9194/metrics + extauthz :9192/metrics + proxy :9091/metrics + Tetragon :2112/metrics) |
| 2026-12-13 | 24-compiled-kernel-guards | 3 | PASS | k3s v1.37.3 / Istio 1.30.1 ambient / Tetragon v1.8.0 (brainbox); checks 1–8 green (nullfield-compile CLI lsm-override + validation gate, controller crdwatcher reconciles ConfigMap + TracingPolicyNamespaced, Transport C SA-token read taint -> HTTP 403, /admin/posture clear + WatchTaints sync, in-place sigkill PUT, kernel SIGKILL rc=137 on /bin/sh + secret open with 0 bytes leaked, /metrics green) |
