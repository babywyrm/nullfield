# nullfield Helm Chart (`0.13.0`)

Kubernetes Helm chart for the complete `nullfield` 5-fact runtime arbiter:

- **CRDs (`crds/`):** `AgenticFlow`, `NullfieldPolicy`, and `ToolRegistry` (`nullfield.io/v1alpha1`)
- **`controller`:** Cluster control plane (`NullfieldController` + `PostureSync` gRPC on `:9092`, `/admin/holds` + `/admin/posture` on `:9093`, health/metrics on `:9091`, and `AgenticFlow` reconciliation)
- **`extauthz`:** Envoy / Istio ambient `ext_authz` gRPC arbiter (`:9191` gRPC, `:9192` metrics) enforcing peer workload, `Txn-Token`, RFC 9421 PoP, `Txn-Intent`, and cluster-wide posture taints
- **`extproc`:** Envoy `ext_proc` gRPC response processor (`:9193` gRPC, `:9194` metrics + JWKS) minting `Txn-Intent` JWS receipts over buffered JSON and SSE LLM tool calls
- **`tetragon`:** Node-local DaemonSet (`:9192` metrics) consuming Cilium Tetragon `unix:///var/run/tetragon/tetragon.sock` (`Transports B, C, D`), attributing processes to SPIFFE ServiceAccounts, and syncing taints across nodes
- **`targets[]` + `sidecar`:** Standalone or sidecar `cmd/nullfield` HTTP proxy ConfigMaps (`Transports A, B, E`), including standalone `Txn-Intent` signing without Envoy
- **`injector`:** Optional Kubernetes mutating admission webhook (`:8443`)

For ready-to-apply Amazon EKS topologies (`Istio ambient + Tetragon` and `standalone mesh-free`), see [`examples/eks/`](../../../examples/eks/README.md).

---

## Deployment Topologies

| Topology                          | Flags to enable                                                                                     | What gets deployed                                                                                   |
| --------------------------------- | --------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| Sidecar / standalone proxy        | `targets[]` (default)                                                                               | CRDs + per-target `ConfigMap` pairs (`-nullfield-config` + `-nullfield-tools`)                       |
| Standalone + controller + posture | `controller.enabled=true`, `tetragon.enabled=true`, `targets[]`                                     | CRDs + Controller + Tetragon DaemonSet + per-target `ConfigMap` pairs                                |
| Istio ambient + Cilium Tetragon   | `controller.enabled=true`, `extauthz.enabled=true`, `extproc.enabled=true`, `tetragon.enabled=true` | CRDs + Controller + `ext_authz` + `ext_proc` + Tetragon DaemonSet (full 5-fact ensemble, multi-node) |

---

## Quick Install

### 1. Istio Ambient + Cilium Tetragon (EKS / GKE / AKS / k3s)

When running `extproc.replicas > 1`, create a shared Ed25519 or ECDSA P-256 PKCS#8 signing key Secret first so every `nullfield-extproc` replica signs with the same `kid` and serves identical `/.well-known/jwks.json`:

```bash
kubectl create namespace zerotrust
openssl genpkey -algorithm Ed25519 -out /tmp/signing-key.pem
kubectl -n zerotrust create secret generic nullfield-intent-signing-key \
  --from-file=signing-key.pem=/tmp/signing-key.pem
rm -f /tmp/signing-key.pem

helm upgrade --install nullfield oci://ghcr.io/babywyrm/charts/nullfield \
  --version 0.13.0 \
  --namespace zerotrust \
  -f examples/eks/values-ambient.yaml

# Or from a local checkout:
# helm upgrade --install nullfield deploy/helm/nullfield --namespace zerotrust -f examples/eks/values-ambient.yaml
```

### 2. Standalone Proxy + Controller (No Service Mesh Required)

```bash
helm upgrade --install nullfield deploy/helm/nullfield \
  --namespace zerotrust --create-namespace \
  -f examples/eks/values-standalone.yaml
```

### 3. Minimal Single-Target ConfigMaps Only

```bash
helm upgrade --install nullfield deploy/helm/nullfield \
  --set 'targets[0].name=my-service' \
  --set 'targets[0].namespace=default' \
  --set 'targets[0].upstreamPort=8080' \
  --set 'targets[0].policyFile=files/examples/policy-minimal.yaml' \
  --set 'targets[0].registryFile=files/examples/tools-minimal.yaml'
```

---

## Key Values Reference

### Controller (`controller.*`)

| Key                            | Default                                 | Description                                                               |
| ------------------------------ | --------------------------------------- | ------------------------------------------------------------------------- |
| `controller.enabled`           | `false`                                 | Deploy `nullfield-controller` + RBAC                                      |
| `controller.replicas`          | `1`                                     | Controller replica count                                                  |
| `controller.image.repository`  | `ghcr.io/babywyrm/nullfield-controller` | Controller image                                                          |
| `controller.grpcPort`          | `9092`                                  | gRPC port (`NullfieldController` + `PostureSync`)                         |
| `controller.adminPort`         | `9093`                                  | Admin HTTP port (`/admin/holds`, `/admin/posture`)                        |
| `controller.healthPort`        | `9091`                                  | Health (`/healthz`, `/readyz`) and Prometheus `/metrics` port             |
| `controller.crdWatch.enabled`  | `true`                                  | Reconcile `AgenticFlow` into `ConfigMap/nullfield-flow-<name>` + controls |
| `controller.crdWatch.interval` | `15s`                                   | `AgenticFlow` reconciliation poll interval                                |
| `controller.alerting.webhook`  | `""`                                    | Webhook URL for hold and posture alerts                                   |

### Envoy / Istio `ext_authz` (`extauthz.*`)

| Key                                   | Default   | Description                                                                      |
| ------------------------------------- | --------- | -------------------------------------------------------------------------------- |
| `extauthz.enabled`                    | `false`   | Deploy `nullfield-extauthz` (`:9191` gRPC, `:9192` metrics)                      |
| `extauthz.replicas`                   | `1`       | Replica count (stays `NOT_SERVING` until initial `WatchTaints` snapshot syncs)   |
| `extauthz.mode`                       | `observe` | `observe`, `enforce`, or `no-op`                                                 |
| `extauthz.existingPolicyConfigMap`    | `""`      | Mount controller-compiled `nullfield-flow-<name>` instead of inline `policy`     |
| `extauthz.operations`                 | `{}`      | Map of `<file>.yaml: <OperationMap YAML>` mounted at `/etc/nullfield/operations` |
| `extauthz.kubeEvents`                 | `false`   | Emit Kubernetes Warning `Event` objects on `Txn-Token` / `Txn-Intent` / taint    |
| `extauthz.serviceAccount.annotations` | `{}`      | Cloud IAM annotations (e.g. EKS IRSA `eks.amazonaws.com/role-arn`)               |

### Envoy `ext_proc` Intent Signer (`extproc.*`)

| Key                               | Default                              | Description                                                                       |
| --------------------------------- | ------------------------------------ | --------------------------------------------------------------------------------- |
| `extproc.enabled`                 | `false`                              | Deploy `nullfield-extproc` (`:9193` gRPC, `:9194` HTTP metrics + JWKS)            |
| `extproc.replicas`                | `1`                                  | Replica count (`> 1` requires `extproc.signingKeySecret.name` — enforced at lint) |
| `extproc.issuer`                  | `https://extproc.nullfield.internal` | `iss` claim in minted `Txn-Intent` JWS receipts                                   |
| `extproc.audience`                | `cluster.local`                      | `aud` claim in minted `Txn-Intent` JWS receipts                                   |
| `extproc.ttl`                     | `60s`                                | Lifetime of minted `Txn-Intent` JWS receipts                                      |
| `extproc.signingKeySecret.name`   | `""`                                 | Secret holding PEM PKCS#8 Ed25519 or ECDSA P-256 private key                      |
| `extproc.signingKeySecret.key`    | `signing-key.pem`                    | Key inside `signingKeySecret.name`                                                |
| `extproc.existingPolicyConfigMap` | `""`                                 | Optional `NullfieldPolicy` ConfigMap to verify `Txn-Token` on `RequestHeaders`    |

### Cilium Tetragon Adapter (`tetragon.*`)

| Key                                | Default                | Description                                                                   |
| ---------------------------------- | ---------------------- | ----------------------------------------------------------------------------- |
| `tetragon.enabled`                 | `false`                | Deploy `nullfield-tetragon` DaemonSet (`:9192` health/metrics)                |
| `tetragon.mode`                    | `observe`              | `observe` (metrics/events only) or `enforce` (taint workload + `ReportTaint`) |
| `tetragon.socketDir`               | `/var/run/tetragon`    | Host directory containing Cilium Tetragon's `tetragon.sock`                   |
| `tetragon.trustDomain`             | `cluster.local`        | SPIFFE trust domain synthesized for `(namespace, serviceAccount)`             |
| `tetragon.taintTTL`                | `15m`                  | Default taint TTL reported to `PostureSync`                                   |
| `tetragon.existingPolicyConfigMap` | `""`                   | Mount controller-compiled `nullfield-flow-<name>` instead of inline `policy`  |
| `tetragon.tolerations`             | `[{operator: Exists}]` | Node tolerations so every node running Tetragon is covered                    |

### Standalone / Sidecar Proxy (`sidecar.*` + `targets[]`)

| Key                            | Default                    | Description                                                              |
| ------------------------------ | -------------------------- | ------------------------------------------------------------------------ |
| `sidecar.listenPort`           | `9090`                     | HTTP reverse proxy port                                                  |
| `sidecar.adminPort`            | `9091`                     | Health (`/healthz`, `/readyz`), `/metrics`, and `/.well-known/jwks.json` |
| `sidecar.intentSigner.enabled` | `false`                    | Mint `Txn-Intent` directly on standalone LLM proxy responses             |
| `sidecar.vault.addr`           | `""`                       | Optional Vault address for `SCOPE` credential exchange                   |
| `targets[].name`               | required                   | Workload name (`<name>-nullfield-config` + `<name>-nullfield-tools`)     |
| `targets[].upstreamAddr`       | `localhost:<upstreamPort>` | Explicit upstream `host:port` (or URL) when proxying remote services     |

### Monitoring (`monitoring.*`)

| Key                                   | Default | Description                                                                           |
| ------------------------------------- | ------- | ------------------------------------------------------------------------------------- |
| `monitoring.serviceMonitor.enabled`   | `false` | Scrape `controller` (`health`), `extauthz`/`tetragon` (`metrics`), `extproc` (`http`) |
| `monitoring.alertRules.enabled`       | `false` | Install `PrometheusRule` (latency, error rate, holds, taints, PoP & Intent refusals)  |
| `monitoring.grafanaDashboard.enabled` | `false` | Install Grafana dashboard `ConfigMap`                                                 |

---

## Bundled Policy Files

| Path                                 | Description                                                            |
| ------------------------------------ | ---------------------------------------------------------------------- |
| `files/camazotz/policy.yaml`         | 139-tool tiered policy (`ALLOW` safe, `ALLOW` write, `DENY` dangerous) |
| `files/camazotz/tools.yaml`          | 139-tool registry for the `camazotz` MCP server                        |
| `files/examples/policy-minimal.yaml` | 3-rule starter policy                                                  |
| `files/examples/tools-minimal.yaml`  | 3-tool starter registry                                                |
