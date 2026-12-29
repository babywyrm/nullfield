# Deploying `nullfield` on Amazon EKS

Starter Helm values, `AgenticFlow` policy, and Istio ambient waypoint manifests for running `nullfield` on multi-node Amazon EKS clusters (`Amazon Linux 2023` or `Bottlerocket`, `x86_64` and AWS Graviton `arm64`).

## Contents

| File                                   | Purpose                                                                                                       |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| `values-ambient.yaml`                  | Production EKS Helm values (`controller` + HA `extauthz` + HA `extproc` + `tetragon` DaemonSet)               |
| `values-standalone.yaml`               | Mesh-free EKS Helm values (`controller` + `tetragon` + standalone `cmd/nullfield` LLM/MCP front doors)        |
| `agentic-flow-incident-responder.yaml` | 5-fact `AgenticFlow` (`codex` + `gh` CLI + Kibana, PagerDuty, Atlassian, and GitHub MCPs + IMDS `sigkill`)    |
| `waypoint-wiring.yaml`                 | Istio ambient `Gateway` (`agents-waypoint`), `AuthorizationPolicy`, and `peer_principal` + `ext_proc` filters |

---

## EKS Node & Add-on Prerequisites

| Layer        | Supported EKS Options                                        | Notes                                                                                                                                                       |
| ------------ | ------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Worker AMI   | `Amazon Linux 2023` (kernel 6.1+) or `Bottlerocket`          | Both ship BTF + eBPF kprobe support required by Cilium Tetragon `TracingPolicyNamespaced`                                                                   |
| Architecture | `amd64` (`m7i`/`c7i`) and `arm64` Graviton (`m7g`/`c7g`)     | All six `nullfield` container images build with `CGO_ENABLED=0 GOARCH=$TARGETARCH`                                                                          |
| CNI          | Amazon VPC CNI (default) or Cilium CNI                       | Cilium Tetragon runs as a standalone eBPF DaemonSet alongside standard Amazon VPC CNI                                                                       |
| Service Mesh | Istio ambient (`1.24+`) or `none` (`values-standalone.yaml`) | All `nullfield` control-plane pods carry `istio.io/dataplane-mode: none` to avoid recursive capture                                                         |
| Pod Security | `restricted` (control plane), `privileged` (`tetragon`)      | `nullfield-tetragon` mounts `/var/run/tetragon` (`hostPath`) as UID `0`; label `zerotrust` `pod-security.kubernetes.io/enforce=privileged` if PSA is active |

---

## Architecture on Multi-Node EKS (Istio Ambient + Cilium Tetragon)

```mermaid
flowchart TB
  subgraph NodeA["EKS Worker Node A (AL2023 / Bottlerocket)"]
    Pod["Agent Pod<br/>codex + gh CLI + signing shim"]
    ZT_A["ztunnel (HBONE mTLS)"]
    Tet_A["Cilium Tetragon + nullfield-tetragon<br/>Transports B / C / D + IMDS sigkill"]
    Pod --> ZT_A
    Tet_A -. "eBPF kprobe" .-> Pod
  end

  subgraph WP["agents Namespace Waypoint"]
    Envoy["Istio Waypoint Envoy<br/>peer_principal Lua -> ext_proc -> ext_authz"]
  end

  subgraph ZT["zerotrust Namespace (nullfield Helm Release)"]
    Ctrl["nullfield-controller (:9092)<br/>AgenticFlow reconciler + PostureSync"]
    EA["nullfield-extauthz (x2, :9191)<br/>5-fact gate + WatchTaints"]
    EP["nullfield-extproc (x2, :9193/:9194)<br/>Shared Ed25519 key + Txn-Intent JWKS"]
  end

  ZT_A ==>|"HBONE"| Envoy
  Envoy <-->|"Transport E"| EP
  Envoy <-->|"Transports A & B"| EA
  Tet_A -->|"ReportTaint"| Ctrl
  Ctrl -->|"WatchTaints"| EA
  Ctrl -.->|"Reconciles ConfigMap + TracingPolicyNamespaced"| Tet_A
```

---

## Walkthrough: Istio Ambient Deployment (`values-ambient.yaml`)

### 1. Install Cilium Tetragon and Istio Ambient

Install Cilium Tetragon with CRDs enabled so `nullfield-controller` can reconcile `TracingPolicyNamespaced`:

```bash
helm repo add cilium https://helm.cilium.io
helm upgrade --install tetragon cilium/tetragon \
  --namespace kube-system \
  --set tetragon.grpc.enabled=true \
  --set crds.install=true
```

Register `nullfield-ext-authz` in Istio's `meshConfig.extensionProviders` (ensure `includeRequestBodyInCheck` is enabled so `nullfield-extauthz` can verify RFC 9530 `Content-Digest` and RFC 8785 JCS `args_sha256`):

```yaml
meshConfig:
  extensionProviders:
    - name: nullfield-ext-authz
      envoyExtAuthzGrpc:
        service: nullfield-extauthz.zerotrust.svc.cluster.local
        port: 9191
        failOpen: false
        statusOnError: "503"
        includeRequestBodyInCheck:
          maxRequestBytes: 65536
          allowPartialMessage: false
          packAsBytes: true
```

### 2. Create the Shared `Txn-Intent` Signing Key Secret

When `extproc.replicas > 1`, every replica must sign with the same key so `nullfield-extauthz` sees a consistent `/.well-known/jwks.json` across pod restarts and load balancing (the Helm chart fails `helm template`/`helm install` if `extproc.replicas > 1` without `signingKeySecret.name`):

```bash
kubectl create namespace zerotrust
openssl genpkey -algorithm Ed25519 -out /tmp/signing-key.pem
kubectl -n zerotrust create secret generic nullfield-intent-signing-key \
  --from-file=signing-key.pem=/tmp/signing-key.pem
rm -f /tmp/signing-key.pem
```

### 3. Install CRDs + Bootstrap the `AgenticFlow`

Install the `nullfield` Helm release and apply the `AgenticFlow` (you can apply `agentic-flow-incident-responder.yaml` immediately after CRDs register; `nullfield-controller` compiles `ConfigMap/nullfield-flow-incident-responder` within seconds):

```bash
kubectl apply -f deploy/helm/nullfield/crds/
kubectl apply -f examples/eks/agentic-flow-incident-responder.yaml

helm upgrade --install nullfield oci://ghcr.io/babywyrm/charts/nullfield \
  --version 0.13.0 \
  --namespace zerotrust \
  -f examples/eks/values-ambient.yaml

# Or from a local checkout:
# helm upgrade --install nullfield deploy/helm/nullfield --namespace zerotrust -f examples/eks/values-ambient.yaml
```

Verify that `nullfield-controller` compiled the policy `ConfigMap`, `NetworkPolicy`, and `TracingPolicyNamespaced`, and that `nullfield-extauthz` synced its initial `WatchTaints` snapshot:

```bash
kubectl -n zerotrust get agenticflow incident-responder
kubectl -n zerotrust get configmap nullfield-flow-incident-responder
kubectl -n zerotrust get tracingpolicynamespaced
kubectl -n zerotrust rollout status deploy/nullfield-controller deploy/nullfield-extauthz deploy/nullfield-extproc
kubectl -n zerotrust rollout status ds/nullfield-tetragon
```

### 4. Wire the Workload Namespace Waypoint

```bash
kubectl create namespace agents
kubectl label namespace agents \
  istio.io/dataplane-mode=ambient \
  istio.io/use-waypoint=agents-waypoint
kubectl apply -f examples/eks/waypoint-wiring.yaml
```

---

## Important Integration Boundaries for CLI Agents (`codex` + `gh` + MCPs)

1. **Deploy MCP servers as HTTP Services, not local `stdio` child processes.** If `codex` spawns an MCP server over `stdio` inside the same container, `tools/call` never traverses the network or waypoint. Run Kibana, PagerDuty, Atlassian, and GitHub MCP servers as separate Kubernetes `Deployment` + `Service` workloads so every `tools/call` crosses `nullfield`.
2. **Use a localhost signing proxy for unmodified CLIs.** Stock `codex` and `gh` do not natively attach `Txn-Token`, `Txn-Intent`, or RFC 9421 `Signature` headers. Point `OPENAI_BASE_URL`, `GH_HOST` / `HTTPS_PROXY`, and MCP URLs at a tiny localhost signing proxy inside the agent pod that holds the run's ephemeral PoP key in memory, caches `Txn-Intent` receipts from inference responses, and signs outbound requests.
3. **Block EC2 IMDS and EKS Pod Identity in `spec.host.denyRawEgress`.** `agentic-flow-incident-responder.yaml` blocks both `169.254.169.254/32` (IMDSv1/v2) and `169.254.170.23/32` (EKS Pod Identity) at the kernel socket layer (`tcp_connect`) and taints the run cluster-wide on any attempt.
