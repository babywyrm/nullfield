// Package crdwatcher watches NullfieldPolicy and ToolRegistry CRDs and
// syncs their content to ConfigMaps that nullfield sidecars mount.
//
// This is a lightweight controller that uses the K8s API directly — no
// client-go dependency, no code generation, no kubebuilder.
package crdwatcher

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/babywyrm/nullfield/pkg/flow"
	"github.com/babywyrm/nullfield/pkg/kube"
	"github.com/babywyrm/nullfield/pkg/policy"
	"gopkg.in/yaml.v3"
)

// Watcher watches NullfieldPolicy and ToolRegistry CRDs and syncs
// their content to ConfigMaps.
type Watcher struct {
	api       *kube.Client
	namespace string
	logger    *slog.Logger

	// Optional sidecar-bridge fields. When ActiveTargetCM and
	// ActiveTargetLabel are both set, the watcher additionally syncs the
	// FIRST NullfieldPolicy carrying label `nullfield.io/active-for=<value>`
	// into <ActiveTargetCM>:<ActiveTargetCMKey> as a single policy.yaml.
	// This is what lets the per-policy CRDs in the cluster actually drive
	// a sidecar that mounts a single policy file.
	activeTargetCM    string
	activeTargetCMKey string
	activeTargetLabel string

	mu            sync.Mutex
	lastActiveSig string
}

// Config for the watcher.
type Config struct {
	Namespace    string
	SyncInterval time.Duration

	// ActiveTargetCM names a ConfigMap into which a single matching
	// NullfieldPolicy should be aggregated for a sidecar to consume.
	// Empty disables the bridge (default behaviour: per-policy ConfigMaps
	// only).
	ActiveTargetCM string

	// ActiveTargetCMKey is the data key inside ActiveTargetCM (typically
	// "policy.yaml" — the path the sidecar mounts as
	// /etc/nullfield/policy.yaml). Defaults to "policy.yaml".
	ActiveTargetCMKey string

	// ActiveTargetLabel is the value that selects which NullfieldPolicy
	// becomes the active one. The watcher picks the first CRD with
	// metadata.labels["nullfield.io/active-for"] == ActiveTargetLabel.
	ActiveTargetLabel string
}

// New creates a watcher using in-cluster credentials.
func New(cfg Config, logger *slog.Logger) (*Watcher, error) {
	kubeCfg, err := kube.InCluster()
	if err != nil {
		return nil, err
	}
	api, err := kube.New(kubeCfg)
	if err != nil {
		return nil, err
	}

	ns := cfg.Namespace
	if ns == "" {
		if ns, err = kube.Namespace(); err != nil {
			return nil, fmt.Errorf("read namespace: %w", err)
		}
	}

	cmKey := cfg.ActiveTargetCMKey
	if cmKey == "" {
		cmKey = "policy.yaml"
	}

	return &Watcher{
		api:               api,
		namespace:         ns,
		logger:            logger,
		activeTargetCM:    cfg.ActiveTargetCM,
		activeTargetCMKey: cmKey,
		activeTargetLabel: cfg.ActiveTargetLabel,
	}, nil
}

// Run starts the sync loop. Blocks until ctx is canceled.
func (w *Watcher) Run(ctx context.Context, interval time.Duration) {
	w.logger.Info("CRD watcher starting", "namespace", w.namespace, "interval", interval)

	w.sync(ctx)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			w.logger.Info("CRD watcher stopping")
			return
		case <-ticker.C:
			w.sync(ctx)
		}
	}
}

func (w *Watcher) sync(ctx context.Context) {
	w.syncAgenticFlows(ctx)
	w.syncPolicies(ctx)
	w.syncRegistries(ctx)
	w.syncActivePolicy(ctx)
}

// syncActivePolicy is the sidecar-bridge: pick the first NullfieldPolicy in
// the watched namespace carrying nullfield.io/active-for=<configured-label>
// and write its rendered YAML to the configured target ConfigMap key. The
// sidecar (mounting that ConfigMap) hot-reloads when the file content
// changes.
//
// No-ops when ActiveTargetCM or ActiveTargetLabel is empty (default).
func (w *Watcher) syncActivePolicy(ctx context.Context) {
	if w.activeTargetCM == "" || w.activeTargetLabel == "" {
		return
	}

	policies, err := w.listCRD(ctx, "nullfieldpolicies")
	if err != nil {
		w.logger.Warn("active-policy sync: failed to list policies", "error", err)
		return
	}

	items, _ := policies["items"].([]any)
	var picked map[string]any
	var pickedName string
	for _, item := range items {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		meta, _ := obj["metadata"].(map[string]any)
		labels, _ := meta["labels"].(map[string]any)
		if labels == nil {
			continue
		}
		if v, _ := labels["nullfield.io/active-for"].(string); v == w.activeTargetLabel {
			picked = obj
			pickedName, _ = meta["name"].(string)
			break
		}
	}

	if picked == nil {
		// Tolerate "no match" — common during initial sync or label edits.
		// Don't write anything (would clobber a working ConfigMap).
		w.logger.Debug("active-policy sync: no NullfieldPolicy with label",
			"label", "nullfield.io/active-for="+w.activeTargetLabel)
		return
	}

	pickedSpec, _ := picked["spec"].(map[string]any)
	if pickedSpec == nil {
		w.logger.Warn("active-policy sync: picked policy has no spec", "name", pickedName)
		return
	}

	policyYAML, err := yaml.Marshal(map[string]any{
		"apiVersion": "nullfield.io/v1alpha1",
		"kind":       "NullfieldPolicy",
		"metadata": map[string]any{
			"name":      pickedName,
			"namespace": w.namespace,
		},
		"spec": pickedSpec,
	})
	if err != nil {
		w.logger.Warn("active-policy sync: failed to marshal", "name", pickedName, "error", err)
		return
	}
	if _, err := policy.ParseSpec(policyYAML); err != nil {
		w.logger.Error("active-policy sync: not publishing a policy the sidecar would refuse; keeping the current one",
			"name", pickedName, "error", err)
		return
	}

	// Change-detection so we don't churn the ConfigMap (and trigger pointless
	// sidecar reloads) when nothing changed. This has to hash the whole
	// document: a length-plus-prefix signature misses any edit that preserves
	// the serialized length, and the prefix is the apiVersion/kind header,
	// which never varies.
	w.mu.Lock()
	prev := w.lastActiveSig
	w.mu.Unlock()
	sig := pickedName + ":" + artifactHash(policyYAML)
	if sig == prev {
		return
	}

	if err := w.upsertConfigMap(ctx, w.namespace, w.activeTargetCM,
		map[string]string{w.activeTargetCMKey: string(policyYAML)},
		map[string]string{
			"nullfield.io/managed-by":    "crd-controller",
			"nullfield.io/active-source": pickedName,
			"nullfield.io/sidecar-for":   w.activeTargetLabel,
		},
	); err != nil {
		w.logger.Warn("active-policy sync: failed to write ConfigMap",
			"configmap", w.activeTargetCM, "key", w.activeTargetCMKey, "error", err)
		return
	}

	w.mu.Lock()
	w.lastActiveSig = sig
	w.mu.Unlock()
	w.logger.Info("active-policy sync: bridged NullfieldPolicy to sidecar ConfigMap",
		"policy", pickedName,
		"configmap", w.activeTargetCM,
		"key", w.activeTargetCMKey,
		"label", w.activeTargetLabel)
}

func (w *Watcher) syncPolicies(ctx context.Context) {
	policies, err := w.listCRD(ctx, "nullfieldpolicies")
	if err != nil {
		w.logger.Warn("failed to list NullfieldPolicies", "error", err)
		return
	}

	items, _ := policies["items"].([]any)
	for _, item := range items {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		meta, _ := obj["metadata"].(map[string]any)
		name, _ := meta["name"].(string)
		ns, _ := meta["namespace"].(string)
		if ns == "" {
			ns = w.namespace
		}

		spec, _ := obj["spec"].(map[string]any)
		if spec == nil {
			continue
		}

		policyYAML, err := yaml.Marshal(map[string]any{
			"apiVersion": "nullfield.io/v1alpha1",
			"kind":       "NullfieldPolicy",
			"metadata": map[string]any{
				"name":      name,
				"namespace": ns,
			},
			"spec": spec,
		})
		if err != nil {
			w.logger.Warn("failed to marshal policy", "name", name, "error", err)
			continue
		}
		if _, err := policy.ParseSpec(policyYAML); err != nil {
			w.logger.Error("not publishing a policy the sidecar would refuse; keeping the current one",
				"name", name, "error", err)
			continue
		}

		cmName := fmt.Sprintf("nullfield-policy-%s", name)
		if err := w.upsertConfigMap(ctx, ns, cmName, map[string]string{
			"policy.yaml": string(policyYAML),
		}, map[string]string{
			"nullfield.io/managed-by":  "crd-controller",
			"nullfield.io/source-kind": "NullfieldPolicy",
			"nullfield.io/source-name": name,
		}); err != nil {
			w.logger.Warn("failed to sync policy ConfigMap", "name", cmName, "error", err)
		} else {
			w.logger.Info("synced NullfieldPolicy to ConfigMap", "policy", name, "configmap", cmName, "namespace", ns)
		}
	}
}

func (w *Watcher) syncAgenticFlows(ctx context.Context) {
	flows, err := w.listCRD(ctx, "agenticflows")
	if err != nil {
		w.logger.Warn("failed to list AgenticFlows", "error", err)
		return
	}

	items, _ := flows["items"].([]any)
	for _, item := range items {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		doc, name, ns, err := parseAgenticFlow(obj, w.namespace)
		if err != nil {
			w.logger.Warn("failed to parse AgenticFlow", "error", err)
			continue
		}

		artifacts, err := flow.Compile(doc)
		if err != nil {
			w.logger.Warn("failed to compile AgenticFlow", "name", name, "error", err)
			w.patchAgenticFlowStatus(ctx, ns, name, agenticFlowStatus{
				ObservedGeneration: resourceGeneration(obj),
				Conditions: []agenticFlowCondition{newAgenticFlowCondition(
					"Compiled",
					"False",
					"CompileFailed",
					err.Error(),
				)},
			})
			continue
		}
		compiledYAML, err := flow.MarshalArtifactsYAML(artifacts)
		if err != nil {
			w.logger.Warn("failed to marshal AgenticFlow artifacts", "name", name, "error", err)
			w.patchAgenticFlowStatus(ctx, ns, name, agenticFlowStatus{
				ObservedGeneration: resourceGeneration(obj),
				Conditions: []agenticFlowCondition{newAgenticFlowCondition(
					"Compiled",
					"False",
					"MarshalFailed",
					err.Error(),
				)},
			})
			continue
		}
		policyYAML, err := yaml.Marshal(artifacts.Policy)
		if err != nil {
			w.logger.Warn("failed to marshal AgenticFlow policy", "name", name, "error", err)
			continue
		}
		if _, err := policy.ParseSpec(policyYAML); err != nil {
			w.logger.Error("AgenticFlow compiled to a policy the sidecar would refuse", "name", name, "error", err)
			w.patchAgenticFlowStatus(ctx, ns, name, agenticFlowStatus{
				ObservedGeneration: resourceGeneration(obj),
				Conditions: []agenticFlowCondition{newAgenticFlowCondition(
					"Compiled", "False", "PolicyInvalid", err.Error(),
				)},
			})
			continue
		}
		registryYAML, err := yaml.Marshal(artifacts.Registry)
		if err != nil {
			w.logger.Warn("failed to marshal AgenticFlow registry", "name", name, "error", err)
			continue
		}

		generatedArtifacts, generatedCondition := w.reconcileGeneratedControls(ctx, ns, doc.Spec.GeneratedControls, artifacts)

		cmName := fmt.Sprintf("nullfield-flow-%s", name)
		if err := w.upsertConfigMap(ctx, ns, cmName, map[string]string{
			"compiled.yaml": string(compiledYAML),
			"policy.yaml":   string(policyYAML),
			"tools.yaml":    string(registryYAML),
		}, map[string]string{
			"nullfield.io/managed-by":  "crd-controller",
			"nullfield.io/source-kind": "AgenticFlow",
			"nullfield.io/source-name": name,
		}); err != nil {
			w.logger.Warn("failed to sync AgenticFlow ConfigMap", "name", cmName, "error", err)
			w.patchAgenticFlowStatus(ctx, ns, name, agenticFlowStatus{
				ObservedGeneration: resourceGeneration(obj),
				ArtifactHash:       artifactHash(compiledYAML),
				ConfigMapName:      cmName,
				GeneratedArtifacts: generatedArtifacts,
				Conditions: append([]agenticFlowCondition{newAgenticFlowCondition(
					"Compiled",
					"False",
					"ConfigMapSyncFailed",
					err.Error(),
				)}, generatedCondition...),
			})
		} else {
			w.patchAgenticFlowStatus(ctx, ns, name, agenticFlowStatus{
				ObservedGeneration: resourceGeneration(obj),
				ArtifactHash:       artifactHash(compiledYAML),
				ConfigMapName:      cmName,
				GeneratedArtifacts: generatedArtifacts,
				Conditions: append([]agenticFlowCondition{newAgenticFlowCondition(
					"Compiled",
					"True",
					"CompileSucceeded",
					"AgenticFlow compiled and synced to ConfigMap",
				)}, generatedCondition...),
			})
			w.logger.Info("synced AgenticFlow to ConfigMap", "flow", name, "configmap", cmName, "namespace", ns)
		}
	}
}

type agenticFlowStatus struct {
	ObservedGeneration int64                     `json:"observedGeneration,omitempty"`
	ArtifactHash       string                    `json:"artifactHash,omitempty"`
	ConfigMapName      string                    `json:"configMapName,omitempty"`
	GeneratedArtifacts []generatedArtifactStatus `json:"generatedArtifacts,omitempty"`
	Conditions         []agenticFlowCondition    `json:"conditions,omitempty"`
	LastReconciledAt   string                    `json:"lastReconciledAt,omitempty"`
}

type generatedArtifactStatus struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
	Hash      string `json:"hash"`
	Mode      string `json:"mode"`
	Applied   bool   `json:"applied"`
}

type agenticFlowCondition struct {
	Type               string `json:"type"`
	Status             string `json:"status"`
	Reason             string `json:"reason,omitempty"`
	Message            string `json:"message,omitempty"`
	LastTransitionTime string `json:"lastTransitionTime"`
}

func newAgenticFlowCondition(conditionType, status, reason, message string) agenticFlowCondition {
	return agenticFlowCondition{
		Type:               conditionType,
		Status:             status,
		Reason:             reason,
		Message:            message,
		LastTransitionTime: time.Now().UTC().Format(time.RFC3339),
	}
}

func artifactHash(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func resourceGeneration(obj map[string]any) int64 {
	meta, _ := obj["metadata"].(map[string]any)
	switch v := meta["generation"].(type) {
	case int64:
		return v
	case int:
		return int64(v)
	case float64:
		return int64(v)
	case json.Number:
		n, _ := v.Int64()
		return n
	default:
		return 0
	}
}

func (w *Watcher) patchAgenticFlowStatus(ctx context.Context, ns, name string, status agenticFlowStatus) {
	status.LastReconciledAt = time.Now().UTC().Format(time.RFC3339)
	url := fmt.Sprintf("%s/apis/nullfield.io/v1alpha1/namespaces/%s/agenticflows/%s/status", w.api.Base, ns, name)
	if err := w.k8sMergePatch(ctx, url, map[string]any{"status": status}); err != nil {
		w.logger.Warn("failed to patch AgenticFlow status", "name", name, "error", err)
	}
}

type generatedControlObject struct {
	Kind      string
	Name      string
	Namespace string
	Object    any
}

func (w *Watcher) reconcileGeneratedControls(ctx context.Context, namespace string, spec *flow.GeneratedControlsSpec, artifacts flow.Artifacts) ([]generatedArtifactStatus, []agenticFlowCondition) {
	mode := "preview"
	if spec != nil && spec.Mode != "" {
		mode = spec.Mode
	}
	applySet := map[string]struct{}{}
	if spec != nil {
		for _, kind := range spec.Apply {
			applySet[kind] = struct{}{}
		}
	}

	var statuses []generatedArtifactStatus
	var applyErrors []string
	for _, obj := range generatedControlObjects(namespace, artifacts) {
		data, err := yaml.Marshal(obj.Object)
		hash := ""
		if err == nil {
			hash = artifactHash(data)
		}
		applied := false
		if mode == "apply" {
			if _, ok := applySet[obj.Kind]; ok {
				if err := w.upsertGeneratedControl(ctx, obj); err != nil {
					applyErrors = append(applyErrors, fmt.Sprintf("%s/%s: %v", obj.Kind, obj.Name, err))
				} else {
					applied = true
				}
			}
		}
		statuses = append(statuses, generatedArtifactStatus{
			Kind:      obj.Kind,
			Name:      obj.Name,
			Namespace: obj.Namespace,
			Hash:      hash,
			Mode:      mode,
			Applied:   applied,
		})
	}

	if len(statuses) == 0 {
		return nil, nil
	}
	if mode != "apply" {
		return statuses, []agenticFlowCondition{newAgenticFlowCondition(
			"GeneratedControlsPreviewed",
			"True",
			"PreviewReady",
			"Generated controls are available in compiled.yaml",
		)}
	}
	if len(applyErrors) > 0 {
		return statuses, []agenticFlowCondition{newAgenticFlowCondition(
			"GeneratedControlsApplied",
			"False",
			"ApplyFailed",
			strings.Join(applyErrors, "; "),
		)}
	}
	return statuses, []agenticFlowCondition{newAgenticFlowCondition(
		"GeneratedControlsApplied",
		"True",
		"ApplySucceeded",
		"Requested generated controls were applied",
	)}
}

func generatedControlObjects(namespace string, artifacts flow.Artifacts) []generatedControlObject {
	var out []generatedControlObject
	for _, obj := range artifacts.NetworkPolicies {
		out = append(out, generatedControlObject{Kind: obj.Kind, Name: obj.Metadata.Name, Namespace: namespaceOr(obj.Metadata.Namespace, namespace), Object: obj})
	}
	for _, obj := range artifacts.IstioAuthorizationPolicies {
		out = append(out, generatedControlObject{Kind: obj.Kind, Name: obj.Metadata.Name, Namespace: namespaceOr(obj.Metadata.Namespace, namespace), Object: obj})
	}
	for _, obj := range artifacts.CiliumNetworkPolicies {
		out = append(out, generatedControlObject{Kind: obj.Kind, Name: obj.Metadata.Name, Namespace: namespaceOr(obj.Metadata.Namespace, namespace), Object: obj})
	}
	for _, obj := range artifacts.LinkerdServers {
		out = append(out, generatedControlObject{Kind: obj.Kind, Name: obj.Metadata.Name, Namespace: namespaceOr(obj.Metadata.Namespace, namespace), Object: obj})
	}
	for _, obj := range artifacts.LinkerdServerAuthorizations {
		out = append(out, generatedControlObject{Kind: obj.Kind, Name: obj.Metadata.Name, Namespace: namespaceOr(obj.Metadata.Namespace, namespace), Object: obj})
	}
	for _, obj := range artifacts.TracingPoliciesNamespaced {
		out = append(out, generatedControlObject{Kind: obj.Kind, Name: obj.Metadata.Name, Namespace: namespaceOr(obj.Metadata.Namespace, namespace), Object: obj})
	}
	return out
}

func namespaceOr(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func (w *Watcher) upsertGeneratedControl(ctx context.Context, obj generatedControlObject) error {
	resource, ok := generatedControlResource(obj.Kind)
	if !ok {
		return fmt.Errorf("unsupported generated control kind %q", obj.Kind)
	}
	if obj.Namespace == "" {
		obj.Namespace = w.namespace
	}
	raw, err := json.Marshal(obj.Object)
	if err != nil {
		return err
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		return err
	}
	url := fmt.Sprintf("%s/apis/%s/namespaces/%s/%s/%s", w.api.Base, resource.apiVersion, obj.Namespace, resource.plural, obj.Name)
	if existing, err := w.k8sGet(ctx, url); err == nil && existing != nil {
		if generatedControlUnchanged(existing, payload) {
			return nil
		}
		if existingMeta, ok := existing["metadata"].(map[string]any); ok {
			if rv, _ := existingMeta["resourceVersion"].(string); rv != "" {
				payloadMeta, _ := payload["metadata"].(map[string]any)
				if payloadMeta == nil {
					payloadMeta = map[string]any{}
					payload["metadata"] = payloadMeta
				}
				payloadMeta["resourceVersion"] = rv
			}
		}
		return w.k8sPut(ctx, url, payload)
	}
	createURL := fmt.Sprintf("%s/apis/%s/namespaces/%s/%s", w.api.Base, resource.apiVersion, obj.Namespace, resource.plural)
	return w.k8sPost(ctx, createURL, payload)
}

func generatedControlUnchanged(existing, desired map[string]any) bool {
	if !reflect.DeepEqual(existing["spec"], desired["spec"]) {
		return false
	}
	existingMeta, _ := existing["metadata"].(map[string]any)
	desiredMeta, _ := desired["metadata"].(map[string]any)
	desiredLabels, _ := desiredMeta["labels"].(map[string]any)
	existingLabels, _ := existingMeta["labels"].(map[string]any)
	for k, v := range desiredLabels {
		if existingLabels[k] != v {
			return false
		}
	}
	return true
}

type generatedControlResourceRef struct {
	apiVersion string
	plural     string
}

func generatedControlResource(kind string) (generatedControlResourceRef, bool) {
	switch kind {
	case "NetworkPolicy":
		return generatedControlResourceRef{apiVersion: "networking.k8s.io/v1", plural: "networkpolicies"}, true
	case "AuthorizationPolicy":
		return generatedControlResourceRef{apiVersion: "security.istio.io/v1beta1", plural: "authorizationpolicies"}, true
	case "CiliumNetworkPolicy":
		return generatedControlResourceRef{apiVersion: "cilium.io/v2", plural: "ciliumnetworkpolicies"}, true
	case "Server":
		return generatedControlResourceRef{apiVersion: "policy.linkerd.io/v1beta3", plural: "servers"}, true
	case "ServerAuthorization":
		return generatedControlResourceRef{apiVersion: "policy.linkerd.io/v1beta1", plural: "serverauthorizations"}, true
	case flow.KindTracingPolicyNamespaced:
		return generatedControlResourceRef{apiVersion: "cilium.io/v1alpha1", plural: "tracingpoliciesnamespaced"}, true
	default:
		return generatedControlResourceRef{}, false
	}
}

func parseAgenticFlow(obj map[string]any, fallbackNamespace string) (flow.AgenticFlow, string, string, error) {
	data, err := yaml.Marshal(obj)
	if err != nil {
		return flow.AgenticFlow{}, "", "", err
	}
	doc, err := flow.LoadYAML(data)
	if err != nil {
		return flow.AgenticFlow{}, "", "", err
	}
	name := doc.Metadata.Name
	if name == "" {
		return flow.AgenticFlow{}, "", "", fmt.Errorf("metadata.name is required")
	}
	ns := doc.Metadata.Namespace
	if ns == "" {
		ns = fallbackNamespace
		doc.Metadata.Namespace = ns
	}
	if doc.APIVersion == "" {
		doc.APIVersion = "nullfield.io/v1alpha1"
	}
	if doc.Kind == "" {
		doc.Kind = flow.KindAgenticFlow
	}
	return doc, name, ns, nil
}

func (w *Watcher) syncRegistries(ctx context.Context) {
	registries, err := w.listCRD(ctx, "toolregistries")
	if err != nil {
		w.logger.Warn("failed to list ToolRegistries", "error", err)
		return
	}

	items, _ := registries["items"].([]any)
	for _, item := range items {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		meta, _ := obj["metadata"].(map[string]any)
		name, _ := meta["name"].(string)
		ns, _ := meta["namespace"].(string)
		if ns == "" {
			ns = w.namespace
		}

		tools, _ := obj["tools"].([]any)

		registryYAML, err := yaml.Marshal(map[string]any{
			"apiVersion": "nullfield/v1alpha1",
			"kind":       "ToolRegistry",
			"metadata": map[string]any{
				"name": name,
			},
			"tools": tools,
		})
		if err != nil {
			w.logger.Warn("failed to marshal registry", "name", name, "error", err)
			continue
		}

		cmName := fmt.Sprintf("nullfield-registry-%s", name)
		if err := w.upsertConfigMap(ctx, ns, cmName, map[string]string{
			"tools.yaml": string(registryYAML),
		}, map[string]string{
			"nullfield.io/managed-by":  "crd-controller",
			"nullfield.io/source-kind": "ToolRegistry",
			"nullfield.io/source-name": name,
		}); err != nil {
			w.logger.Warn("failed to sync registry ConfigMap", "name", cmName, "error", err)
		} else {
			w.logger.Info("synced ToolRegistry to ConfigMap", "registry", name, "configmap", cmName, "namespace", ns)
		}
	}
}

func (w *Watcher) listCRD(ctx context.Context, resource string) (map[string]any, error) {
	url := fmt.Sprintf("%s/apis/nullfield.io/v1alpha1/namespaces/%s/%s", w.api.Base, w.namespace, resource)
	return w.k8sGet(ctx, url)
}

func (w *Watcher) upsertConfigMap(ctx context.Context, ns, name string, data map[string]string, labels map[string]string) error {
	url := fmt.Sprintf("%s/api/v1/namespaces/%s/configmaps/%s", w.api.Base, ns, name)

	existing, err := w.k8sGet(ctx, url)
	if err == nil && existing != nil {
		cm := map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata": map[string]any{
				"name":      name,
				"namespace": ns,
				"labels":    labels,
			},
			"data": data,
		}
		return w.k8sPut(ctx, url, cm)
	}

	cm := map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata": map[string]any{
			"name":      name,
			"namespace": ns,
			"labels":    labels,
		},
		"data": data,
	}
	createURL := fmt.Sprintf("%s/api/v1/namespaces/%s/configmaps", w.api.Base, ns)
	return w.k8sPost(ctx, createURL, cm)
}

func (w *Watcher) k8sGet(ctx context.Context, url string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := w.api.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}

	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("not found")
	}
	if resp.StatusCode >= 400 {
		msg := string(body)
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
	}

	var result map[string]any
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}
	return result, nil
}

func (w *Watcher) k8sPut(ctx context.Context, url string, obj any) error {
	body, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := w.api.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("PUT %d: %s", resp.StatusCode, string(b))
	}
	return nil
}

func (w *Watcher) k8sMergePatch(ctx context.Context, url string, obj any) error {
	body, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, url, strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/merge-patch+json")

	resp, err := w.api.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("PATCH %d: %s", resp.StatusCode, string(b))
	}
	return nil
}

func (w *Watcher) k8sPost(ctx context.Context, url string, obj any) error {
	body, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := w.api.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("POST %d: %s", resp.StatusCode, string(b))
	}
	return nil
}
