package flow

import (
	"bytes"
	"fmt"
	"maps"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"

	v1alpha1 "github.com/babywyrm/nullfield/api/v1alpha1"
	"gopkg.in/yaml.v3"
)

const (
	KindAgenticFlow             = "AgenticFlow"
	KindNullfieldPolicy         = "NullfieldPolicy"
	KindToolRegistry            = "ToolRegistry"
	KindTracingPolicyNamespaced = "TracingPolicyNamespaced"
	DefaultMCPMethod            = "tools/call"

	HostEnforcementMonitor     = "monitor"
	HostEnforcementSigkill     = "sigkill"
	HostEnforcementLSMOverride = "lsm-override"
)

// AgenticFlow is a higher-level intent document for one agentic path.
// It compiles into the existing NullfieldPolicy and ToolRegistry surfaces.
type AgenticFlow struct {
	APIVersion string            `json:"apiVersion" yaml:"apiVersion"`
	Kind       string            `json:"kind" yaml:"kind"`
	Metadata   v1alpha1.Metadata `json:"metadata" yaml:"metadata"`
	Spec       FlowSpec          `json:"spec" yaml:"spec"`
}

type FlowSpec struct {
	Selector          v1alpha1.Selector         `json:"selector" yaml:"selector"`
	Lane              string                    `json:"lane,omitempty" yaml:"lane,omitempty"`
	Transport         string                    `json:"transport,omitempty" yaml:"transport,omitempty"`
	RequireIdentity   *bool                     `json:"requireIdentity,omitempty" yaml:"requireIdentity,omitempty"`
	Network           *NetworkSpec              `json:"network,omitempty" yaml:"network,omitempty"`
	Mesh              *MeshSpec                 `json:"mesh,omitempty" yaml:"mesh,omitempty"`
	Host              *HostSpec                 `json:"host,omitempty" yaml:"host,omitempty"`
	GeneratedControls *GeneratedControlsSpec    `json:"generatedControls,omitempty" yaml:"generatedControls,omitempty"`
	Credentials       []FlowCredential              `json:"credentials,omitempty" yaml:"credentials,omitempty"`
	Identity          *v1alpha1.IdentityConfig      `json:"identity,omitempty" yaml:"identity,omitempty"`
	RunToken          *v1alpha1.RunTokenConfig      `json:"runToken,omitempty" yaml:"runToken,omitempty"`
	HTTPSignature     *v1alpha1.HTTPSignatureConfig `json:"httpSignature,omitempty" yaml:"httpSignature,omitempty"`
	IntentToken       *v1alpha1.IntentTokenConfig   `json:"intentToken,omitempty" yaml:"intentToken,omitempty"`
	Integrity         *v1alpha1.IntegrityConfig     `json:"integrity,omitempty" yaml:"integrity,omitempty"`
	Anomaly           *v1alpha1.AnomalyConfig       `json:"anomaly,omitempty" yaml:"anomaly,omitempty"`
	CircuitBreaker    v1alpha1.CircuitBreaker       `json:"circuitBreaker,omitempty" yaml:"circuitBreaker,omitempty"`
	Audit             v1alpha1.AuditConfig          `json:"audit,omitempty" yaml:"audit,omitempty"`
	Tools             []FlowTool                `json:"tools" yaml:"tools"`
}

type GeneratedControlsSpec struct {
	Mode  string   `json:"mode,omitempty" yaml:"mode,omitempty"`
	Apply []string `json:"apply,omitempty" yaml:"apply,omitempty"`
}

// HostSpec declares kernel-level execution, filesystem, and raw socket bounds
// for pods matching spec.selector. Compile translates HostSpec into both a
// Cilium Tetragon TracingPolicyNamespaced CR and Transport B/C/D rules on the
// compiled NullfieldPolicy so nullfield-tetragon taints pod/run posture.
type HostSpec struct {
	Enforcement     string   `json:"enforcement,omitempty" yaml:"enforcement,omitempty"`
	AllowedBinaries []string `json:"allowedBinaries,omitempty" yaml:"allowedBinaries,omitempty"`
	DenyPaths       []string `json:"denyPaths,omitempty" yaml:"denyPaths,omitempty"`
	DenyRawEgress   []string `json:"denyRawEgress,omitempty" yaml:"denyRawEgress,omitempty"`
}

type NetworkSpec struct {
	Egress []EgressDestination `json:"egress,omitempty" yaml:"egress,omitempty"`
}

type EgressDestination struct {
	Name  string `json:"name,omitempty" yaml:"name,omitempty"`
	CIDR  string `json:"cidr" yaml:"cidr"`
	Ports []int  `json:"ports,omitempty" yaml:"ports,omitempty"`
}

type MeshSpec struct {
	Istio   *IstioAuthzSpec `json:"istio,omitempty" yaml:"istio,omitempty"`
	Cilium  *CiliumSpec     `json:"cilium,omitempty" yaml:"cilium,omitempty"`
	Linkerd *LinkerdSpec    `json:"linkerd,omitempty" yaml:"linkerd,omitempty"`
}

type IstioAuthzSpec struct {
	Principals []string `json:"principals,omitempty" yaml:"principals,omitempty"`
	Ports      []int    `json:"ports,omitempty" yaml:"ports,omitempty"`
}

type CiliumSpec struct {
	Ingress []CiliumIngressRule `json:"ingress,omitempty" yaml:"ingress,omitempty"`
}

type CiliumIngressRule struct {
	FromEndpoints []map[string]string `json:"fromEndpoints,omitempty" yaml:"fromEndpoints,omitempty"`
	Port          int                 `json:"port" yaml:"port"`
	Methods       []string            `json:"methods,omitempty" yaml:"methods,omitempty"`
	Paths         []string            `json:"paths,omitempty" yaml:"paths,omitempty"`
}

type LinkerdSpec struct {
	Servers []LinkerdServerSpec `json:"servers,omitempty" yaml:"servers,omitempty"`
}

type LinkerdServerSpec struct {
	Name       string   `json:"name" yaml:"name"`
	Port       int      `json:"port" yaml:"port"`
	Identities []string `json:"identities,omitempty" yaml:"identities,omitempty"`
}

type FlowCredential struct {
	Name        string            `json:"name" yaml:"name"`
	From        string            `json:"from" yaml:"from"`
	SecretRef   string            `json:"secretRef" yaml:"secretRef"`
	InjectAs    string            `json:"injectAs,omitempty" yaml:"injectAs,omitempty"`
	OAuth       *OAuthSpec        `json:"oauth,omitempty" yaml:"oauth,omitempty"`
	AuditLabels map[string]string `json:"auditLabels,omitempty" yaml:"auditLabels,omitempty"`
}

type OAuthSpec struct {
	Issuer       string   `json:"issuer,omitempty" yaml:"issuer,omitempty"`
	TokenURL     string   `json:"tokenUrl,omitempty" yaml:"tokenUrl,omitempty"`
	Audience     string   `json:"audience,omitempty" yaml:"audience,omitempty"`
	Scopes       []string `json:"scopes,omitempty" yaml:"scopes,omitempty"`
	SubjectToken string   `json:"subjectToken,omitempty" yaml:"subjectToken,omitempty"`
	ActorClaim   string   `json:"actorClaim,omitempty" yaml:"actorClaim,omitempty"`
}

type FlowTool struct {
	Name           string                   `json:"name" yaml:"name"`
	Description    string                   `json:"description,omitempty" yaml:"description,omitempty"`
	Action         v1alpha1.Action          `json:"action" yaml:"action"`
	MCPMethod      string                   `json:"mcpMethod,omitempty" yaml:"mcpMethod,omitempty"`
	When           *v1alpha1.WhenCondition  `json:"when,omitempty" yaml:"when,omitempty"`
	Hold           *v1alpha1.HoldConfig     `json:"hold,omitempty" yaml:"hold,omitempty"`
	Scope          *v1alpha1.ScopeConfig    `json:"scope,omitempty" yaml:"scope,omitempty"`
	Budget         *v1alpha1.BudgetConfig   `json:"budget,omitempty" yaml:"budget,omitempty"`
	CredentialRefs []string                 `json:"credentialRefs,omitempty" yaml:"credentialRefs,omitempty"`
	Credentials    []v1alpha1.CredentialRef `json:"credentials,omitempty" yaml:"credentials,omitempty"`
	AllowedScopes  []string                 `json:"allowedScopes,omitempty" yaml:"allowedScopes,omitempty"`
	SignatureHash  string                   `json:"signatureHash,omitempty" yaml:"signatureHash,omitempty"`
	MaxCallsPerMin int                      `json:"maxCallsPerMinute,omitempty" yaml:"maxCallsPerMinute,omitempty"`
	AuditLabels    map[string]string        `json:"auditLabels,omitempty" yaml:"auditLabels,omitempty"`
	Reason         string                   `json:"reason,omitempty" yaml:"reason,omitempty"`
}

type Artifacts struct {
	Policy                      v1alpha1.NullfieldPolicy
	Registry                    v1alpha1.ToolRegistry
	NetworkPolicies             []NetworkPolicy
	IstioAuthorizationPolicies  []IstioAuthorizationPolicy
	CiliumNetworkPolicies       []CiliumNetworkPolicy
	LinkerdServers              []LinkerdServer
	LinkerdServerAuthorizations []LinkerdServerAuthorization
	TracingPoliciesNamespaced   []TracingPolicyNamespaced
}

type TracingPolicyNamespaced struct {
	APIVersion string                      `json:"apiVersion" yaml:"apiVersion"`
	Kind       string                      `json:"kind" yaml:"kind"`
	Metadata   v1alpha1.Metadata           `json:"metadata" yaml:"metadata"`
	Spec       TracingPolicyNamespacedSpec `json:"spec" yaml:"spec"`
}

type TracingPolicyNamespacedSpec struct {
	PodSelector v1alpha1.Selector `json:"podSelector" yaml:"podSelector"`
	KProbes     []TetragonKProbe  `json:"kprobes,omitempty" yaml:"kprobes,omitempty"`
	LSMHooks    []TetragonLSMHook `json:"lsmhooks,omitempty" yaml:"lsmhooks,omitempty"`
}

type TetragonKProbe struct {
	Call      string             `json:"call" yaml:"call"`
	Syscall   bool               `json:"syscall" yaml:"syscall"`
	Args      []TetragonArg      `json:"args,omitempty" yaml:"args,omitempty"`
	Selectors []TetragonSelector `json:"selectors,omitempty" yaml:"selectors,omitempty"`
}

type TetragonLSMHook struct {
	Hook      string             `json:"hook" yaml:"hook"`
	Args      []TetragonArg      `json:"args,omitempty" yaml:"args,omitempty"`
	Selectors []TetragonSelector `json:"selectors,omitempty" yaml:"selectors,omitempty"`
}

type TetragonArg struct {
	Index int    `json:"index" yaml:"index"`
	Type  string `json:"type" yaml:"type"`
}

type TetragonSelector struct {
	MatchNamespaces []TetragonMatchNamespace `json:"matchNamespaces,omitempty" yaml:"matchNamespaces,omitempty"`
	MatchArgs       []TetragonMatchArg       `json:"matchArgs,omitempty" yaml:"matchArgs,omitempty"`
	MatchActions    []TetragonAction         `json:"matchActions,omitempty" yaml:"matchActions,omitempty"`
}

type TetragonMatchNamespace struct {
	Namespace string   `json:"namespace" yaml:"namespace"`
	Operator  string   `json:"operator" yaml:"operator"`
	Values    []string `json:"values" yaml:"values"`
}

type TetragonMatchArg struct {
	Index    int      `json:"index" yaml:"index"`
	Operator string   `json:"operator" yaml:"operator"`
	Values   []string `json:"values" yaml:"values"`
}

type TetragonAction struct {
	Action   string `json:"action" yaml:"action"`
	ArgError *int   `json:"argError,omitempty" yaml:"argError,omitempty"`
}

type NetworkPolicy struct {
	APIVersion string            `json:"apiVersion" yaml:"apiVersion"`
	Kind       string            `json:"kind" yaml:"kind"`
	Metadata   v1alpha1.Metadata `json:"metadata" yaml:"metadata"`
	Spec       NetworkPolicySpec `json:"spec" yaml:"spec"`
}

type NetworkPolicySpec struct {
	PodSelector v1alpha1.Selector `json:"podSelector" yaml:"podSelector"`
	PolicyTypes []string          `json:"policyTypes" yaml:"policyTypes"`
	Egress      []NetworkEgress   `json:"egress" yaml:"egress"`
}

type NetworkEgress struct {
	To    []NetworkPeer `json:"to" yaml:"to"`
	Ports []NetworkPort `json:"ports,omitempty" yaml:"ports,omitempty"`
}

type NetworkPeer struct {
	IPBlock IPBlock `json:"ipBlock" yaml:"ipBlock"`
}

type IPBlock struct {
	CIDR string `json:"cidr" yaml:"cidr"`
}

type NetworkPort struct {
	Protocol string `json:"protocol" yaml:"protocol"`
	Port     int    `json:"port" yaml:"port"`
}

type IstioAuthorizationPolicy struct {
	APIVersion string                       `json:"apiVersion" yaml:"apiVersion"`
	Kind       string                       `json:"kind" yaml:"kind"`
	Metadata   v1alpha1.Metadata            `json:"metadata" yaml:"metadata"`
	Spec       IstioAuthorizationPolicySpec `json:"spec" yaml:"spec"`
}

type IstioAuthorizationPolicySpec struct {
	Selector IstioSelector `json:"selector" yaml:"selector"`
	Action   string        `json:"action" yaml:"action"`
	Rules    []IstioRule   `json:"rules" yaml:"rules"`
}

type IstioSelector struct {
	MatchLabels map[string]string `json:"matchLabels" yaml:"matchLabels"`
}

type IstioRule struct {
	From []IstioFrom `json:"from,omitempty" yaml:"from,omitempty"`
	To   []IstioTo   `json:"to,omitempty" yaml:"to,omitempty"`
}

type IstioFrom struct {
	Source IstioSource `json:"source" yaml:"source"`
}

type IstioSource struct {
	Principals []string `json:"principals,omitempty" yaml:"principals,omitempty"`
}

type IstioTo struct {
	Operation IstioOperation `json:"operation" yaml:"operation"`
}

type IstioOperation struct {
	Ports []string `json:"ports,omitempty" yaml:"ports,omitempty"`
}

type CiliumNetworkPolicy struct {
	APIVersion string                  `json:"apiVersion" yaml:"apiVersion"`
	Kind       string                  `json:"kind" yaml:"kind"`
	Metadata   v1alpha1.Metadata       `json:"metadata" yaml:"metadata"`
	Spec       CiliumNetworkPolicySpec `json:"spec" yaml:"spec"`
}

type CiliumNetworkPolicySpec struct {
	EndpointSelector CiliumEndpointSelector `json:"endpointSelector" yaml:"endpointSelector"`
	Ingress          []CiliumIngress        `json:"ingress,omitempty" yaml:"ingress,omitempty"`
}

type CiliumEndpointSelector struct {
	MatchLabels map[string]string `json:"matchLabels" yaml:"matchLabels"`
}

type CiliumIngress struct {
	FromEndpoints []map[string]string `json:"fromEndpoints" yaml:"fromEndpoints"`
	ToPorts       []CiliumToPorts     `json:"toPorts" yaml:"toPorts"`
}

type CiliumToPorts struct {
	Ports []CiliumPortRule `json:"ports" yaml:"ports"`
	Rules CiliumL7Rules    `json:"rules,omitempty" yaml:"rules,omitempty"`
}

type CiliumPortRule struct {
	Port     string `json:"port" yaml:"port"`
	Protocol string `json:"protocol" yaml:"protocol"`
}

type CiliumL7Rules struct {
	HTTP []CiliumHTTPRule `json:"http,omitempty" yaml:"http,omitempty"`
}

type CiliumHTTPRule struct {
	Method string `json:"method,omitempty" yaml:"method,omitempty"`
	Path   string `json:"path,omitempty" yaml:"path,omitempty"`
}

type LinkerdServer struct {
	APIVersion string            `json:"apiVersion" yaml:"apiVersion"`
	Kind       string            `json:"kind" yaml:"kind"`
	Metadata   v1alpha1.Metadata `json:"metadata" yaml:"metadata"`
	Spec       LinkerdServerBody `json:"spec" yaml:"spec"`
}

type LinkerdServerBody struct {
	PodSelector   v1alpha1.Selector `json:"podSelector" yaml:"podSelector"`
	Port          int               `json:"port" yaml:"port"`
	ProxyProtocol string            `json:"proxyProtocol" yaml:"proxyProtocol"`
}

type LinkerdServerAuthorization struct {
	APIVersion string                         `json:"apiVersion" yaml:"apiVersion"`
	Kind       string                         `json:"kind" yaml:"kind"`
	Metadata   v1alpha1.Metadata              `json:"metadata" yaml:"metadata"`
	Spec       LinkerdServerAuthorizationSpec `json:"spec" yaml:"spec"`
}

type LinkerdServerAuthorizationSpec struct {
	Server LinkerdServerRef    `json:"server" yaml:"server"`
	Client LinkerdClientPolicy `json:"client" yaml:"client"`
}

type LinkerdServerRef struct {
	Name string `json:"name" yaml:"name"`
}

type LinkerdClientPolicy struct {
	MeshTLS         *LinkerdMeshTLS `json:"meshTLS,omitempty" yaml:"meshTLS,omitempty"`
	Unauthenticated bool            `json:"unauthenticated,omitempty" yaml:"unauthenticated,omitempty"`
}

type LinkerdMeshTLS struct {
	Identities []string `json:"identities" yaml:"identities"`
}

func LoadYAML(data []byte) (AgenticFlow, error) {
	var doc AgenticFlow
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return AgenticFlow{}, err
	}
	return doc, nil
}

func MarshalArtifactsYAML(artifacts Artifacts) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(artifacts.Policy); err != nil {
		return nil, err
	}
	if err := enc.Encode(artifacts.Registry); err != nil {
		return nil, err
	}
	for _, networkPolicy := range artifacts.NetworkPolicies {
		if err := enc.Encode(networkPolicy); err != nil {
			return nil, err
		}
	}
	for _, authzPolicy := range artifacts.IstioAuthorizationPolicies {
		if err := enc.Encode(authzPolicy); err != nil {
			return nil, err
		}
	}
	for _, ciliumPolicy := range artifacts.CiliumNetworkPolicies {
		if err := enc.Encode(ciliumPolicy); err != nil {
			return nil, err
		}
	}
	for _, server := range artifacts.LinkerdServers {
		if err := enc.Encode(server); err != nil {
			return nil, err
		}
	}
	for _, authz := range artifacts.LinkerdServerAuthorizations {
		if err := enc.Encode(authz); err != nil {
			return nil, err
		}
	}
	for _, tp := range artifacts.TracingPoliciesNamespaced {
		if err := enc.Encode(tp); err != nil {
			return nil, err
		}
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func Compile(doc AgenticFlow) (Artifacts, error) {
	if doc.Metadata.Name == "" {
		return Artifacts{}, fmt.Errorf("metadata.name is required")
	}
	if len(doc.Spec.Tools) == 0 {
		return Artifacts{}, fmt.Errorf("spec.tools must declare at least one tool")
	}
	if err := validateExplicitControlIntent(doc.Spec); err != nil {
		return Artifacts{}, err
	}

	metadata := doc.Metadata
	metadata.Labels = mergeLabels(metadata.Labels, flowLabels(doc.Spec))

	rules := make([]v1alpha1.Rule, 0, len(doc.Spec.Tools)+8)
	rules = append(rules, compileHostPolicyRules(doc.Spec.Selector, doc.Spec.Host)...)
	tools := make([]v1alpha1.ToolRegistryEntry, 0, len(doc.Spec.Tools))
	credentials, err := credentialMap(doc.Spec.Credentials)
	if err != nil {
		return Artifacts{}, err
	}
	requireIdentity := true
	if doc.Spec.RequireIdentity != nil {
		requireIdentity = *doc.Spec.RequireIdentity
	}

	for _, tool := range doc.Spec.Tools {
		if tool.Name == "" {
			return Artifacts{}, fmt.Errorf("tool name is required")
		}
		action := tool.Action
		if action == "" {
			action = v1alpha1.ActionAllow
		}
		resolvedCredentials, credentialLabels, err := resolveToolCredentials(tool, credentials)
		if err != nil {
			return Artifacts{}, err
		}
		if len(resolvedCredentials) > 0 {
			action = v1alpha1.ActionScope
		}

		rule := v1alpha1.Rule{
			ID:              ruleID(tool.Name, action),
			Action:          action,
			MCPMethod:       defaultString(tool.MCPMethod, DefaultMCPMethod),
			ToolNames:       []string{tool.Name},
			RequireIdentity: requireIdentity,
			When:            tool.When,
			Hold:            tool.Hold,
			Scope:           tool.Scope,
			Budget:          tool.Budget,
			AuditLabels:     mergeLabels(tool.AuditLabels, credentialLabels),
			Reason:          tool.Reason,
		}

		if len(resolvedCredentials) > 0 {
			rule.Scope = ensureScopeRequest(rule.Scope)
			rule.Scope.Request.InjectCredentials = append(rule.Scope.Request.InjectCredentials, resolvedCredentials...)
		}

		rules = append(rules, rule)
		tools = append(tools, v1alpha1.ToolRegistryEntry{
			Name:           tool.Name,
			Description:    tool.Description,
			AllowedScopes:  append([]string(nil), tool.AllowedScopes...),
			SignatureHash:  tool.SignatureHash,
			MaxCallsPerMin: tool.MaxCallsPerMin,
		})
	}

	rules = append(rules, v1alpha1.Rule{
		ID:        "default-deny",
		Action:    v1alpha1.ActionDeny,
		MCPMethod: DefaultMCPMethod,
		ToolNames: []string{"*"},
		Reason:    "no matching agentic flow rule",
	})

	return Artifacts{
		Policy: v1alpha1.NullfieldPolicy{
			APIVersion: doc.APIVersion,
			Kind:       KindNullfieldPolicy,
			Metadata:   metadata,
			Spec: v1alpha1.NullfieldPolicySpec{
				Selector:       doc.Spec.Selector,
				Identity:       doc.Spec.Identity,
				RunToken:       doc.Spec.RunToken,
				HTTPSignature:  doc.Spec.HTTPSignature,
				IntentToken:    doc.Spec.IntentToken,
				Integrity:      doc.Spec.Integrity,
				Anomaly:        doc.Spec.Anomaly,
				CircuitBreaker: doc.Spec.CircuitBreaker,
				Audit:          doc.Spec.Audit,
				Rules:          rules,
			},
		},
		Registry: v1alpha1.ToolRegistry{
			APIVersion: doc.APIVersion,
			Kind:       KindToolRegistry,
			Metadata:   metadata,
			Tools:      tools,
		},
		NetworkPolicies:             compileNetworkPolicies(doc, metadata),
		IstioAuthorizationPolicies:  compileIstioAuthorizationPolicies(doc, metadata),
		CiliumNetworkPolicies:       compileCiliumNetworkPolicies(doc, metadata),
		LinkerdServers:              compileLinkerdServers(doc, metadata),
		LinkerdServerAuthorizations: compileLinkerdServerAuthorizations(doc, metadata),
		TracingPoliciesNamespaced:   compileTracingPoliciesNamespaced(doc, metadata),
	}, nil
}

func validateExplicitControlIntent(spec FlowSpec) error {
	if err := validateGeneratedControls(spec.GeneratedControls); err != nil {
		return err
	}
	if spec.Network != nil && len(spec.Network.Egress) > 0 {
		if len(spec.Selector.MatchLabels) == 0 {
			return fmt.Errorf("spec.selector.matchLabels is required when spec.network.egress is declared")
		}
		for _, dest := range spec.Network.Egress {
			if dest.CIDR == "" {
				return fmt.Errorf("spec.network.egress[].cidr is required")
			}
			if len(dest.Ports) == 0 {
				return fmt.Errorf("spec.network.egress[].ports is required")
			}
		}
	}

	if spec.Mesh != nil && spec.Mesh.Istio != nil {
		if len(spec.Selector.MatchLabels) == 0 {
			return fmt.Errorf("spec.selector.matchLabels is required when spec.mesh.istio is declared")
		}
		if len(spec.Mesh.Istio.Principals) == 0 {
			return fmt.Errorf("spec.mesh.istio.principals is required")
		}
		if len(spec.Mesh.Istio.Ports) == 0 {
			return fmt.Errorf("spec.mesh.istio.ports is required")
		}
	}

	if spec.Mesh != nil && spec.Mesh.Cilium != nil {
		if len(spec.Selector.MatchLabels) == 0 {
			return fmt.Errorf("spec.selector.matchLabels is required when spec.mesh.cilium is declared")
		}
		if len(spec.Mesh.Cilium.Ingress) == 0 {
			return fmt.Errorf("spec.mesh.cilium.ingress is required")
		}
		for _, rule := range spec.Mesh.Cilium.Ingress {
			if len(rule.FromEndpoints) == 0 {
				return fmt.Errorf("spec.mesh.cilium.ingress[].fromEndpoints is required")
			}
			if rule.Port <= 0 {
				return fmt.Errorf("spec.mesh.cilium.ingress[].port is required")
			}
			if len(rule.Methods) == 0 {
				return fmt.Errorf("spec.mesh.cilium.ingress[].methods is required")
			}
		}
	}

	if spec.Mesh != nil && spec.Mesh.Linkerd != nil {
		if len(spec.Selector.MatchLabels) == 0 {
			return fmt.Errorf("spec.selector.matchLabels is required when spec.mesh.linkerd is declared")
		}
		if len(spec.Mesh.Linkerd.Servers) == 0 {
			return fmt.Errorf("spec.mesh.linkerd.servers is required")
		}
		for _, server := range spec.Mesh.Linkerd.Servers {
			if server.Name == "" {
				return fmt.Errorf("spec.mesh.linkerd.servers[].name is required")
			}
			if server.Port <= 0 {
				return fmt.Errorf("spec.mesh.linkerd.servers[%q].port is required", server.Name)
			}
			if len(server.Identities) == 0 {
				return fmt.Errorf("spec.mesh.linkerd.servers[%q].identities is required", server.Name)
			}
		}
	}

	if spec.Host != nil {
		if err := validateHostSpec(spec.Selector, spec.Host); err != nil {
			return err
		}
	}

	return nil
}

func validateHostSpec(selector v1alpha1.Selector, host *HostSpec) error {
	if len(selector.MatchLabels) == 0 {
		return fmt.Errorf("spec.selector.matchLabels is required when spec.host is declared")
	}
	if len(host.AllowedBinaries) == 0 && len(host.DenyPaths) == 0 && len(host.DenyRawEgress) == 0 {
		return fmt.Errorf("spec.host must declare at least one of allowedBinaries, denyPaths, or denyRawEgress")
	}
	switch defaultString(host.Enforcement, HostEnforcementMonitor) {
	case HostEnforcementMonitor, HostEnforcementSigkill, HostEnforcementLSMOverride:
	default:
		return fmt.Errorf("spec.host.enforcement must be %q, %q, or %q", HostEnforcementMonitor, HostEnforcementSigkill, HostEnforcementLSMOverride)
	}
	for _, b := range host.AllowedBinaries {
		if b == "" || !strings.HasPrefix(b, "/") || b == "/" || path.Clean(b) != b || strings.ContainsAny(b, "*? \t\r\n") {
			return fmt.Errorf("spec.host.allowedBinaries entry %q must be a clean absolute binary path", b)
		}
	}
	for _, p := range host.DenyPaths {
		if p == "" || !strings.HasPrefix(p, "/") || p == "/" || strings.ContainsAny(p, "*? \t\r\n") {
			return fmt.Errorf("spec.host.denyPaths entry %q must be an absolute path or prefix", p)
		}
	}
	for _, raw := range host.DenyRawEgress {
		if _, err := normalizeCIDR(raw); err != nil {
			return fmt.Errorf("spec.host.denyRawEgress entry %q must be a valid IP or CIDR: %w", raw, err)
		}
	}
	return nil
}

func normalizeCIDR(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("empty CIDR")
	}
	if pfx, err := netip.ParsePrefix(s); err == nil {
		return pfx.Masked().String(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()).String(), nil
}

func validateGeneratedControls(spec *GeneratedControlsSpec) error {
	if spec == nil {
		return nil
	}
	mode := spec.Mode
	if mode == "" {
		mode = "preview"
	}
	switch mode {
	case "preview":
		return nil
	case "apply":
		if len(spec.Apply) == 0 {
			return fmt.Errorf("spec.generatedControls.apply is required when mode is apply")
		}
		for _, kind := range spec.Apply {
			if !allowedGeneratedControlKind(kind) {
				return fmt.Errorf("unsupported generated control kind %q", kind)
			}
		}
		return nil
	default:
		return fmt.Errorf("spec.generatedControls.mode must be preview or apply")
	}
}

func allowedGeneratedControlKind(kind string) bool {
	switch kind {
	case "NetworkPolicy", "AuthorizationPolicy", "CiliumNetworkPolicy", "Server", "ServerAuthorization", KindTracingPolicyNamespaced:
		return true
	default:
		return false
	}
}

func credentialMap(credentials []FlowCredential) (map[string]FlowCredential, error) {
	out := make(map[string]FlowCredential, len(credentials))
	for _, credential := range credentials {
		if credential.Name == "" {
			return nil, fmt.Errorf("spec.credentials[].name is required")
		}
		if credential.From == "" {
			return nil, fmt.Errorf("spec.credentials[%q].from is required", credential.Name)
		}
		if credential.SecretRef == "" {
			return nil, fmt.Errorf("spec.credentials[%q].secretRef is required", credential.Name)
		}
		if _, exists := out[credential.Name]; exists {
			return nil, fmt.Errorf("duplicate credential declaration: %s", credential.Name)
		}
		out[credential.Name] = credential
	}
	return out, nil
}

func resolveToolCredentials(tool FlowTool, credentials map[string]FlowCredential) ([]v1alpha1.CredentialRef, map[string]string, error) {
	refs := append([]v1alpha1.CredentialRef(nil), tool.Credentials...)
	labels := map[string]string{}

	for _, name := range tool.CredentialRefs {
		credential, ok := credentials[name]
		if !ok {
			return nil, nil, fmt.Errorf("tool %q references undeclared credential %q", tool.Name, name)
		}
		refs = append(refs, v1alpha1.CredentialRef{
			From:      credential.From,
			SecretRef: credential.SecretRef,
			InjectAs:  credential.InjectAs,
		})
		labels = mergeLabels(labels, credentialLabels(credential))
	}

	if len(labels) == 0 {
		labels = nil
	}
	return refs, labels, nil
}

func credentialLabels(credential FlowCredential) map[string]string {
	labels := cloneStringMap(credential.AuditLabels)
	if labels == nil {
		labels = map[string]string{}
	}
	labels["credential"] = credential.Name
	if credential.OAuth != nil {
		if credential.OAuth.Issuer != "" {
			labels["oauth_issuer"] = credential.OAuth.Issuer
		}
		if credential.OAuth.Audience != "" {
			labels["oauth_audience"] = credential.OAuth.Audience
		}
		if len(credential.OAuth.Scopes) > 0 {
			labels["oauth_scopes"] = strings.Join(credential.OAuth.Scopes, " ")
		}
	}
	return labels
}

func compileNetworkPolicies(doc AgenticFlow, metadata v1alpha1.Metadata) []NetworkPolicy {
	if doc.Spec.Network == nil || len(doc.Spec.Network.Egress) == 0 {
		return nil
	}
	egress := make([]NetworkEgress, 0, len(doc.Spec.Network.Egress))
	for _, dest := range doc.Spec.Network.Egress {
		if dest.CIDR == "" {
			continue
		}
		egress = append(egress, NetworkEgress{
			To:    []NetworkPeer{{IPBlock: IPBlock{CIDR: dest.CIDR}}},
			Ports: networkPorts(dest.Ports),
		})
	}
	if len(egress) == 0 {
		return nil
	}
	return []NetworkPolicy{{
		APIVersion: "networking.k8s.io/v1",
		Kind:       "NetworkPolicy",
		Metadata:   namedMetadata(metadata, metadata.Name+"-egress"),
		Spec: NetworkPolicySpec{
			PodSelector: v1alpha1.Selector{MatchLabels: cloneStringMap(doc.Spec.Selector.MatchLabels)},
			PolicyTypes: []string{"Egress"},
			Egress:      egress,
		},
	}}
}

func compileIstioAuthorizationPolicies(doc AgenticFlow, metadata v1alpha1.Metadata) []IstioAuthorizationPolicy {
	if doc.Spec.Mesh == nil || doc.Spec.Mesh.Istio == nil {
		return nil
	}
	istio := doc.Spec.Mesh.Istio
	if len(istio.Principals) == 0 && len(istio.Ports) == 0 {
		return nil
	}
	return []IstioAuthorizationPolicy{{
		APIVersion: "security.istio.io/v1beta1",
		Kind:       "AuthorizationPolicy",
		Metadata:   namedMetadata(metadata, metadata.Name+"-authz"),
		Spec: IstioAuthorizationPolicySpec{
			Selector: IstioSelector{MatchLabels: cloneStringMap(doc.Spec.Selector.MatchLabels)},
			Action:   "ALLOW",
			Rules: []IstioRule{{
				From: []IstioFrom{{Source: IstioSource{Principals: append([]string(nil), istio.Principals...)}}},
				To:   []IstioTo{{Operation: IstioOperation{Ports: stringPorts(istio.Ports)}}},
			}},
		},
	}}
}

func compileCiliumNetworkPolicies(doc AgenticFlow, metadata v1alpha1.Metadata) []CiliumNetworkPolicy {
	if doc.Spec.Mesh == nil || doc.Spec.Mesh.Cilium == nil || len(doc.Spec.Mesh.Cilium.Ingress) == 0 {
		return nil
	}
	ingress := make([]CiliumIngress, 0, len(doc.Spec.Mesh.Cilium.Ingress))
	for _, rule := range doc.Spec.Mesh.Cilium.Ingress {
		ingress = append(ingress, CiliumIngress{
			FromEndpoints: cloneEndpointLabels(rule.FromEndpoints),
			ToPorts: []CiliumToPorts{{
				Ports: []CiliumPortRule{{Port: fmt.Sprintf("%d", rule.Port), Protocol: "TCP"}},
				Rules: CiliumL7Rules{HTTP: ciliumHTTPRules(rule)},
			}},
		})
	}
	return []CiliumNetworkPolicy{{
		APIVersion: "cilium.io/v2",
		Kind:       "CiliumNetworkPolicy",
		Metadata:   namedMetadata(metadata, metadata.Name+"-cilium"),
		Spec: CiliumNetworkPolicySpec{
			EndpointSelector: CiliumEndpointSelector{MatchLabels: cloneStringMap(doc.Spec.Selector.MatchLabels)},
			Ingress:          ingress,
		},
	}}
}

func compileLinkerdServers(doc AgenticFlow, metadata v1alpha1.Metadata) []LinkerdServer {
	if doc.Spec.Mesh == nil || doc.Spec.Mesh.Linkerd == nil || len(doc.Spec.Mesh.Linkerd.Servers) == 0 {
		return nil
	}
	servers := make([]LinkerdServer, 0, len(doc.Spec.Mesh.Linkerd.Servers))
	for _, server := range doc.Spec.Mesh.Linkerd.Servers {
		servers = append(servers, LinkerdServer{
			APIVersion: "policy.linkerd.io/v1beta3",
			Kind:       "Server",
			Metadata:   namedMetadata(metadata, server.Name),
			Spec: LinkerdServerBody{
				PodSelector:   v1alpha1.Selector{MatchLabels: cloneStringMap(doc.Spec.Selector.MatchLabels)},
				Port:          server.Port,
				ProxyProtocol: "HTTP/1",
			},
		})
	}
	return servers
}

func compileLinkerdServerAuthorizations(doc AgenticFlow, metadata v1alpha1.Metadata) []LinkerdServerAuthorization {
	if doc.Spec.Mesh == nil || doc.Spec.Mesh.Linkerd == nil || len(doc.Spec.Mesh.Linkerd.Servers) == 0 {
		return nil
	}
	authz := make([]LinkerdServerAuthorization, 0, len(doc.Spec.Mesh.Linkerd.Servers))
	for _, server := range doc.Spec.Mesh.Linkerd.Servers {
		authz = append(authz, LinkerdServerAuthorization{
			APIVersion: "policy.linkerd.io/v1beta1",
			Kind:       "ServerAuthorization",
			Metadata:   namedMetadata(metadata, server.Name+"-authz"),
			Spec: LinkerdServerAuthorizationSpec{
				Server: LinkerdServerRef{Name: server.Name},
				Client: linkerdClientPolicy(server),
			},
		})
	}
	return authz
}

func compileTracingPoliciesNamespaced(doc AgenticFlow, metadata v1alpha1.Metadata) []TracingPolicyNamespaced {
	host := doc.Spec.Host
	if host == nil {
		return nil
	}
	mode := defaultString(host.Enforcement, HostEnforcementMonitor)
	cidrs := make([]string, 0, len(host.DenyRawEgress))
	for _, raw := range host.DenyRawEgress {
		if c, err := normalizeCIDR(raw); err == nil {
			cidrs = append(cidrs, c)
		}
	}

	tp := TracingPolicyNamespaced{
		APIVersion: "cilium.io/v1alpha1",
		Kind:       KindTracingPolicyNamespaced,
		Metadata:   namedMetadata(metadata, metadata.Name+"-host"),
		Spec: TracingPolicyNamespacedSpec{
			PodSelector: v1alpha1.Selector{MatchLabels: cloneStringMap(doc.Spec.Selector.MatchLabels)},
		},
	}

	podPIDNS := []TetragonMatchNamespace{{
		Namespace: "Pid",
		Operator:  "NotIn",
		Values:    []string{"host_ns"},
	}}

	if mode == HostEnforcementLSMOverride {
		errPerm := -1
		acts := []TetragonAction{{Action: "Override", ArgError: &errPerm}}
		if len(host.AllowedBinaries) > 0 {
			tp.Spec.LSMHooks = append(tp.Spec.LSMHooks, TetragonLSMHook{
				Hook: "bprm_check_security",
				Args: []TetragonArg{{Index: 0, Type: "linux_binprm"}},
				Selectors: []TetragonSelector{{
					MatchNamespaces: podPIDNS,
					MatchArgs:       []TetragonMatchArg{{Index: 0, Operator: "NotEqual", Values: append([]string(nil), host.AllowedBinaries...)}},
					MatchActions:    acts,
				}},
			})
		}
		if len(host.DenyPaths) > 0 {
			tp.Spec.LSMHooks = append(tp.Spec.LSMHooks, TetragonLSMHook{
				Hook: "file_open",
				Args: []TetragonArg{{Index: 0, Type: "file"}},
				Selectors: []TetragonSelector{{
					MatchNamespaces: podPIDNS,
					MatchArgs:       []TetragonMatchArg{{Index: 0, Operator: "Prefix", Values: append([]string(nil), host.DenyPaths...)}},
					MatchActions:    acts,
				}},
			})
		}
		if len(cidrs) > 0 {
			tp.Spec.LSMHooks = append(tp.Spec.LSMHooks, TetragonLSMHook{
				Hook: "socket_connect",
				Args: []TetragonArg{{Index: 0, Type: "sock"}, {Index: 1, Type: "sockaddr"}},
				Selectors: []TetragonSelector{{
					MatchNamespaces: podPIDNS,
					MatchArgs:       []TetragonMatchArg{{Index: 1, Operator: "DAddr", Values: cidrs}},
					MatchActions:    acts,
				}},
			})
		}
		return []TracingPolicyNamespaced{tp}
	}

	var acts []TetragonAction
	if mode == HostEnforcementSigkill {
		acts = []TetragonAction{{Action: "Sigkill"}}
	}
	if len(host.AllowedBinaries) > 0 {
		tp.Spec.KProbes = append(tp.Spec.KProbes, TetragonKProbe{
			Call:    "security_bprm_check",
			Syscall: false,
			Args:    []TetragonArg{{Index: 0, Type: "linux_binprm"}},
			Selectors: []TetragonSelector{{
				MatchNamespaces: podPIDNS,
				MatchArgs:       []TetragonMatchArg{{Index: 0, Operator: "NotEqual", Values: append([]string(nil), host.AllowedBinaries...)}},
				MatchActions:    acts,
			}},
		})
	}
	if len(host.DenyPaths) > 0 {
		tp.Spec.KProbes = append(tp.Spec.KProbes, TetragonKProbe{
			Call:    "security_file_open",
			Syscall: false,
			Args:    []TetragonArg{{Index: 0, Type: "file"}},
			Selectors: []TetragonSelector{{
				MatchNamespaces: podPIDNS,
				MatchArgs:       []TetragonMatchArg{{Index: 0, Operator: "Prefix", Values: append([]string(nil), host.DenyPaths...)}},
				MatchActions:    acts,
			}},
		})
	}
	if len(cidrs) > 0 {
		tp.Spec.KProbes = append(tp.Spec.KProbes, TetragonKProbe{
			Call:    "tcp_connect",
			Syscall: false,
			Args:    []TetragonArg{{Index: 0, Type: "sock"}},
			Selectors: []TetragonSelector{{
				MatchNamespaces: podPIDNS,
				MatchArgs:       []TetragonMatchArg{{Index: 0, Operator: "DAddr", Values: cidrs}},
				MatchActions:    acts,
			}},
		})
	}
	return []TracingPolicyNamespaced{tp}
}

func compileHostPolicyRules(selector v1alpha1.Selector, host *HostSpec) []v1alpha1.Rule {
	if host == nil {
		return nil
	}
	podMatch := celPodSelectorGuard(selector)
	var rules []v1alpha1.Rule

	if len(host.AllowedBinaries) > 0 {
		listLiteral := celStringList(host.AllowedBinaries)
		rules = append(rules,
			v1alpha1.Rule{
				ID:            "host-deny-unlisted-exec",
				Action:        v1alpha1.ActionDeny,
				CELExpression: fmt.Sprintf(`%s && request.transport == "D" && !(request.target in %s)`, podMatch, listLiteral),
				Reason:        "host binary execution is not in spec.host.allowedBinaries",
			},
			v1alpha1.Rule{
				ID:            "host-allow-listed-exec",
				Action:        v1alpha1.ActionAllow,
				CELExpression: fmt.Sprintf(`%s && request.transport == "D" && request.target in %s`, podMatch, listLiteral),
			},
		)
	} else {
		rules = append(rules, v1alpha1.Rule{
			ID:            "host-allow-exec",
			Action:        v1alpha1.ActionAllow,
			CELExpression: fmt.Sprintf(`%s && request.transport == "D"`, podMatch),
		})
	}

	if len(host.DenyPaths) > 0 {
		clauses := make([]string, 0, len(host.DenyPaths))
		for _, p := range host.DenyPaths {
			clean := strings.TrimRight(p, "/")
			if strings.HasSuffix(p, "/") {
				clauses = append(clauses, fmt.Sprintf(`request.target.startsWith(%s)`, strconv.Quote(clean+"/")))
			} else {
				clauses = append(clauses, fmt.Sprintf(`(request.target == %s || request.target.startsWith(%s))`, strconv.Quote(clean), strconv.Quote(clean+"/")))
			}
		}
		rules = append(rules,
			v1alpha1.Rule{
				ID:            "host-deny-paths",
				Action:        v1alpha1.ActionDeny,
				CELExpression: fmt.Sprintf(`%s && request.transport == "C" && (%s)`, podMatch, strings.Join(clauses, " || ")),
				Reason:        "host file access matches spec.host.denyPaths",
			},
			v1alpha1.Rule{
				ID:            "host-allow-other-paths",
				Action:        v1alpha1.ActionAllow,
				CELExpression: fmt.Sprintf(`%s && request.transport == "C"`, podMatch),
			},
		)
	}

	if len(host.DenyRawEgress) > 0 {
		clauses := make([]string, 0, len(host.DenyRawEgress))
		for _, raw := range host.DenyRawEgress {
			if c, err := normalizeCIDR(raw); err == nil {
				clauses = append(clauses, fmt.Sprintf(`cidr(%s).containsIP(request.target_ip)`, strconv.Quote(c)))
			}
		}
		if len(clauses) > 0 {
			rules = append(rules,
				v1alpha1.Rule{
					ID:            "host-deny-raw-egress",
					Action:        v1alpha1.ActionDeny,
					CELExpression: fmt.Sprintf(`%s && request.transport == "B" && isIP(request.target_ip) && (%s)`, podMatch, strings.Join(clauses, " || ")),
					Reason:        "raw socket egress matches spec.host.denyRawEgress",
				},
				v1alpha1.Rule{
					ID:            "host-allow-other-egress",
					Action:        v1alpha1.ActionAllow,
					CELExpression: fmt.Sprintf(`%s && request.transport == "B"`, podMatch),
				},
			)
		}
	}

	// Non-selected pods sharing the namespace must not hit default-deny on host streams.
	rules = append(rules, v1alpha1.Rule{
		ID:            "host-allow-unselected-pods",
		Action:        v1alpha1.ActionAllow,
		CELExpression: `request.transport in ["B", "C", "D"]`,
	})

	return rules
}

func celPodSelectorGuard(selector v1alpha1.Selector) string {
	if len(selector.MatchLabels) == 0 {
		return "true"
	}
	keys := slices.Sorted(maps.Keys(selector.MatchLabels))
	checks := make([]string, 0, len(keys))
	for _, k := range keys {
		qk := strconv.Quote(k)
		qv := strconv.Quote(selector.MatchLabels[k])
		checks = append(checks, fmt.Sprintf(`(%s in request.arguments.pod_labels && request.arguments.pod_labels[%s] == %s)`, qk, qk, qv))
	}
	return fmt.Sprintf(`(!("pod_labels" in request.arguments) || (%s))`, strings.Join(checks, " && "))
}

func celStringList(items []string) string {
	quoted := make([]string, 0, len(items))
	for _, item := range items {
		quoted = append(quoted, strconv.Quote(item))
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

func ensureScopeRequest(scope *v1alpha1.ScopeConfig) *v1alpha1.ScopeConfig {
	if scope == nil {
		scope = &v1alpha1.ScopeConfig{}
	}
	if scope.Request == nil {
		scope.Request = &v1alpha1.ScopeRequestConfig{}
	}
	return scope
}

func flowLabels(spec FlowSpec) map[string]string {
	labels := map[string]string{}
	if spec.Lane != "" {
		labels["nullfield.io/lane"] = spec.Lane
	}
	if spec.Transport != "" {
		labels["nullfield.io/transport"] = spec.Transport
	}
	if len(labels) == 0 {
		return nil
	}
	return labels
}

func mergeLabels(base, overlay map[string]string) map[string]string {
	out := cloneStringMap(base)
	if out == nil {
		out = map[string]string{}
	}
	for k, v := range overlay {
		out[k] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func defaultString(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func networkPorts(ports []int) []NetworkPort {
	out := make([]NetworkPort, 0, len(ports))
	for _, port := range ports {
		out = append(out, NetworkPort{Protocol: "TCP", Port: port})
	}
	return out
}

func stringPorts(ports []int) []string {
	out := make([]string, 0, len(ports))
	for _, port := range ports {
		out = append(out, fmt.Sprintf("%d", port))
	}
	return out
}

func ciliumHTTPRules(rule CiliumIngressRule) []CiliumHTTPRule {
	out := make([]CiliumHTTPRule, 0, max(1, len(rule.Methods))*max(1, len(rule.Paths)))
	if len(rule.Methods) == 0 {
		for _, path := range rule.Paths {
			out = append(out, CiliumHTTPRule{Path: path})
		}
		return out
	}
	if len(rule.Paths) == 0 {
		for _, method := range rule.Methods {
			out = append(out, CiliumHTTPRule{Method: method})
		}
		return out
	}
	for _, method := range rule.Methods {
		for _, path := range rule.Paths {
			out = append(out, CiliumHTTPRule{Method: method, Path: path})
		}
	}
	return out
}

func linkerdClientPolicy(server LinkerdServerSpec) LinkerdClientPolicy {
	return LinkerdClientPolicy{
		MeshTLS: &LinkerdMeshTLS{Identities: append([]string(nil), server.Identities...)},
	}
}

func cloneEndpointLabels(in []map[string]string) []map[string]string {
	out := make([]map[string]string, 0, len(in))
	for _, labels := range in {
		out = append(out, cloneStringMap(labels))
	}
	return out
}

func namedMetadata(metadata v1alpha1.Metadata, name string) v1alpha1.Metadata {
	out := metadata
	out.Name = name
	out.Labels = cloneStringMap(metadata.Labels)
	return out
}

func ruleID(toolName string, action v1alpha1.Action) string {
	parts := strings.FieldsFunc(strings.ToLower(toolName), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
	return strings.Join(append(parts, strings.ToLower(string(action))), "-")
}
