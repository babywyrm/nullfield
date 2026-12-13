package v1alpha1

import "time"

// NullfieldPolicy defines the top-level policy applied to a set of pods.
type NullfieldPolicy struct {
	APIVersion string              `json:"apiVersion" yaml:"apiVersion"`
	Kind       string              `json:"kind" yaml:"kind"`
	Metadata   Metadata            `json:"metadata" yaml:"metadata"`
	Spec       NullfieldPolicySpec `json:"spec" yaml:"spec"`
}

type Metadata struct {
	Name      string            `json:"name" yaml:"name"`
	Namespace string            `json:"namespace,omitempty" yaml:"namespace,omitempty"`
	Labels    map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
}

type NullfieldPolicySpec struct {
	Selector       Selector             `json:"selector" yaml:"selector"`
	Identity       *IdentityConfig      `json:"identity,omitempty" yaml:"identity,omitempty"`
	RunToken       *RunTokenConfig      `json:"runToken,omitempty" yaml:"runToken,omitempty"`
	HTTPSignature  *HTTPSignatureConfig `json:"httpSignature,omitempty" yaml:"httpSignature,omitempty"`
	IntentToken    *IntentTokenConfig   `json:"intentToken,omitempty" yaml:"intentToken,omitempty"`
	Integrity      *IntegrityConfig     `json:"integrity,omitempty" yaml:"integrity,omitempty"`
	Anomaly        *AnomalyConfig       `json:"anomaly,omitempty" yaml:"anomaly,omitempty"`
	Rules          []Rule               `json:"rules" yaml:"rules"`
	CircuitBreaker CircuitBreaker       `json:"circuitBreaker,omitempty" yaml:"circuitBreaker,omitempty"`
	Audit          AuditConfig          `json:"audit,omitempty" yaml:"audit,omitempty"`
}

// AnomalyConfig configures opt-in anomaly detection patterns.
// When Enabled is false (default), no anomaly tracking occurs.
type AnomalyConfig struct {
	Enabled   bool              `json:"enabled" yaml:"enabled"`
	Velocity  *VelocityConfig   `json:"velocity,omitempty" yaml:"velocity,omitempty"`
	Sequences []SequencePattern `json:"sequences,omitempty" yaml:"sequences,omitempty"`
}

type SequencePattern struct {
	Name        string   `json:"name" yaml:"name"`
	Tools       []string `json:"tools" yaml:"tools"`
	AlertAction string   `json:"alertAction,omitempty" yaml:"alertAction,omitempty"`
}

type VelocityConfig struct {
	Threshold   int    `json:"threshold,omitempty" yaml:"threshold,omitempty"`
	AlertAction string `json:"alertAction,omitempty" yaml:"alertAction,omitempty"`
}

// IdentityConfig configures opt-in JWT/OIDC identity validation.
// When Enabled is false (default), nullfield uses noop or header-only verification.
// RunTokenConfig verifies the Transaction Token a run's controller mints
// (draft-ietf-oauth-transaction-tokens), bound to the attested workload.
// Enforced by nullfield-extauthz only; the proxy refuses a policy that sets it.
type RunTokenConfig struct {
	JWKSURI string `json:"jwksUri" yaml:"jwksUri"`
	// Audience is the trust domain the token's aud must name.
	Audience    string `json:"audience" yaml:"audience"`
	Issuer      string `json:"issuer,omitempty" yaml:"issuer,omitempty"`
	MaxLifetime string `json:"maxLifetime,omitempty" yaml:"maxLifetime,omitempty"`
	ClockSkew   string `json:"clockSkew,omitempty" yaml:"clockSkew,omitempty"`
	// Optional admits calls that carry no run token. A token that is present
	// is still verified, and still refuses the call if it fails.
	Optional bool `json:"optional,omitempty" yaml:"optional,omitempty"`
	// ForwardTo lists in-cluster Services (name.ns.svc.<domain>) that keep the
	// Txn-Token header when Envoy forwards an allowed call. Forwarded only when
	// the destination VIP reverse-resolves to a listed Service; stripped
	// everywhere else, unverified destinations included.
	ForwardTo []string `json:"forwardTo,omitempty" yaml:"forwardTo,omitempty"`
	// Delegates lists workloads (such as an in-cluster MCP server) that may
	// present a run token issued to one of their allowed callers.
	Delegates []RunTokenDelegate `json:"delegates,omitempty" yaml:"delegates,omitempty"`
}

// RunTokenDelegate permits Workload to present a run token whose req_wl matches
// an entry in For (an exact SPIFFE ID or a prefix ending in "/*").
type RunTokenDelegate struct {
	Workload string   `json:"workload" yaml:"workload"`
	For      []string `json:"for" yaml:"for"`
}

// HTTPSignatureConfig verifies RFC 9530 Content-Digest and RFC 9421 Signature
// headers on inbound HTTP requests across both nullfield-extauthz and the
// standalone nullfield proxy.
type HTTPSignatureConfig struct {
	JWKSURI    string   `json:"jwksUri" yaml:"jwksUri"`
	Required   bool     `json:"required,omitempty" yaml:"required,omitempty"`
	Algorithms []string `json:"algorithms,omitempty" yaml:"algorithms,omitempty"`
	MaxAge     string   `json:"maxAge,omitempty" yaml:"maxAge,omitempty"`
	ClockSkew  string   `json:"clockSkew,omitempty" yaml:"clockSkew,omitempty"`
	ForwardTo  []string `json:"forwardTo,omitempty" yaml:"forwardTo,omitempty"`
}

// IntentTokenConfig verifies Txn-Intent JWS receipts minted over LLM-proposed
// tool invocations across nullfield-extauthz and the standalone nullfield proxy.
type IntentTokenConfig struct {
	JWKSURI     string             `json:"jwksUri" yaml:"jwksUri"`
	Audience    string             `json:"audience" yaml:"audience"`
	Issuer      string             `json:"issuer,omitempty" yaml:"issuer,omitempty"`
	MaxLifetime string             `json:"maxLifetime,omitempty" yaml:"maxLifetime,omitempty"`
	ClockSkew   string             `json:"clockSkew,omitempty" yaml:"clockSkew,omitempty"`
	Optional    bool               `json:"optional,omitempty" yaml:"optional,omitempty"`
	ForwardTo   []string           `json:"forwardTo,omitempty" yaml:"forwardTo,omitempty"`
	Delegates   []RunTokenDelegate `json:"delegates,omitempty" yaml:"delegates,omitempty"`
}

type IdentityConfig struct {
	Enabled    bool               `json:"enabled" yaml:"enabled"`
	Providers  []IdentityProvider `json:"providers,omitempty" yaml:"providers,omitempty"`
	Validation *ValidationConfig  `json:"validation,omitempty" yaml:"validation,omitempty"`
}

type IdentityProvider struct {
	Name      string   `json:"name" yaml:"name"`
	Issuer    string   `json:"issuer" yaml:"issuer"`
	JWKSURI   string   `json:"jwksUri" yaml:"jwksUri"`
	Audiences []string `json:"audiences,omitempty" yaml:"audiences,omitempty"`
	ClockSkew string   `json:"clockSkew,omitempty" yaml:"clockSkew,omitempty"`
}

type ValidationConfig struct {
	RequireSignature  bool     `json:"requireSignature,omitempty" yaml:"requireSignature,omitempty"`
	AllowedAlgorithms []string `json:"allowedAlgorithms,omitempty" yaml:"allowedAlgorithms,omitempty"`
	RequireExpiry     bool     `json:"requireExpiry,omitempty" yaml:"requireExpiry,omitempty"`
	MaxLifetime       string   `json:"maxLifetime,omitempty" yaml:"maxLifetime,omitempty"`
	RequireAudience   bool     `json:"requireAudience,omitempty" yaml:"requireAudience,omitempty"`
}

// IntegrityConfig configures opt-in token integrity checks.
// When Enabled is false (default), no session binding or replay detection occurs.
type IntegrityConfig struct {
	Enabled         bool `json:"enabled" yaml:"enabled"`
	BindToSession   bool `json:"bindToSession,omitempty" yaml:"bindToSession,omitempty"`
	DetectReplay    bool `json:"detectReplay,omitempty" yaml:"detectReplay,omitempty"`
	ChainValidation bool `json:"chainValidation,omitempty" yaml:"chainValidation,omitempty"`
}

// WhenCondition specifies optional conditions a rule must match.
// All specified fields must match (AND logic). Absent fields match anything.
type WhenCondition struct {
	IdentityType string         `json:"identity,omitempty" yaml:"identity,omitempty"`
	Provider     string         `json:"provider,omitempty" yaml:"provider,omitempty"`
	Claims       map[string]any `json:"claims,omitempty" yaml:"claims,omitempty"`
}

type Selector struct {
	MatchLabels map[string]string `json:"matchLabels" yaml:"matchLabels"`
}

// Action defines what nullfield does with a tool call.
type Action string

const (
	ActionAllow Action = "ALLOW"
	ActionDeny  Action = "DENY"
	ActionHold  Action = "HOLD"
	ActionScope Action = "SCOPE"
)

// HoldConfig configures the HOLD action — park a request for human approval.
type HoldConfig struct {
	Timeout   string        `json:"timeout,omitempty" yaml:"timeout,omitempty"`
	OnTimeout string        `json:"onTimeout,omitempty" yaml:"onTimeout,omitempty"`
	Notify    *NotifyConfig `json:"notify,omitempty" yaml:"notify,omitempty"`
}

type NotifyConfig struct {
	Webhook  string `json:"webhook,omitempty" yaml:"webhook,omitempty"`
	AdminAPI bool   `json:"adminAPI,omitempty" yaml:"adminAPI,omitempty"`
}

// ScopeConfig configures the SCOPE action — modify request/response in transit.
type ScopeConfig struct {
	Request  *ScopeRequestConfig  `json:"request,omitempty" yaml:"request,omitempty"`
	Response *ScopeResponseConfig `json:"response,omitempty" yaml:"response,omitempty"`
}

type ScopeRequestConfig struct {
	StripArguments    []string        `json:"stripArguments,omitempty" yaml:"stripArguments,omitempty"`
	InjectArguments   map[string]any  `json:"injectArguments,omitempty" yaml:"injectArguments,omitempty"`
	InjectCredentials []CredentialRef `json:"injectCredentials,omitempty" yaml:"injectCredentials,omitempty"`
	// BlockRedirects strips URL-typed arguments that contain redirect parameters
	// (url=, uri=, redirect=, location=, target=) before forwarding to the tool.
	// Prevents AI governance gate bypass via open redirect (MCP-T41).
	BlockRedirects bool `json:"blockRedirects,omitempty" yaml:"blockRedirects,omitempty"`
}

type ScopeResponseConfig struct {
	RedactPatterns    []string `json:"redactPatterns,omitempty" yaml:"redactPatterns,omitempty"`
	RedactReplacement string   `json:"redactReplacement,omitempty" yaml:"redactReplacement,omitempty"`
}

// BudgetConfig attaches resource limits to an ALLOW rule.
// The tool call is allowed only if the budget has room.
type BudgetConfig struct {
	PerIdentity *BudgetLimits `json:"perIdentity,omitempty" yaml:"perIdentity,omitempty"`
	PerSession  *BudgetLimits `json:"perSession,omitempty" yaml:"perSession,omitempty"`
	OnExhausted string        `json:"onExhausted,omitempty" yaml:"onExhausted,omitempty"`
}

type BudgetLimits struct {
	MaxCallsPerHour int `json:"maxCallsPerHour,omitempty" yaml:"maxCallsPerHour,omitempty"`
	MaxCallsPerDay  int `json:"maxCallsPerDay,omitempty" yaml:"maxCallsPerDay,omitempty"`
	MaxTokensPerDay int `json:"maxTokensPerDay,omitempty" yaml:"maxTokensPerDay,omitempty"`
}

// Direction is INBOUND or OUTBOUND.
type Direction string

const (
	DirectionInbound  Direction = "INBOUND"
	DirectionOutbound Direction = "OUTBOUND"
)

type Rule struct {
	ID              string               `json:"id,omitempty" yaml:"id,omitempty"`
	Action          Action               `json:"action" yaml:"action"`
	MCPMethod       string               `json:"mcpMethod,omitempty" yaml:"mcpMethod,omitempty"`
	ToolNames       []string             `json:"toolNames,omitempty" yaml:"toolNames,omitempty"`
	Direction       Direction            `json:"direction,omitempty" yaml:"direction,omitempty"`
	Destination     string               `json:"destination,omitempty" yaml:"destination,omitempty"`
	RequireIdentity bool                 `json:"requireIdentity,omitempty" yaml:"requireIdentity,omitempty"`
	RequireIntent   bool                 `json:"requireIntent,omitempty" yaml:"requireIntent,omitempty"`
	MaxCallsPerMin  int                  `json:"maxCallsPerMinute,omitempty" yaml:"maxCallsPerMinute,omitempty"`
	CELExpression   string               `json:"celExpression,omitempty" yaml:"celExpression,omitempty"`
	InjectCred      *CredentialRef       `json:"injectCredential,omitempty" yaml:"injectCredential,omitempty"`
	ParamRules      []ParamRule          `json:"paramRules,omitempty" yaml:"paramRules,omitempty"`
	When            *WhenCondition       `json:"when,omitempty" yaml:"when,omitempty"`
	Hold            *HoldConfig          `json:"hold,omitempty" yaml:"hold,omitempty"`
	Scope           *ScopeConfig         `json:"scope,omitempty" yaml:"scope,omitempty"`
	Budget          *BudgetConfig        `json:"budget,omitempty" yaml:"budget,omitempty"`
	Identity        *RuleIdentityGuard   `json:"identity,omitempty" yaml:"identity,omitempty"`
	Delegation      *RuleDelegationGuard `json:"delegation,omitempty" yaml:"delegation,omitempty"`
	Inspection      *InspectionConfig    `json:"inspection,omitempty" yaml:"inspection,omitempty"`
	AuditLabels     map[string]string    `json:"auditLabels,omitempty" yaml:"auditLabels,omitempty"`
	Reason          string               `json:"reason,omitempty" yaml:"reason,omitempty"`
}

// InspectionConfig controls response content inspection for a rule.
// When attached to an ALLOW or SCOPE rule, nullfield inspects the upstream
// response before returning it to the caller.
type InspectionConfig struct {
	Enabled           bool   `json:"enabled" yaml:"enabled"`
	DetectCredentials bool   `json:"detectCredentials,omitempty" yaml:"detectCredentials,omitempty"`
	DetectPII         bool   `json:"detectPII,omitempty" yaml:"detectPII,omitempty"`
	DetectPromptLeak  bool   `json:"detectPromptLeak,omitempty" yaml:"detectPromptLeak,omitempty"`
	DetectPaths       bool   `json:"detectPaths,omitempty" yaml:"detectPaths,omitempty"`
	OnFinding         string `json:"onFinding,omitempty" yaml:"onFinding,omitempty"`
}

// RuleIdentityGuard adds identity-shape guards evaluated alongside the rule's
// main match (method/tool/when). All guards must pass for the rule's action
// to fire. Absent guards are treated as pass (backward compatible).
//
// These implement primitives from the 2026-04-26 per-lane policy templates
// spec. Applied per-rule so different rules in the same policy can enforce
// different depths / audience behaviors (e.g. ALLOW at depth<=2, HOLD at
// depth=3, DENY past that).
type RuleIdentityGuard struct {
	// RequireActChain requires an RFC 8693 `act` claim to be present on the
	// caller's token (depth >= 1). Rejects callers presenting a parent token
	// directly on a flow that is supposed to be delegated.
	RequireActChain bool `json:"requireActChain,omitempty" yaml:"requireActChain,omitempty"`

	// AudienceMustNarrow enforces RFC 8707 narrowing: the current token's
	// `aud` claim must be a subset of the immediate parent's `aud` claim
	// (extracted from the act chain). Rejects audience widening.
	AudienceMustNarrow bool `json:"audienceMustNarrow,omitempty" yaml:"audienceMustNarrow,omitempty"`
}

// RuleDelegationGuard adds delegation-chain-shape guards.
type RuleDelegationGuard struct {
	// MaxDepth is the maximum allowed act-chain depth. A direct caller (no
	// `act` claim) has depth 0, one agent has depth 1, etc. A rule fires
	// only if the actual chain depth is <= MaxDepth.
	//
	// Zero / omitted means "no limit" (backward compatible).
	MaxDepth int `json:"maxDepth,omitempty" yaml:"maxDepth,omitempty"`
}

type CredentialRef struct {
	SecretRef string `json:"secretRef" yaml:"secretRef"`
	From      string `json:"from" yaml:"from"`
	InjectAs  string `json:"injectAs,omitempty" yaml:"injectAs,omitempty"`
}

type ParamRule struct {
	Name      string `json:"name" yaml:"name"`
	Required  bool   `json:"required,omitempty" yaml:"required,omitempty"`
	MaxLength int    `json:"maxLength,omitempty" yaml:"maxLength,omitempty"`
	Pattern   string `json:"pattern,omitempty" yaml:"pattern,omitempty"`
}

type CircuitBreaker struct {
	MaxToolCallsPerSession int           `json:"maxToolCallsPerSession,omitempty" yaml:"maxToolCallsPerSession,omitempty"`
	MaxSessionDuration     time.Duration `json:"maxSessionDuration,omitempty" yaml:"maxSessionDuration,omitempty"`
	OnTrip                 string        `json:"onTrip,omitempty" yaml:"onTrip,omitempty"`
}

// AuditLogLevel controls verbosity.
type AuditLogLevel string

const (
	AuditFull    AuditLogLevel = "FULL"
	AuditSummary AuditLogLevel = "SUMMARY"
	AuditNone    AuditLogLevel = "NONE"
)

type AuditConfig struct {
	EmitTo   string        `json:"emitTo,omitempty" yaml:"emitTo,omitempty"`
	LogLevel AuditLogLevel `json:"logLevel,omitempty" yaml:"logLevel,omitempty"`
}

// ToolRegistryEntry defines a registered, approved tool.
type ToolRegistryEntry struct {
	Name           string   `json:"name" yaml:"name"`
	Description    string   `json:"description,omitempty" yaml:"description,omitempty"`
	AllowedScopes  []string `json:"allowedScopes,omitempty" yaml:"allowedScopes,omitempty"`
	SignatureHash  string   `json:"signatureHash,omitempty" yaml:"signatureHash,omitempty"`
	MaxCallsPerMin int      `json:"maxCallsPerMinute,omitempty" yaml:"maxCallsPerMinute,omitempty"`
}

// ToolRegistry is the full tool manifest.
type ToolRegistry struct {
	APIVersion string              `json:"apiVersion" yaml:"apiVersion"`
	Kind       string              `json:"kind" yaml:"kind"`
	Metadata   Metadata            `json:"metadata" yaml:"metadata"`
	Tools      []ToolRegistryEntry `json:"tools" yaml:"tools"`
}
