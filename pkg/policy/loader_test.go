package policy

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const header = "apiVersion: nullfield.io/v1alpha1\nkind: NullfieldPolicy\nmetadata:\n  name: t\nspec:\n"

func parse(spec string) error {
	_, err := ParseSpec([]byte(header + spec))
	return err
}

func TestAValidPolicyParses(t *testing.T) {
	err := parse(`  rules:
    - action: ALLOW
      mcpMethod: tools/call
      toolNames: [echo]
      maxCallsPerMinute: 10
`)
	if err != nil {
		t.Fatal(err)
	}
}

// Every field below is accepted by the schema and enforced nowhere. Each one
// reads as a control; the policy that sets it is refused rather than run
// without it.
func TestAPolicyThatSetsAnUnenforcedFieldIsRefused(t *testing.T) {
	for name, spec := range map[string]string{
		"misspelt key": `  rules:
    - action: ALLOW
      requireIdentiy: true
`,
		// Ignoring these turns "allow outbound to one host" into "allow
		// everything".
		"direction and destination": `  rules:
    - action: ALLOW
      direction: OUTBOUND
      destination: api.anthropic.com
`,
		"injectCredential": `  rules:
    - action: ALLOW
      injectCredential: {secretRef: k, from: env}
`,
		"paramRules": `  rules:
    - action: ALLOW
      paramRules: [{name: path, pattern: "^/tmp"}]
`,
		"hold notify": `  rules:
    - action: HOLD
      hold: {notify: {webhook: "https://example.invalid/hook"}}
`,
		"integrity chainValidation": `  integrity: {enabled: true, chainValidation: true}
  rules: [{action: ALLOW}]
`,
		"anomaly sequences": `  anomaly:
    enabled: true
    sequences: [{name: s, tools: [a, b], alertAction: DENY}]
  rules: [{action: ALLOW}]
`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := parse(spec); err == nil {
				t.Fatal("parsed; want refusal")
			}
		})
	}
}

// A reaction is accepted only when it names what actually happens.
func TestAReactionNullfieldDoesNotPerformIsRefused(t *testing.T) {
	for spec, want := range map[string]bool{
		"  rules: [{action: ALLOW, budget: {perIdentity: {maxCallsPerHour: 1}, onExhausted: DENY}}]\n": true,
		"  rules: [{action: ALLOW, budget: {perIdentity: {maxCallsPerHour: 1}, onExhausted: LOG}}]\n":  false,
		"  rules: [{action: ALLOW}]\n  circuitBreaker: {onTrip: DENY}\n":                               true,
		"  rules: [{action: ALLOW}]\n  circuitBreaker: {onTrip: REJECT}\n":                             true,
		"  rules: [{action: ALLOW}]\n  circuitBreaker: {onTrip: KILL_POD}\n":                           false,
	} {
		if err := parse(spec); (err == nil) != want {
			t.Errorf("%s: err %v, want accepted=%v", strings.TrimSpace(spec), err, want)
		}
	}
}

func TestRequireAudienceWithAProviderThatListsNoneIsRefused(t *testing.T) {
	// The verifier checks audience only against a configured list, so this
	// would accept a token minted for any service on the same issuer.
	err := parse(`  identity:
    enabled: true
    providers: [{name: okta, issuer: "https://okta.example", jwksUri: "https://okta.example/keys"}]
    validation: {requireAudience: true}
  rules: [{action: ALLOW}]
`)
	if err == nil || !strings.Contains(err.Error(), "okta") {
		t.Fatalf("err %v; want a refusal naming the provider", err)
	}
}

func TestAnUnparseableDurationIsRefused(t *testing.T) {
	for name, spec := range map[string]string{
		"maxLifetime": `  identity:
    enabled: true
    providers: [{name: p, issuer: i, jwksUri: u}]
    validation: {maxLifetime: "an hour"}
  rules: [{action: ALLOW}]
`,
		"clockSkew": `  identity:
    enabled: true
    providers: [{name: p, issuer: i, jwksUri: u, clockSkew: "30"}]
  rules: [{action: ALLOW}]
`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := parse(spec); err == nil {
				t.Fatal("parsed; want refusal")
			}
		})
	}
}

func TestARunTokenBlockMustNameItsKeysAndTrustDomain(t *testing.T) {
	for name, block := range map[string]string{
		"no jwksUri":           "  runToken:\n    audience: cluster.local\n",
		"no audience":          "  runToken:\n    jwksUri: http://controller/jwks\n",
		"unparseable lifetime": "  runToken:\n    jwksUri: http://controller/jwks\n    audience: cluster.local\n    maxLifetime: soon\n",
	} {
		t.Run(name, func(t *testing.T) {
			if err := parse(block + "  rules:\n    - action: ALLOW\n"); err == nil || !strings.Contains(err.Error(), "runToken") {
				t.Fatalf("want a runToken error, got %v", err)
			}
		})
	}
	if err := parse("  runToken:\n    jwksUri: http://controller/jwks\n    audience: cluster.local\n    maxLifetime: 15m\n  rules:\n    - action: ALLOW\n"); err != nil {
		t.Fatal(err)
	}
}

func TestRunTokenForwardToMustNameFullServices(t *testing.T) {
	base := "  runToken:\n    jwksUri: http://controller/jwks\n    audience: cluster.local\n"
	for name, fwd := range map[string]string{
		"short name":     "    forwardTo: [mcp-github]\n",
		"name.ns":        "    forwardTo: [mcp-github.tools]\n",
		"name.ns.svc":    "    forwardTo: [mcp-github.tools.svc]\n",
		"pod DNS":        "    forwardTo: [10-42-0-5.tools.pod.cluster.local]\n",
		"external host":  "    forwardTo: [api.github.com]\n",
		"empty entry":    "    forwardTo: [\"\"]\n",
		"wildcard":       "    forwardTo: [\"*.tools.svc.cluster.local\"]\n",
	} {
		t.Run(name, func(t *testing.T) {
			if err := parse(base + fwd + "  rules:\n    - action: ALLOW\n"); err == nil || !strings.Contains(err.Error(), "forwardTo") {
				t.Fatalf("want a forwardTo error, got %v", err)
			}
		})
	}
	if err := parse(base + "    forwardTo: [mcp-github.tools.svc.cluster.local]\n  rules:\n    - action: ALLOW\n"); err != nil {
		t.Fatal(err)
	}
}

func TestRunTokenDelegatesMustNameSPIFFEWorkloadsAndAllowedCallers(t *testing.T) {
	base := "  runToken:\n    jwksUri: http://controller/jwks\n    audience: cluster.local\n"
	for name, del := range map[string]string{
		"missing workload": "    delegates:\n      - for: [\"spiffe://cluster.local/ns/agents/sa/*\"]\n",
		"non-spiffe wl":    "    delegates:\n      - workload: mcp-github\n        for: [\"spiffe://cluster.local/ns/agents/sa/*\"]\n",
		"wildcard wl":      "    delegates:\n      - workload: \"spiffe://cluster.local/ns/tools/sa/*\"\n        for: [\"spiffe://cluster.local/ns/agents/sa/*\"]\n",
		"empty for":        "    delegates:\n      - workload: spiffe://cluster.local/ns/tools/sa/mcp-github\n",
		"non-spiffe for":   "    delegates:\n      - workload: spiffe://cluster.local/ns/tools/sa/mcp-github\n        for: [\"*\"]\n",
		"mid wildcard for": "    delegates:\n      - workload: spiffe://cluster.local/ns/tools/sa/mcp-github\n        for: [\"spiffe://cluster.local/ns/*/sa/agent\"]\n",
	} {
		t.Run(name, func(t *testing.T) {
			if err := parse(base + del + "  rules:\n    - action: ALLOW\n"); err == nil || !strings.Contains(err.Error(), "delegates") {
				t.Fatalf("want a delegates error, got %v", err)
			}
		})
	}
	valid := base + `    delegates:
      - workload: spiffe://cluster.local/ns/tools/sa/mcp-github
        for:
          - spiffe://cluster.local/ns/agents/sa/triage
          - "spiffe://cluster.local/ns/agents/sa/*"
  rules:
    - action: ALLOW
`
	if err := parse(valid); err != nil {
		t.Fatal(err)
	}
}

func TestTheProxyRefusesARunTokenItCannotBind(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(header+"  runToken:\n    jwksUri: http://controller/jwks\n    audience: cluster.local\n  rules:\n    - action: ALLOW\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadProxySpecFromFile(path); err == nil || !strings.Contains(err.Error(), "runToken") {
		t.Fatalf("the proxy accepted a run token it has no attested workload to bind to: %v", err)
	}
	if _, err := NewHotLoader(path, time.Hour, slog.Default()).LoadInitial(); err == nil {
		t.Fatal("the hot loader accepted it")
	}
	if _, err := LoadSpecFromFile(path); err != nil {
		t.Fatalf("ext_authz must still load it: %v", err)
	}
}

func TestHTTPSignatureConfigValidatesAndLoadsOnBothFrontDoors(t *testing.T) {
	for name, block := range map[string]string{
		"missing jwksUri": "  httpSignature:\n    required: true\n",
		"bad algorithm":   "  httpSignature:\n    jwksUri: http://controller/jwks\n    algorithms: [rsa-pss-sha512]\n",
		"bad maxAge":      "  httpSignature:\n    jwksUri: http://controller/jwks\n    maxAge: forever\n",
		"short forwardTo": "  httpSignature:\n    jwksUri: http://controller/jwks\n    forwardTo: [aigw]\n",
	} {
		t.Run(name, func(t *testing.T) {
			if err := parse(block + "  rules:\n    - action: ALLOW\n"); err == nil || !strings.Contains(err.Error(), "httpSignature") {
				t.Fatalf("want httpSignature error, got %v", err)
			}
		})
	}

	valid := header + `  httpSignature:
    jwksUri: http://controller/jwks
    required: true
    algorithms: [ed25519, ecdsa-p256-sha256]
    maxAge: 60s
  rules:
    - action: ALLOW
`
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSpecFromFile(path); err != nil {
		t.Fatalf("LoadSpecFromFile refused valid httpSignature: %v", err)
	}
	if _, err := LoadProxySpecFromFile(path); err != nil {
		t.Fatalf("LoadProxySpecFromFile refused valid standalone httpSignature: %v", err)
	}
}

func TestIntentTokenConfigValidatesAndLoadsOnBothFrontDoors(t *testing.T) {
	for name, doc := range map[string]string{
		"missing audience":       "  intentToken:\n    jwksUri: http://extproc/jwks\n  rules:\n    - action: ALLOW\n",
		"bad maxLifetime":        "  intentToken:\n    jwksUri: http://extproc/jwks\n    audience: cluster.local\n    maxLifetime: forever\n  rules:\n    - action: ALLOW\n",
		"requireIntent orphaned": "  rules:\n    - action: ALLOW\n      requireIntent: true\n",
	} {
		t.Run(name, func(t *testing.T) {
			if err := parse(doc); err == nil {
				t.Fatalf("expected error for %s, got nil", name)
			}
		})
	}

	valid := header + `  intentToken:
    jwksUri: http://extproc/.well-known/jwks.json
    audience: cluster.local
    issuer: https://extproc.nullfield.internal
    maxLifetime: 60s
    optional: true
  rules:
    - action: ALLOW
      requireIntent: true
      celExpression: has(request.intent) && request.intent.model == "qwen3:4b"
`
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSpecFromFile(path); err != nil {
		t.Fatalf("LoadSpecFromFile refused valid intentToken: %v", err)
	}
	if _, err := LoadProxySpecFromFile(path); err != nil {
		t.Fatalf("LoadProxySpecFromFile refused valid standalone intentToken: %v", err)
	}
}

