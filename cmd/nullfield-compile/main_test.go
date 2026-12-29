package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunCompilesFlowFromStdin(t *testing.T) {
	input := strings.NewReader(`
apiVersion: nullfield.io/v1alpha1
kind: AgenticFlow
metadata:
  name: demo-jira
spec:
  tools:
    - name: mcp-atlassian.read_issue
      action: ALLOW
`)
	var out bytes.Buffer

	if err := run([]string{"nullfield-compile"}, input, &out); err != nil {
		t.Fatalf("run returned error: %v", err)
	}

	text := out.String()
	if !strings.Contains(text, "kind: NullfieldPolicy") {
		t.Fatalf("output missing NullfieldPolicy:\n%s", text)
	}
	if !strings.Contains(text, "kind: ToolRegistry") {
		t.Fatalf("output missing ToolRegistry:\n%s", text)
	}
}

func TestRunCompilesHostGuardsIntoTracingPolicyNamespaced(t *testing.T) {
	input := strings.NewReader(`
apiVersion: nullfield.io/v1alpha1
kind: AgenticFlow
metadata:
  name: guarded-agent
  namespace: agents
spec:
  selector:
    matchLabels:
      app: guarded-agent
  host:
    enforcement: sigkill
    allowedBinaries:
      - /usr/local/bin/python3
    denyPaths:
      - /var/run/secrets/kubernetes.io/serviceaccount/token
    denyRawEgress:
      - 169.254.169.254/32
  tools:
    - name: echo
      action: ALLOW
`)
	var out bytes.Buffer
	if err := run([]string{"nullfield-compile"}, input, &out); err != nil {
		t.Fatalf("run returned error: %v", err)
	}
	text := out.String()
	for _, want := range []string{
		"kind: TracingPolicyNamespaced",
		"apiVersion: cilium.io/v1alpha1",
		"call: security_bprm_check",
		"call: security_file_open",
		"call: tcp_connect",
		"action: Sigkill",
		"host-deny-unlisted-exec",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("compiled output missing %q:\n%s", want, text)
		}
	}
}

func TestRunVersionFlag(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"nullfield-compile", "--version"}, strings.NewReader(""), &out); err != nil {
		t.Fatalf("run(--version) error: %v", err)
	}
	if strings.TrimSpace(out.String()) != version {
		t.Fatalf("got version %q, want %q", strings.TrimSpace(out.String()), version)
	}
}
