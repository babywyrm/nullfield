package inference

import (
	"context"
	"reflect"
	"testing"

	v1alpha1 "github.com/babywyrm/nullfield/api/v1alpha1"
	"github.com/babywyrm/nullfield/pkg/policy"
)

func TestParseRecognizesOpenAIAnthropicOllamaAndBedrock(t *testing.T) {
	cases := []struct {
		name      string
		method    string
		path      string
		body      string
		wantOK    bool
		wantModel string
		wantStrm  bool
		wantTools []string
		wantMax   int64
	}{
		{
			name:      "openai chat completions",
			method:    "POST",
			path:      "/v1/chat/completions",
			body:      `{"model":"qwen3:4b","stream":true,"max_tokens":512,"tools":[{"type":"function","function":{"name":"github.get_issue"}},{"type":"function","function":{"name":"echo"}}],"messages":[{"role":"user","content":"hi"}]}`,
			wantOK:    true,
			wantModel: "qwen3:4b",
			wantStrm:  true,
			wantTools: []string{"github.get_issue", "echo"},
			wantMax:   512,
		},
		{
			name:      "azure openai deployment path",
			method:    "POST",
			path:      "/openai/deployments/gpt-5/chat/completions?api-version=2025-01-01",
			body:      `{"model":"gpt-5","max_completion_tokens":1024,"messages":[{"role":"user","content":"hi"}]}`,
			wantOK:    true,
			wantModel: "gpt-5",
			wantStrm:  false,
			wantTools: []string{},
			wantMax:   1024,
		},
		{
			name:      "openai responses api",
			method:    "POST",
			path:      "/v1/responses",
			body:      `{"model":"gpt-5","input":"hi","max_output_tokens":256,"tools":[{"type":"function","name":"search_docs"}]}`,
			wantOK:    true,
			wantModel: "gpt-5",
			wantStrm:  false,
			wantTools: []string{"search_docs"},
			wantMax:   256,
		},
		{
			name:      "anthropic messages api",
			method:    "POST",
			path:      "/v1/messages",
			body:      `{"model":"claude-sonnet-4-5","max_tokens":2048,"stream":false,"tools":[{"name":"jira.search"}],"messages":[{"role":"user","content":"triage"}]}`,
			wantOK:    true,
			wantModel: "claude-sonnet-4-5",
			wantStrm:  false,
			wantTools: []string{"jira.search"},
			wantMax:   2048,
		},
		{
			name:      "native ollama chat defaults stream true when omitted",
			method:    "POST",
			path:      "/api/chat",
			body:      `{"model":"qwen3:4b","messages":[{"role":"user","content":"ping"}],"tools":[{"type":"function","function":{"name":"echo"}}]}`,
			wantOK:    true,
			wantModel: "qwen3:4b",
			wantStrm:  true,
			wantTools: []string{"echo"},
			wantMax:   0,
		},
		{
			name:      "aws bedrock converse-stream extracts url-encoded model from path",
			method:    "POST",
			path:      "/model/anthropic.claude-sonnet-4-5-v1%3A0/converse-stream",
			body:      `{"messages":[{"role":"user","content":[{"text":"hi"}]}],"inferenceConfig":{"maxTokens":400},"toolConfig":{"tools":[{"toolSpec":{"name":"k8s.get_pod"}}]}}`,
			wantOK:    true,
			wantModel: "anthropic.claude-sonnet-4-5-v1:0",
			wantStrm:  true,
			wantTools: []string{"k8s.get_pod"},
			wantMax:   400,
		},
		{
			name:   "unrelated slack/saas /messages REST endpoint is NOT misclassified as inference",
			method: "POST",
			path:   "/v1/messages",
			body:   `{"channel":"general","text":"hello team"}`,
			wantOK: false,
		},
		{
			name:   "GET request is never an inference invocation",
			method: "GET",
			path:   "/v1/chat/completions",
			body:   `{"model":"qwen3:4b"}`,
			wantOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, ok := Parse(tc.method, tc.path, tc.body)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v (parsed=%+v)", ok, tc.wantOK, parsed)
			}
			if !tc.wantOK {
				return
			}
			if parsed.Model != tc.wantModel {
				t.Fatalf("Model = %q, want %q", parsed.Model, tc.wantModel)
			}
			if parsed.Stream != tc.wantStrm {
				t.Fatalf("Stream = %v, want %v", parsed.Stream, tc.wantStrm)
			}
			if !reflect.DeepEqual(parsed.ToolNames, tc.wantTools) {
				t.Fatalf("ToolNames = %#v, want %#v", parsed.ToolNames, tc.wantTools)
			}
			if parsed.MaxTokens != tc.wantMax {
				t.Fatalf("MaxTokens = %d, want %d", parsed.MaxTokens, tc.wantMax)
			}
		})
	}
}

func TestParsedInferenceArgumentsEvaluateCleanlyInCEL(t *testing.T) {
	p, ok := Parse("POST", "/v1/chat/completions",
		`{"model":"qwen3:4b","stream":false,"max_tokens":256,"tools":[{"type":"function","function":{"name":"echo"}}],"messages":[{"role":"user","content":"hi"}]}`)
	if !ok {
		t.Fatal("expected Parse to succeed")
	}

	eng := policy.NewRuleEngine([]v1alpha1.Rule{
		{
			ID:     "allow-approved-models-and-tools",
			Action: v1alpha1.ActionAllow,
			CELExpression: `request.transport == "E" && ` +
				`request.arguments.model in ["qwen3:4b", "claude-sonnet-4-5"] && ` +
				`request.arguments.max_tokens <= 1024 && ` +
				`request.arguments.tool_names.all(t, t in ["echo", "github.get_issue"])`,
		},
		{Action: v1alpha1.ActionDeny},
	})

	req := policy.Request{
		Transport: policy.TransportModelFunctions,
		Target:    "aigw.ai-egress.svc.cluster.local",
		Operation: "POST /v1/chat/completions",
		Arguments: p.Arguments(),
	}
	if d := eng.Evaluate(context.Background(), req); !d.Allowed {
		t.Fatalf("CEL refused valid inference request: %+v", d)
	}

	// Unapproved tool advertised to the model is denied before inference runs!
	bad, _ := Parse("POST", "/v1/chat/completions",
		`{"model":"qwen3:4b","max_tokens":256,"tools":[{"type":"function","function":{"name":"prod.drop_db"}}],"messages":[{"role":"user","content":"hi"}]}`)
	req.Arguments = bad.Arguments()
	if d := eng.Evaluate(context.Background(), req); d.Allowed {
		t.Fatal("CEL allowed inference call advertising unapproved tool")
	}
}
