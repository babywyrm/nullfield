package inference

import (
	"strings"
	"testing"
)

func TestParseResponseToolsAcrossFormats(t *testing.T) {
	// 1. OpenAI chat.completion with multiple tool_calls
	openAIBody := []byte(`{
		"id": "chatcmpl-1",
		"model": "qwen3:4b",
		"choices": [{
			"index": 0,
			"message": {
				"role": "assistant",
				"tool_calls": [
					{"id": "call_1", "type": "function", "function": {"name": "jira_get", "arguments": "{\"issue\":\"SEC-9\"}"}},
					{"id": "call_2", "type": "function", "function": {"name": "slack_post", "arguments": "{\"channel\":\"#ops\",\"text\":\"hi\"}"}}
				]
			}
		}]
	}`)
	model, calls, ok := ParseResponseTools(openAIBody)
	if !ok || model != "qwen3:4b" || len(calls) != 2 {
		t.Fatalf("OpenAI ParseResponseTools = (%q, %+v, %v)", model, calls, ok)
	}
	if calls[0].Name != "jira_get" || string(calls[0].ArgumentsJSON) != `{"issue":"SEC-9"}` {
		t.Fatalf("calls[0] = %+v", calls[0])
	}

	// 2. Anthropic Messages tool_use blocks
	anthBody := []byte(`{
		"id": "msg_01",
		"type": "message",
		"model": "claude-sonnet-4-6",
		"content": [
			{"type": "text", "text": "Checking now."},
			{"type": "tool_use", "id": "toolu_01", "name": "k8s_get_pod", "input": {"ns": "prod", "pod": "api-0"}}
		]
	}`)
	model, calls, ok = ParseResponseTools(anthBody)
	if !ok || model != "claude-sonnet-4-6" || len(calls) != 1 || calls[0].Name != "k8s_get_pod" {
		t.Fatalf("Anthropic ParseResponseTools = (%q, %+v, %v)", model, calls, ok)
	}

	// 3. Native Ollama /api/chat tool_calls
	ollamaBody := []byte(`{
		"model": "qwen3.8:27b",
		"message": {
			"role": "assistant",
			"tool_calls": [
				{"function": {"name": "echo", "arguments": {"message": "pong"}}}
			]
		},
		"done": true
	}`)
	model, calls, ok = ParseResponseTools(ollamaBody)
	if !ok || model != "qwen3.8:27b" || len(calls) != 1 || calls[0].Name != "echo" {
		t.Fatalf("Ollama ParseResponseTools = (%q, %+v, %v)", model, calls, ok)
	}

	// 4. Plain text completion without tool calls -> ok=false
	plainBody := []byte(`{"model":"qwen3:4b","choices":[{"message":{"role":"assistant","content":"Hello!"}}]}`)
	if _, plainCalls, hasTools := ParseResponseTools(plainBody); hasTools || len(plainCalls) != 0 {
		t.Fatalf("plain completion unexpectedly reported tools: %+v", plainCalls)
	}
}

func TestSSEAccumulatorStreamsDeltasAndInjectsTerminalIntentBeforeDone(t *testing.T) {
	acc := NewSSEAccumulator()

	// Split SSE frames across arbitrary byte boundaries to prove chunk tolerance.
	stream := strings.Join([]string{
		`data: {"id":"1","model":"qwen3:4b","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"echo","arguments":"{\"re"}}]}}]}`,
		"",
		`data: {"id":"1","model":"qwen3:4b","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"po\":\"acme/widgets\"}"}}]}}]}`,
		"",
		`data: [DONE]`,
		"",
	}, "\n")

	mid := len(stream) - 20 // split right before [DONE]
	if done := acc.Write([]byte(stream[:45])); done {
		t.Fatal("premature done on partial first frame")
	}
	if done := acc.Write([]byte(stream[45:mid])); done {
		t.Fatal("premature done before [DONE]")
	}
	finalChunk := []byte(stream[mid:])
	if done := acc.Write(finalChunk); !done {
		t.Fatal("expected done=true on chunk containing data: [DONE]")
	}

	model, calls := acc.Finish()
	if model != "qwen3:4b" || len(calls) != 1 {
		t.Fatalf("Finish() = (%q, %+v)", model, calls)
	}
	if calls[0].Name != "echo" || string(calls[0].ArgumentsJSON) != `{"repo":"acme/widgets"}` {
		t.Fatalf("accumulated call = %+v", calls[0])
	}

	injected := string(InjectSSEIntent(finalChunk, "eyJ.intent.sig"))
	wantEvent := "event: nullfield.intent\ndata: {\"txn_intent\":\"eyJ.intent.sig\"}\n\ndata: [DONE]"
	if !strings.Contains(injected, wantEvent) {
		t.Fatalf("injected chunk missing terminal event before [DONE]:\n%s", injected)
	}
}

func TestSSEAccumulatorAnthropicToolUseDeltas(t *testing.T) {
	acc := NewSSEAccumulator()
	frames := strings.Join([]string{
		`event: message_start`,
		`data: {"type":"message_start","message":{"model":"claude-sonnet-4-6"}}`,
		``,
		`event: content_block_start`,
		`data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"jira_get","input":{}}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"issue\":"}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"\"OPS-1\"}"}}`,
		``,
		`event: message_stop`,
		`data: {"type":"message_stop"}`,
		``,
	}, "\n")

	if done := acc.Write([]byte(frames)); !done {
		t.Fatal("expected done=true on Anthropic message_stop")
	}
	model, calls := acc.Finish()
	if model != "claude-sonnet-4-6" || len(calls) != 1 || calls[0].Name != "jira_get" || string(calls[0].ArgumentsJSON) != `{"issue":"OPS-1"}` {
		t.Fatalf("Anthropic SSE Finish() = (%q, %+v)", model, calls)
	}
}

func TestSSEAccumulatorOpenAIResponsesOllamaAndOversizeCap(t *testing.T) {
	// 1. OpenAI /v1/responses streaming SSE
	respAcc := NewSSEAccumulator()
	respFrames := strings.Join([]string{
		`event: response.created`,
		`data: {"type":"response.created","response":{"model":"gpt-5"}}`,
		``,
		`event: response.output_item.added`,
		`data: {"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","name":"lookup"}}`,
		``,
		`event: response.function_call_arguments.delta`,
		`data: {"type":"response.function_call_arguments.delta","output_index":0,"delta":"{\"id\":42}"}`,
		``,
		`event: response.completed`,
		`data: {"type":"response.completed"}`,
		``,
	}, "\n")
	if done := respAcc.Write([]byte(respFrames)); !done {
		t.Fatal("expected done=true on response.completed")
	}
	model, calls := respAcc.Finish()
	if model != "gpt-5" || len(calls) != 1 || calls[0].Name != "lookup" || string(calls[0].ArgumentsJSON) != `{"id":42}` {
		t.Fatalf("OpenAI /v1/responses SSE Finish() = (%q, %+v)", model, calls)
	}

	// 2. Oversized (> 4 MiB) SSE stream is capped safely and drops partial state.
	bigAcc := NewSSEAccumulator()
	huge := "data: {\"model\":\"qwen3:4b\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"echo\",\"arguments\":\"" + strings.Repeat("a", (4<<20)+1024)
	bigAcc.Write([]byte(huge))
	bigAcc.Write([]byte("\"}}]}}]}\n\ndata: [DONE]\n\n"))
	if _, cappedCalls := bigAcc.Finish(); len(cappedCalls) != 0 {
		t.Fatalf("expected oversized SSE stream to drop tool calls, got %+v", cappedCalls)
	}
}
