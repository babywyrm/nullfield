package inference

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
)

// ToolCall represents one model-proposed tool invocation extracted from an LLM
// completion payload or accumulated across SSE streaming deltas.
type ToolCall struct {
	Name          string
	ArgumentsJSON []byte
}

// ParseResponseTools inspects a non-streaming LLM JSON completion (OpenAI
// chat.completion / responses, Anthropic message, native Ollama /api/chat, or
// AWS Bedrock Converse) and extracts the model identifier and any proposed tool
// invocations. It returns ok=false when no tool calls are present.
func ParseResponseTools(body []byte) (model string, calls []ToolCall, ok bool) {
	var env struct {
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				ToolCalls    []openAIToolCall   `json:"tool_calls"`
				FunctionCall *openAIFunctionRef `json:"function_call"`
			} `json:"message"`
		} `json:"choices"`
		// OpenAI /v1/responses
		Output any `json:"output"`
		// Anthropic /v1/messages
		Content []struct {
			Type  string          `json:"type"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
		} `json:"content"`
		// Native Ollama /api/chat
		Message *struct {
			ToolCalls []openAIToolCall `json:"tool_calls"`
		} `json:"message"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return "", nil, false
	}

	for _, ch := range env.Choices {
		for _, tc := range ch.Message.ToolCalls {
			if c, valid := normalizeOpenAIToolCall(tc); valid {
				calls = append(calls, c)
			}
		}
		if ch.Message.FunctionCall != nil && ch.Message.FunctionCall.Name != "" {
			if args, valid := normalizeArgsRaw(ch.Message.FunctionCall.Arguments); valid {
				calls = append(calls, ToolCall{Name: ch.Message.FunctionCall.Name, ArgumentsJSON: args})
			}
		}
	}

	for _, blk := range env.Content {
		if blk.Type == "tool_use" && blk.Name != "" {
			raw := bytes.TrimSpace(blk.Input)
			if len(raw) == 0 {
				raw = []byte("{}")
			}
			calls = append(calls, ToolCall{Name: blk.Name, ArgumentsJSON: raw})
		}
	}

	if env.Message != nil {
		for _, tc := range env.Message.ToolCalls {
			if c, valid := normalizeOpenAIToolCall(tc); valid {
				calls = append(calls, c)
			}
		}
	}

	// OpenAI /v1/responses (`output` array) or Bedrock Converse (`output.message.content`)
	if env.Output != nil {
		rawOut, _ := json.Marshal(env.Output)
		if len(bytes.TrimSpace(rawOut)) > 0 && rawOut[0] == '[' {
			var items []struct {
				Type      string          `json:"type"`
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			}
			if json.Unmarshal(rawOut, &items) == nil {
				for _, it := range items {
					if it.Type == "function_call" && it.Name != "" {
						if args, valid := normalizeArgsRaw(it.Arguments); valid {
							calls = append(calls, ToolCall{Name: it.Name, ArgumentsJSON: args})
						}
					}
				}
			}
		} else if len(bytes.TrimSpace(rawOut)) > 0 && rawOut[0] == '{' {
			var bedrock struct {
				Message struct {
					Content []struct {
						ToolUse *struct {
							Name  string          `json:"name"`
							Input json.RawMessage `json:"input"`
						} `json:"toolUse"`
					} `json:"content"`
				} `json:"message"`
			}
			if json.Unmarshal(rawOut, &bedrock) == nil {
				for _, blk := range bedrock.Message.Content {
					if blk.ToolUse != nil && blk.ToolUse.Name != "" {
						raw := bytes.TrimSpace(blk.ToolUse.Input)
						if len(raw) == 0 {
							raw = []byte("{}")
						}
						calls = append(calls, ToolCall{Name: blk.ToolUse.Name, ArgumentsJSON: raw})
					}
				}
			}
		}
	}

	if len(calls) == 0 {
		return env.Model, nil, false
	}
	return env.Model, calls, true
}

type openAIToolCall struct {
	Function openAIFunctionRef `json:"function"`
}

type openAIFunctionRef struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

func normalizeOpenAIToolCall(tc openAIToolCall) (ToolCall, bool) {
	if tc.Function.Name == "" {
		return ToolCall{}, false
	}
	args, ok := normalizeArgsRaw(tc.Function.Arguments)
	if !ok {
		return ToolCall{}, false
	}
	return ToolCall{Name: tc.Function.Name, ArgumentsJSON: args}, true
}

// normalizeArgsRaw handles both OpenAI's stringified JSON arguments
// (`"{\"a\":1}"`) and Ollama/Anthropic's inline JSON object (`{"a":1}`).
func normalizeArgsRaw(raw json.RawMessage) ([]byte, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return []byte("{}"), true
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return nil, false
		}
		s = strings.TrimSpace(s)
		if s == "" {
			return []byte("{}"), true
		}
		if !json.Valid([]byte(s)) {
			return nil, false
		}
		return []byte(s), true
	}
	if !json.Valid(trimmed) {
		return nil, false
	}
	return trimmed, true
}

type partialCall struct {
	order int
	name  string
	args  strings.Builder
}

const maxSSEAccumulatedBytes = 4 << 20 // 4 MiB cap on accumulated SSE metadata/deltas

// SSEAccumulator incrementally parses Server-Sent Events chunks (OpenAI chat
// and responses, Anthropic, and Ollama streaming formats) without delaying
// token streaming, assembling fragmented tool call arguments until terminal
// stream completion.
type SSEAccumulator struct {
	lineBuf   bytes.Buffer
	totalSeen int
	capped    bool
	model     string
	nextOrder int
	openAI    map[[2]int]*partialCall
	responses map[int]*partialCall
	anthropic map[int]*partialCall
	done      bool
}

// NewSSEAccumulator constructs a streaming SSE tool-call accumulator.
func NewSSEAccumulator() *SSEAccumulator {
	return &SSEAccumulator{
		openAI:    make(map[[2]int]*partialCall),
		responses: make(map[int]*partialCall),
		anthropic: make(map[int]*partialCall),
	}
}

// Write feeds the next raw SSE byte chunk and reports whether a terminal SSE
// marker (`data: [DONE]`, `response.completed`, or `message_stop`) has arrived.
func (a *SSEAccumulator) Write(chunk []byte) bool {
	if a.capped {
		return false
	}
	if a.totalSeen+len(chunk) > maxSSEAccumulatedBytes {
		a.capped = true
		a.lineBuf.Reset()
		clear(a.openAI)
		clear(a.responses)
		clear(a.anthropic)
		return false
	}
	a.totalSeen += len(chunk)
	a.lineBuf.Write(chunk)
	for {
		data := a.lineBuf.Bytes()
		nl := bytes.IndexByte(data, '\n')
		if nl < 0 {
			break
		}
		line := string(bytes.TrimRight(data[:nl], "\r"))
		a.lineBuf.Next(nl + 1)
		a.consumeLine(line)
	}
	return a.done
}

func (a *SSEAccumulator) consumeLine(line string) {
	payload := strings.TrimSpace(line)
	if strings.HasPrefix(payload, "data:") {
		payload = strings.TrimSpace(strings.TrimPrefix(payload, "data:"))
	} else if !strings.HasPrefix(payload, "{") {
		return
	}
	if payload == "" {
		return
	}
	if payload == "[DONE]" {
		a.done = true
		return
	}

	var frame struct {
		Model       string          `json:"model"`
		Type        string          `json:"type"`
		Index       int             `json:"index"`
		OutputIndex int             `json:"output_index"`
		Done        bool            `json:"done"`
		Delta       json.RawMessage `json:"delta"`
		Response    *struct {
			Model string `json:"model"`
		} `json:"response"`
		Item *struct {
			Type string `json:"type"`
			Name string `json:"name"`
		} `json:"item"`
		Message *struct {
			Model     string           `json:"model"`
			ToolCalls []openAIToolCall `json:"tool_calls"`
		} `json:"message"`
		ContentBlock *struct {
			Type string `json:"type"`
			Name string `json:"name"`
		} `json:"content_block"`
		Choices []struct {
			Index int `json:"index"`
			Delta struct {
				ToolCalls []struct {
					Index    int `json:"index"`
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"delta"`
		} `json:"choices"`
	}
	if json.Unmarshal([]byte(payload), &frame) != nil {
		return
	}
	if frame.Model != "" {
		a.model = frame.Model
	}
	if frame.Response != nil && frame.Response.Model != "" {
		a.model = frame.Response.Model
	}
	if frame.Message != nil {
		if frame.Message.Model != "" {
			a.model = frame.Message.Model
		}
		for i, tc := range frame.Message.ToolCalls {
			if c, valid := normalizeOpenAIToolCall(tc); valid {
				slot := &partialCall{order: a.nextOrder, name: c.Name}
				slot.args.Write(c.ArgumentsJSON)
				a.nextOrder++
				a.openAI[[2]int{-1, a.nextOrder + i}] = slot
			}
		}
	}
	if frame.Done {
		a.done = true
	}

	// OpenAI chat.completion.chunk tool_calls deltas
	for _, ch := range frame.Choices {
		for _, tc := range ch.Delta.ToolCalls {
			key := [2]int{ch.Index, tc.Index}
			slot, exists := a.openAI[key]
			if !exists {
				slot = &partialCall{order: a.nextOrder}
				a.nextOrder++
				a.openAI[key] = slot
			}
			if tc.Function.Name != "" {
				slot.name = tc.Function.Name
			}
			if tc.Function.Arguments != "" {
				slot.args.WriteString(tc.Function.Arguments)
			}
		}
	}

	// Anthropic and OpenAI /v1/responses streaming events
	switch frame.Type {
	case "content_block_start":
		if frame.ContentBlock != nil && frame.ContentBlock.Type == "tool_use" && frame.ContentBlock.Name != "" {
			slot := &partialCall{order: a.nextOrder, name: frame.ContentBlock.Name}
			a.nextOrder++
			a.anthropic[frame.Index] = slot
		}
	case "content_block_delta":
		var d struct {
			Type        string `json:"type"`
			PartialJSON string `json:"partial_json"`
		}
		if len(frame.Delta) > 0 && json.Unmarshal(frame.Delta, &d) == nil && d.Type == "input_json_delta" {
			if slot, ok := a.anthropic[frame.Index]; ok {
				slot.args.WriteString(d.PartialJSON)
			}
		}
	case "message_stop":
		a.done = true
	case "response.output_item.added":
		if frame.Item != nil && frame.Item.Type == "function_call" && frame.Item.Name != "" {
			slot := &partialCall{order: a.nextOrder, name: frame.Item.Name}
			a.nextOrder++
			a.responses[frame.OutputIndex] = slot
		}
	case "response.function_call_arguments.delta":
		var deltaStr string
		if len(frame.Delta) > 0 && json.Unmarshal(frame.Delta, &deltaStr) == nil {
			if slot, ok := a.responses[frame.OutputIndex]; ok {
				slot.args.WriteString(deltaStr)
			}
		}
	case "response.completed":
		a.done = true
	}
}

// Finish flushes any trailing unterminated line and returns the model name and
// ordered tool calls assembled across the stream.
func (a *SSEAccumulator) Finish() (string, []ToolCall) {
	if a.capped {
		return "", nil
	}
	if rem := strings.TrimRight(a.lineBuf.String(), "\r\n"); rem != "" {
		a.lineBuf.Reset()
		a.consumeLine(rem)
	}
	var partials []*partialCall
	for _, p := range a.openAI {
		partials = append(partials, p)
	}
	for _, p := range a.responses {
		partials = append(partials, p)
	}
	for _, p := range a.anthropic {
		partials = append(partials, p)
	}
	sort.Slice(partials, func(i, j int) bool {
		return partials[i].order < partials[j].order
	})

	var calls []ToolCall
	for _, p := range partials {
		if p.name == "" {
			continue
		}
		raw := strings.TrimSpace(p.args.String())
		if raw == "" {
			raw = "{}"
		}
		if !json.Valid([]byte(raw)) {
			continue
		}
		calls = append(calls, ToolCall{Name: p.name, ArgumentsJSON: []byte(raw)})
	}
	return a.model, calls
}

// InjectSSEIntent splices `event: nullfield.intent\ndata: {"txn_intent":"..."}\n\n`
// immediately before `data: [DONE]` when present, or appends it at the end of
// chunk otherwise (e.g. Anthropic `message_stop` or stream EOF).
func InjectSSEIntent(chunk []byte, token string) []byte {
	payload, _ := json.Marshal(map[string]string{"txn_intent": token})
	frame := []byte("event: nullfield.intent\ndata: " + string(payload) + "\n\n")

	for _, marker := range [][]byte{[]byte("data: [DONE]"), []byte("data:[DONE]")} {
		if idx := bytes.Index(chunk, marker); idx >= 0 {
			out := make([]byte, 0, len(chunk)+len(frame))
			out = append(out, chunk[:idx]...)
			if len(out) > 0 && out[len(out)-1] != '\n' {
				out = append(out, '\n')
			}
			out = append(out, frame...)
			out = append(out, chunk[idx:]...)
			return out
		}
	}
	out := make([]byte, 0, len(chunk)+len(frame)+1)
	out = append(out, chunk...)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	out = append(out, frame...)
	return out
}
