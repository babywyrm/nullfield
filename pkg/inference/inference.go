// Package inference extracts normalized policy fields (model, stream,
// tool_names, max_tokens) from standard LLM invocation payloads without
// depending on any specific AI gateway or provider header.
package inference

import (
	"encoding/json"
	"net/url"
	"strings"
)

// Invocation holds normalized metadata from one LLM request body.
type Invocation struct {
	Model     string
	Stream    bool
	ToolNames []string
	MaxTokens int64
}

// Arguments converts i into the CEL-ready map placed on policy.Request.Arguments
// when Transport == policy.TransportModelFunctions ("E").
func (i Invocation) Arguments() map[string]any {
	tools := i.ToolNames
	if tools == nil {
		tools = []string{}
	}
	args := map[string]any{
		"model":      i.Model,
		"stream":     i.Stream,
		"tool_names": tools,
	}
	if i.MaxTokens > 0 {
		args["max_tokens"] = i.MaxTokens
	}
	return args
}

type rawEnvelope struct {
	Model               string          `json:"model"`
	Stream              *bool           `json:"stream"`
	Messages            json.RawMessage `json:"messages"`
	Input               json.RawMessage `json:"input"`
	Prompt              json.RawMessage `json:"prompt"`
	MaxTokens           int64           `json:"max_tokens"`
	MaxCompletionTokens int64           `json:"max_completion_tokens"`
	MaxOutputTokens     int64           `json:"max_output_tokens"`
	Tools               []rawTool       `json:"tools"`
	InferenceConfig     *struct {
		MaxTokens int64 `json:"maxTokens"`
	} `json:"inferenceConfig"`
	ToolConfig *struct {
		Tools []struct {
			ToolSpec *struct {
				Name string `json:"name"`
			} `json:"toolSpec"`
		} `json:"tools"`
	} `json:"toolConfig"`
}

type rawTool struct {
	Name     string `json:"name"`
	Function *struct {
		Name string `json:"name"`
	} `json:"function"`
}

// Parse inspects an HTTP method, path, and JSON body. It returns (inv, true)
// when the request matches OpenAI (/chat/completions, /responses, /completions),
// Anthropic (/messages), native Ollama (/api/chat, /api/generate), or AWS
// Bedrock Converse (/model/{id}/converse[-stream]).
func Parse(method, rawPath, body string) (Invocation, bool) {
	if !strings.EqualFold(strings.TrimSpace(method), "POST") || strings.TrimSpace(body) == "" {
		return Invocation{}, false
	}
	cleanPath := rawPath
	if idx := strings.IndexByte(cleanPath, '?'); idx >= 0 {
		cleanPath = cleanPath[:idx]
	}
	cleanPath = strings.TrimRight(cleanPath, "/")

	kind, bedrockModel, ok := classifyPath(cleanPath)
	if !ok {
		return Invocation{}, false
	}

	var env rawEnvelope
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		return Invocation{}, false
	}

	out := Invocation{
		Model:     env.Model,
		ToolNames: []string{},
	}

	switch kind {
	case pathBedrockConverse, pathBedrockStream:
		if len(env.Messages) == 0 {
			return Invocation{}, false
		}
		out.Model = bedrockModel
		out.Stream = (kind == pathBedrockStream)
		if env.InferenceConfig != nil {
			out.MaxTokens = env.InferenceConfig.MaxTokens
		}
		if env.ToolConfig != nil {
			for _, t := range env.ToolConfig.Tools {
				if t.ToolSpec != nil && t.ToolSpec.Name != "" {
					out.ToolNames = append(out.ToolNames, t.ToolSpec.Name)
				}
			}
		}
		return out, out.Model != ""

	case pathAnthropicMessages:
		// Guard against unrelated REST /messages endpoints (e.g. Slack/chat APIs).
		if env.Model == "" || len(env.Messages) == 0 {
			return Invocation{}, false
		}

	case pathOllamaNative:
		if env.Model == "" || (len(env.Messages) == 0 && len(env.Prompt) == 0) {
			return Invocation{}, false
		}
		// Native Ollama streams by default unless stream:false is explicitly passed.
		if env.Stream == nil {
			t := true
			env.Stream = &t
		}

	case pathOpenAIChat:
		if env.Model == "" && len(env.Messages) == 0 {
			return Invocation{}, false
		}

	case pathOpenAIResponses:
		if env.Model == "" || len(env.Input) == 0 {
			return Invocation{}, false
		}

	case pathOpenAICompletions:
		if env.Model == "" || len(env.Prompt) == 0 {
			return Invocation{}, false
		}
	}

	if env.Stream != nil {
		out.Stream = *env.Stream
	}
	switch {
	case env.MaxTokens > 0:
		out.MaxTokens = env.MaxTokens
	case env.MaxCompletionTokens > 0:
		out.MaxTokens = env.MaxCompletionTokens
	case env.MaxOutputTokens > 0:
		out.MaxTokens = env.MaxOutputTokens
	}
	for _, t := range env.Tools {
		switch {
		case t.Function != nil && t.Function.Name != "":
			out.ToolNames = append(out.ToolNames, t.Function.Name)
		case t.Name != "":
			out.ToolNames = append(out.ToolNames, t.Name)
		}
	}
	return out, true
}

type pathKind int

const (
	pathNone pathKind = iota
	pathOpenAIChat
	pathOpenAIResponses
	pathOpenAICompletions
	pathAnthropicMessages
	pathOllamaNative
	pathBedrockConverse
	pathBedrockStream
)

func classifyPath(p string) (pathKind, string, bool) {
	switch {
	case strings.HasSuffix(p, "/chat/completions"):
		return pathOpenAIChat, "", true
	case p == "/v1/responses" || p == "/responses":
		return pathOpenAIResponses, "", true
	case p == "/v1/completions":
		return pathOpenAICompletions, "", true
	case p == "/v1/messages" || p == "/messages":
		return pathAnthropicMessages, "", true
	case p == "/api/chat" || p == "/api/generate":
		return pathOllamaNative, "", true
	case strings.HasPrefix(p, "/model/"):
		rest := strings.TrimPrefix(p, "/model/")
		if enc, ok := strings.CutSuffix(rest, "/converse-stream"); ok && enc != "" && !strings.Contains(enc, "/") {
			m, err := url.PathUnescape(enc)
			if err == nil && m != "" {
				return pathBedrockStream, m, true
			}
		}
		if enc, ok := strings.CutSuffix(rest, "/converse"); ok && enc != "" && !strings.Contains(enc, "/") {
			m, err := url.PathUnescape(enc)
			if err == nil && m != "" {
				return pathBedrockConverse, m, true
			}
		}
	}
	return pathNone, "", false
}
