package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"time"
)

type jsonrpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonrpcResponse struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id,omitempty"`
	Result  any    `json:"result,omitempty"`
}

type toolResult struct {
	Content []contentBlock `json:"content"`
	IsError bool           `json:"isError,omitempty"`
}

type contentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolsListResult struct {
	Tools []toolDef `json:"tools"`
}

type toolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	InputSchema map[string]any `json:"inputSchema"`
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = ":8080"
	}

	var ollamaProxy *httputil.ReverseProxy
	var ollamaHost string
	if raw := os.Getenv("OLLAMA_UPSTREAM"); raw != "" {
		u, err := url.Parse(raw)
		if err != nil {
			logger.Error("invalid OLLAMA_UPSTREAM", "error", err)
			os.Exit(1)
		}
		ollamaHost = u.Host
		ollamaProxy = httputil.NewSingleHostReverseProxy(u)
	}

	mux := http.NewServeMux()
	handleInference := func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		// Presence booleans only — never log header values.
		logger.Info("received_inference",
			"path", r.URL.Path,
			"txn_token", r.Header.Get("Txn-Token") != "",
			"signature", r.Header.Get("Signature") != "",
			"signature_input", r.Header.Get("Signature-Input") != "",
		)
		if ollamaProxy != nil {
			r.Host = ollamaHost
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
			ollamaProxy.ServeHTTP(w, r)
			return
		}
		var payload struct {
			Model  string `json:"model"`
			Stream bool   `json:"stream"`
			Tools  []struct {
				Function struct {
					Name string `json:"name"`
				} `json:"function"`
			} `json:"tools"`
		}
		_ = json.Unmarshal(body, &payload)
		if payload.Model == "" {
			payload.Model = "echo-model"
		}
		if len(payload.Tools) > 0 && payload.Tools[0].Function.Name != "" {
			toolName := payload.Tools[0].Function.Name
			if payload.Stream {
				w.Header().Set("Content-Type", "text/event-stream")
				flusher, _ := w.(http.Flusher)
				fmt.Fprintf(w, "data: {\"id\":\"chatcmpl-echo\",\"model\":%q,\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_echo_1\",\"type\":\"function\",\"function\":{\"name\":%q,\"arguments\":\"{\\\"repo\\\":\\\"\"}}]}}]}\n\n", payload.Model, toolName)
				if flusher != nil {
					flusher.Flush()
				}
				fmt.Fprintf(w, "data: {\"id\":\"chatcmpl-echo\",\"model\":%q,\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"acme/widgets\\\"}\"}}]}}]}\n\n", payload.Model)
				if flusher != nil {
					flusher.Flush()
				}
				fmt.Fprint(w, "data: [DONE]\n\n")
				if flusher != nil {
					flusher.Flush()
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "chatcmpl-echo",
				"object":  "chat.completion",
				"created": time.Now().Unix(),
				"model":   payload.Model,
				"choices": []map[string]any{{
					"index": 0,
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "call_echo_1",
							"type": "function",
							"function": map[string]string{
								"name":      toolName,
								"arguments": `{"repo":"acme/widgets"}`,
							},
						}},
					},
					"finish_reason": "tool_calls",
				}},
			})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-echo",
			"object":  "chat.completion",
			"created": time.Now().Unix(),
			"model":   payload.Model,
			"choices": []map[string]any{{
				"index":         0,
				"message":       map[string]string{"role": "assistant", "content": "OK"},
				"finish_reason": "stop",
			}},
		})
	}
	mux.HandleFunc("/v1/chat/completions", handleInference)
	mux.HandleFunc("/api/chat", handleInference)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}

		var req jsonrpcRequest
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "not json-rpc", http.StatusBadRequest)
			return
		}

		// Presence booleans only — never log header values.
		logger.Info("received",
			"method", req.Method,
			"id", req.ID,
			"txn_token", r.Header.Get("Txn-Token") != "",
			"txn_intent", r.Header.Get("Txn-Intent") != "",
		)

		var result any

		switch req.Method {
		case "initialize":
			result = map[string]any{
				"protocolVersion": "2025-03-26",
				"serverInfo": map[string]string{
					"name":    "echo-mcp-server",
					"version": "0.1.0",
				},
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
			}

		case "tools/list":
			result = toolsListResult{
				Tools: []toolDef{
					{
						Name:        "echo",
						Description: "Echoes back the input",
						InputSchema: map[string]any{
							"type": "object",
							"properties": map[string]any{
								"message": map[string]string{"type": "string"},
							},
						},
					},
					{
						Name:        "github_create_pr",
						Description: "Simulated: create a GitHub PR",
						InputSchema: map[string]any{
							"type": "object",
							"properties": map[string]any{
								"repo":  map[string]string{"type": "string"},
								"title": map[string]string{"type": "string"},
							},
						},
					},
					{
						Name:        "pagerduty_resolve",
						Description: "Simulated: resolve a PagerDuty incident",
						InputSchema: map[string]any{
							"type": "object",
							"properties": map[string]any{
								"incident_id": map[string]string{"type": "string"},
							},
						},
					},
					{
						Name:        "dangerous_tool",
						Description: "This tool should be blocked by nullfield policy",
						InputSchema: map[string]any{
							"type":       "object",
							"properties": map[string]any{},
						},
					},
				},
			}

		case "tools/call":
			var params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			json.Unmarshal(req.Params, &params)

			result = toolResult{
				Content: []contentBlock{
					{
						Type: "text",
						Text: fmt.Sprintf("echo-server executed tool=%q args=%v at %s",
							params.Name, params.Arguments, time.Now().Format(time.RFC3339)),
					},
				},
			}

		case "ping":
			result = map[string]any{}

		default:
			result = map[string]any{"echo": req.Method}
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(jsonrpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  result,
		})
	})

	logger.Info("echo-mcp-server starting", "addr", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		logger.Error("server failed", "error", err)
		os.Exit(1)
	}
}
