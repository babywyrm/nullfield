// Package extproc implements Envoy's ExternalProcessor v3 service to mint
// signed Txn-Intent JWS receipts over model-emitted tool calls for both
// non-streaming JSON responses and streaming SSE responses.
package extproc

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extproccfgv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/babywyrm/nullfield/pkg/audit"
	"github.com/babywyrm/nullfield/pkg/identity"
	"github.com/babywyrm/nullfield/pkg/inference"
	"github.com/babywyrm/nullfield/pkg/intent"
)

const defaultMaxBufferedBytes = 4 << 20 // 4 MiB cap on buffered JSON responses

// Config configures the ExternalProcessor server.
type Config struct {
	Signer           *intent.Signer
	Audience         string
	RunTokens        *identity.RunTokenVerifier
	MaxBufferedBytes int
	Logger           *slog.Logger
}

// Server implements extprocv3.ExternalProcessorServer.
type Server struct {
	extprocv3.UnimplementedExternalProcessorServer
	signer    *intent.Signer
	audience  string
	runTokens *identity.RunTokenVerifier
	maxBuf    int
	logger    *slog.Logger
}

// NewServer builds an ExternalProcessor server.
func NewServer(cfg Config) *Server {
	maxBuf := cfg.MaxBufferedBytes
	if maxBuf <= 0 {
		maxBuf = defaultMaxBufferedBytes
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	return &Server{
		signer:    cfg.Signer,
		audience:  cfg.Audience,
		runTokens: cfg.RunTokens,
		maxBuf:    maxBuf,
		logger:    logger,
	}
}

type streamState struct {
	workload  string
	runID     string
	streaming bool
	skipBody  bool
	minted    bool
	buf       bytes.Buffer
	bufCapped bool
	sse       *inference.SSEAccumulator
}

// Process handles one bidirectional Envoy ext_proc stream.
func (s *Server) Process(srv extprocv3.ExternalProcessor_ProcessServer) error {
	var st streamState
	for {
		req, err := srv.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			if status.Code(err) == codes.Canceled || errors.Is(srv.Context().Err(), srv.Context().Err()) && srv.Context().Err() != nil {
				return nil
			}
			return err
		}
		if req.GetObservabilityMode() {
			continue
		}

		var resp *extprocv3.ProcessingResponse
		switch msg := req.GetRequest().(type) {
		case *extprocv3.ProcessingRequest_RequestHeaders:
			resp = s.onRequestHeaders(&st, msg.RequestHeaders)
		case *extprocv3.ProcessingRequest_RequestBody:
			resp = &extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_RequestBody{
					RequestBody: &extprocv3.BodyResponse{},
				},
			}
		case *extprocv3.ProcessingRequest_RequestTrailers:
			resp = &extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_RequestTrailers{
					RequestTrailers: &extprocv3.TrailersResponse{},
				},
			}
		case *extprocv3.ProcessingRequest_ResponseHeaders:
			resp = s.onResponseHeaders(&st, msg.ResponseHeaders)
		case *extprocv3.ProcessingRequest_ResponseBody:
			resp = s.onResponseBody(&st, msg.ResponseBody)
		case *extprocv3.ProcessingRequest_ResponseTrailers:
			resp = &extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_ResponseTrailers{
					ResponseTrailers: &extprocv3.TrailersResponse{},
				},
			}
		default:
			continue
		}

		if err := srv.Send(resp); err != nil {
			return err
		}
	}
}

func (s *Server) onRequestHeaders(st *streamState, rh *extprocv3.HttpHeaders) *extprocv3.ProcessingResponse {
	hdrs := headerLookup(rh.GetHeaders())
	if rawPrincipal := hdrs[identity.PeerPrincipalHeader]; rawPrincipal != "" {
		if att, ok := (identity.MeshHeaderAttester{}).Attest(rawPrincipal); ok {
			st.workload = att.Principal
		}
	}
	if rawTxn := hdrs[strings.ToLower(identity.RunTokenHeader)]; rawTxn != "" {
		if s.runTokens != nil {
			if _, run, err := s.runTokens.Verify(rawTxn, st.workload); err == nil && run != nil {
				st.runID = run.ID
			}
		} else {
			st.runID = peekTxnClaim(rawTxn)
		}
	}
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_RequestHeaders{
			RequestHeaders: &extprocv3.HeadersResponse{},
		},
	}
}

func (s *Server) onResponseHeaders(st *streamState, rh *extprocv3.HttpHeaders) *extprocv3.ProcessingResponse {
	hdrs := headerLookup(rh.GetHeaders())
	statusStr := hdrs[":status"]
	ct := strings.ToLower(hdrs["content-type"])

	// Always strip any upstream-supplied txn-intent header so an untrusted LLM
	// backend cannot spoof a receipt.
	stripUpstream := &extprocv3.CommonResponse{
		HeaderMutation: &extprocv3.HeaderMutation{
			RemoveHeaders: []string{strings.ToLower(intent.HeaderIntent)},
		},
	}

	if !strings.HasPrefix(statusStr, "2") || s.signer == nil {
		st.skipBody = true
		return &extprocv3.ProcessingResponse{
			ModeOverride: &extproccfgv3.ProcessingMode{
				ResponseHeaderMode: extproccfgv3.ProcessingMode_SEND,
				ResponseBodyMode:   extproccfgv3.ProcessingMode_NONE,
			},
			Response: &extprocv3.ProcessingResponse_ResponseHeaders{
				ResponseHeaders: &extprocv3.HeadersResponse{Response: stripUpstream},
			},
		}
	}

	if strings.Contains(ct, "text/event-stream") {
		st.streaming = true
		st.sse = inference.NewSSEAccumulator()
		return &extprocv3.ProcessingResponse{
			ModeOverride: &extproccfgv3.ProcessingMode{
				ResponseHeaderMode: extproccfgv3.ProcessingMode_SEND,
				ResponseBodyMode:   extproccfgv3.ProcessingMode_STREAMED,
			},
			Response: &extprocv3.ProcessingResponse_ResponseHeaders{
				ResponseHeaders: &extprocv3.HeadersResponse{Response: stripUpstream},
			},
		}
	}

	if strings.Contains(ct, "json") {
		return &extprocv3.ProcessingResponse{
			ModeOverride: &extproccfgv3.ProcessingMode{
				ResponseHeaderMode: extproccfgv3.ProcessingMode_SEND,
				ResponseBodyMode:   extproccfgv3.ProcessingMode_BUFFERED,
			},
			Response: &extprocv3.ProcessingResponse_ResponseHeaders{
				ResponseHeaders: &extprocv3.HeadersResponse{Response: stripUpstream},
			},
		}
	}

	st.skipBody = true
	return &extprocv3.ProcessingResponse{
		ModeOverride: &extproccfgv3.ProcessingMode{
			ResponseHeaderMode: extproccfgv3.ProcessingMode_SEND,
			ResponseBodyMode:   extproccfgv3.ProcessingMode_NONE,
		},
		Response: &extprocv3.ProcessingResponse_ResponseHeaders{
			ResponseHeaders: &extprocv3.HeadersResponse{Response: stripUpstream},
		},
	}
}

func (s *Server) onResponseBody(st *streamState, rb *extprocv3.HttpBody) *extprocv3.ProcessingResponse {
	empty := &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_ResponseBody{
			ResponseBody: &extprocv3.BodyResponse{},
		},
	}
	if st.skipBody || st.minted || s.signer == nil {
		return empty
	}

	chunk := rb.GetBody()
	if st.streaming && st.sse != nil {
		done := st.sse.Write(chunk)
		if !done && !rb.GetEndOfStream() {
			return empty
		}
		st.minted = true
		model, calls := st.sse.Finish()
		if len(calls) == 0 {
			return empty
		}
		tok, err := s.mintForCalls(st, model, calls)
		if err != nil {
			s.logger.Warn("extproc sse intent mint failed", "error", err)
			audit.RecordIntentReceipt("extproc", "sse", "error")
			return empty
		}
		audit.RecordIntentReceipt("extproc", "sse", "minted")
		spliced := inference.InjectSSEIntent(chunk, tok)
		return &extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_ResponseBody{
				ResponseBody: &extprocv3.BodyResponse{
					Response: &extprocv3.CommonResponse{
						BodyMutation: &extprocv3.BodyMutation{
							Mutation: &extprocv3.BodyMutation_Body{Body: spliced},
						},
					},
				},
			},
		}
	}

	if st.buf.Len()+len(chunk) > s.maxBuf {
		st.bufCapped = true
	} else {
		st.buf.Write(chunk)
	}
	if !rb.GetEndOfStream() || st.bufCapped {
		return empty
	}
	st.minted = true

	model, calls, ok := inference.ParseResponseTools(st.buf.Bytes())
	if !ok || len(calls) == 0 {
		return empty
	}
	tok, err := s.mintForCalls(st, model, calls)
	if err != nil {
		s.logger.Warn("extproc buffered intent mint failed", "error", err)
		audit.RecordIntentReceipt("extproc", "header", "error")
		return empty
	}
	audit.RecordIntentReceipt("extproc", "header", "minted")
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_ResponseBody{
			ResponseBody: &extprocv3.BodyResponse{
				Response: &extprocv3.CommonResponse{
					HeaderMutation: &extprocv3.HeaderMutation{
						SetHeaders: []*corev3.HeaderValueOption{{
							Header: &corev3.HeaderValue{
								Key:      strings.ToLower(intent.HeaderIntent),
								RawValue: []byte(tok),
							},
							AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
						}},
					},
				},
			},
		},
	}
}

func (s *Server) mintForCalls(st *streamState, model string, calls []inference.ToolCall) (string, error) {
	names := make([]string, len(calls))
	args := make([][]byte, len(calls))
	for i, c := range calls {
		names[i] = c.Name
		args[i] = c.ArgumentsJSON
	}
	proposals, err := intent.ProposalsFromToolCalls(names, args)
	if err != nil {
		return "", err
	}
	return s.signer.Mint(intent.MintParams{
		Audience: s.audience,
		RunID:    st.runID,
		Workload: st.workload,
		Model:    model,
		Intents:  proposals,
	})
}

func headerLookup(hm *corev3.HeaderMap) map[string]string {
	out := make(map[string]string, len(hm.GetHeaders()))
	for _, hv := range hm.GetHeaders() {
		k := strings.ToLower(hv.GetKey())
		if len(hv.GetRawValue()) > 0 {
			out[k] = string(hv.GetRawValue())
		} else {
			out[k] = hv.GetValue()
		}
	}
	return out
}

func peekTxnClaim(jws string) string {
	parts := strings.Split(strings.TrimSpace(jws), ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Txn string `json:"txn"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return ""
	}
	return claims.Txn
}
