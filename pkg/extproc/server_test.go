package extproc

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extproccfgv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/babywyrm/nullfield/pkg/intent"
)

func startTestExtProc(t *testing.T, srv *Server) extprocv3.ExternalProcessorClient {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(gs, srv)
	go gs.Serve(lis)
	t.Cleanup(gs.Stop)

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return extprocv3.NewExternalProcessorClient(conn)
}

func hdrMap(kv ...string) *corev3.HeaderMap {
	var h []*corev3.HeaderValue
	for i := 0; i+1 < len(kv); i += 2 {
		// Populate RawValue like Envoy 1.29+ ext_proc does on the wire.
		h = append(h, &corev3.HeaderValue{Key: kv[i], RawValue: []byte(kv[i+1])})
	}
	return &corev3.HeaderMap{Headers: h}
}

func TestExtProcBufferedResponseMintsTxnIntentHeaderAndStripsUpstreamSpoof(t *testing.T) {
	signer, err := intent.NewSigner(intent.SignerConfig{
		KeyID:  "extproc-k1",
		Issuer: "https://aigw.nullfield.internal",
		TTL:    time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	jwksSrv := httptest.NewServer(signer.JWKSHandler())
	defer jwksSrv.Close()

	srv := NewServer(Config{
		Signer:   signer,
		Audience: "cluster.local",
	})
	cli := startTestExtProc(t, srv)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := cli.Process(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// 1. RequestHeaders carrying attested workload principal
	caller := "spiffe://cluster.local/ns/nullfield-mesh-demo/sa/mesh-demo-client"
	if err := stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				Headers: hdrMap(
					":method", "POST",
					":path", "/v1/chat/completions",
					"x-nullfield-peer-principal", caller,
				),
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}

	// 2. ResponseHeaders (200 application/json) -> expects ModeOverride BUFFERED + strip spoofed txn-intent
	if err := stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseHeaders{
			ResponseHeaders: &extprocv3.HttpHeaders{
				Headers: hdrMap(
					":status", "200",
					"content-type", "application/json; charset=utf-8",
					"txn-intent", "spoofed-by-upstream",
				),
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	rhResp, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if rhResp.GetModeOverride().GetResponseBodyMode() != extproccfgv3.ProcessingMode_BUFFERED {
		t.Fatalf("ModeOverride = %v, want BUFFERED", rhResp.GetModeOverride())
	}
	rem := rhResp.GetResponseHeaders().GetResponse().GetHeaderMutation().GetRemoveHeaders()
	if len(rem) == 0 || rem[0] != "txn-intent" {
		t.Fatalf("RemoveHeaders = %v, want [txn-intent]", rem)
	}

	// 3. ResponseBody with OpenAI tool_calls -> sets RawValue txn-intent JWS
	llmResp := []byte(`{"id":"chatcmpl-1","model":"qwen3:4b","choices":[{"index":0,"message":{"role":"assistant","tool_calls":[{"id":"c1","type":"function","function":{"name":"echo","arguments":"{\"repo\":\"acme/widgets\"}"}}]}}]}`)
	if err := stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseBody{
			ResponseBody: &extprocv3.HttpBody{Body: llmResp, EndOfStream: true},
		},
	}); err != nil {
		t.Fatal(err)
	}
	rbResp, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	_ = stream.CloseSend()

	setHdrs := rbResp.GetResponseBody().GetResponse().GetHeaderMutation().GetSetHeaders()
	var minted string
	for _, h := range setHdrs {
		if strings.EqualFold(h.GetHeader().GetKey(), intent.HeaderIntent) {
			minted = string(h.GetHeader().GetRawValue())
		}
	}
	if minted == "" {
		t.Fatalf("expected RawValue %s header on ResponseBody, got %+v", intent.HeaderIntent, setHdrs)
	}

	verifier := intent.NewVerifier(intent.VerifierConfig{
		JWKSURI:     jwksSrv.URL,
		Audience:    "cluster.local",
		Issuer:      "https://aigw.nullfield.internal",
		MaxLifetime: 2 * time.Minute,
	})
	verified, ref := verifier.Verify(intent.CheckParams{
		Token:           minted,
		CallerPrincipal: caller,
		Tool:            "echo",
		Arguments:       map[string]any{"repo": "acme/widgets"},
	})
	if ref != nil {
		t.Fatalf("minted Txn-Intent failed verification: %+v", ref)
	}
	if verified.Model != "qwen3:4b" || verified.Workload != caller {
		t.Fatalf("verified intent = %+v", verified)
	}
}

func TestExtProcSSEStreamingInjectsTerminalIntentEventWithoutBuffering(t *testing.T) {
	signer, err := intent.NewSigner(intent.SignerConfig{
		KeyID:  "extproc-sse-1",
		Issuer: "https://aigw.nullfield.internal",
		TTL:    time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	jwksSrv := httptest.NewServer(signer.JWKSHandler())
	defer jwksSrv.Close()

	cli := startTestExtProc(t, NewServer(Config{Signer: signer, Audience: "cluster.local"}))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := cli.Process(ctx)
	if err != nil {
		t.Fatal(err)
	}

	caller := "spiffe://cluster.local/ns/agents/sa/runner"
	_ = stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				Headers: hdrMap(":method", "POST", ":path", "/v1/chat/completions", "x-nullfield-peer-principal", caller),
			},
		},
	})
	_, _ = stream.Recv()

	_ = stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseHeaders{
			ResponseHeaders: &extprocv3.HttpHeaders{
				Headers: hdrMap(":status", "200", "content-type", "text/event-stream"),
			},
		},
	})
	rhResp, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if rhResp.GetModeOverride().GetResponseBodyMode() != extproccfgv3.ProcessingMode_STREAMED {
		t.Fatalf("SSE ModeOverride = %v, want STREAMED", rhResp.GetModeOverride())
	}

	// Chunk 1: streamed partial arguments -> returned untouched immediately
	c1 := []byte("data: {\"model\":\"qwen3:4b\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"echo\",\"arguments\":\"{\\\"msg\\\":\\\"\"}}]}}]}\n\n")
	_ = stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseBody{
			ResponseBody: &extprocv3.HttpBody{Body: c1, EndOfStream: false},
		},
	})
	r1, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if r1.GetResponseBody().GetResponse().GetBodyMutation() != nil {
		t.Fatalf("intermediate SSE chunk unexpectedly mutated: %+v", r1)
	}

	// Chunk 2: remaining delta + data: [DONE] -> spliced terminal nullfield.intent event
	c2 := []byte("data: {\"model\":\"qwen3:4b\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"hello\\\"}\"}}]}}]}\n\ndata: [DONE]\n\n")
	_ = stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseBody{
			ResponseBody: &extprocv3.HttpBody{Body: c2, EndOfStream: true},
		},
	})
	r2, err := stream.Recv()
	if err != nil && err != io.EOF {
		t.Fatal(err)
	}
	_ = stream.CloseSend()

	mut := string(r2.GetResponseBody().GetResponse().GetBodyMutation().GetBody())
	if !strings.Contains(mut, "event: nullfield.intent\n") {
		t.Fatalf("terminal SSE chunk missing nullfield.intent event:\n%s", mut)
	}
	var env struct {
		TxnIntent string `json:"txn_intent"`
	}
	for _, line := range strings.Split(mut, "\n") {
		if after, ok := strings.CutPrefix(line, "data: "); ok && strings.Contains(after, "txn_intent") {
			_ = json.Unmarshal([]byte(after), &env)
		}
	}
	if env.TxnIntent == "" {
		t.Fatalf("failed to parse txn_intent from injected SSE frame:\n%s", mut)
	}

	v := intent.NewVerifier(intent.VerifierConfig{
		JWKSURI:  jwksSrv.URL,
		Audience: "cluster.local",
		Issuer:   "https://aigw.nullfield.internal",
	})
	if _, ref := v.Verify(intent.CheckParams{
		Token:           env.TxnIntent,
		CallerPrincipal: caller,
		Tool:            "echo",
		Arguments:       map[string]any{"msg": "hello"},
	}); ref != nil {
		t.Fatalf("SSE Txn-Intent verification failed: %+v", ref)
	}
}
