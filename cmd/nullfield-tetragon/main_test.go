package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"

	v1alpha1 "github.com/babywyrm/nullfield/api/v1alpha1"
	"github.com/babywyrm/nullfield/internal/tetragonpb"
	"github.com/babywyrm/nullfield/pkg/identity"
	"github.com/babywyrm/nullfield/pkg/policy"
	"github.com/babywyrm/nullfield/pkg/posture"
	"github.com/babywyrm/nullfield/pkg/tetragon"
)

func TestControllerClearAllowsFollowOnViolationRetaint(t *testing.T) {
	ctrlStore := posture.NewStore()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lis.Close()
	grpcSrv := grpc.NewServer()
	posture.RegisterServer(grpcSrv, ctrlStore)
	go grpcSrv.Serve(lis)
	defer grpcSrv.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	localStore := posture.NewStore()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	onTaint, cleanup, err := connectControllerPosture(ctx, lis.Addr().String(), localStore, posture.ClientOptions{Insecure: true}, logger)
	if err != nil {
		t.Fatalf("connectControllerPosture: %v", err)
	}
	defer cleanup()

	principal := "spiffe://cluster.local/ns/demo/sa/agent"
	eng := policy.NewRuleEngine([]v1alpha1.Rule{{
		ID:            "host-deny-unlisted-exec",
		Action:        v1alpha1.ActionDeny,
		CELExpression: `request.transport == "D" && request.target != "/usr/bin/curl"`,
	}})
	consumer := tetragon.NewConsumer(tetragon.Config{
		Mode:    tetragon.ModeEnforce,
		Engine:  eng,
		Posture: localStore,
		Resolver: tetragon.ResolverFunc(func(_ context.Context, _, _, _ string) (*identity.Attestation, bool) {
			return &identity.Attestation{Principal: principal, Attester: identity.AttesterTetragon}, true
		}),
		OnTaint: onTaint,
	})

	key := posture.PrincipalKey(principal)
	badBprm := &tetragonpb.GetEventsResponse{
		NodeName: "node-1",
		ProcessKprobe: &tetragonpb.ProcessKprobe{
			Process:      &tetragonpb.Process{Binary: "/usr/bin/curl", Pod: &tetragonpb.Pod{Namespace: "demo", Name: "agent-1", UID: "u-1"}},
			FunctionName: "security_bprm_check",
			Args:         []tetragonpb.KprobeArgument{{LinuxBinprmArg: &tetragonpb.KprobeLinuxBinprm{Path: "/bin/sh"}}},
		},
	}

	// 1. Violation #1 taints controller store.
	consumer.HandleResponse(ctx, badBprm)
	if _, ok := ctrlStore.Check(principal, ""); !ok {
		t.Fatal("controller store not tainted after violation #1")
	}

	// 2. Operator clears taint on controller; WatchTaints must clear localStore too.
	if !ctrlStore.Clear(key) {
		t.Fatal("expected Clear to return true")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, tainted := localStore.Check(principal, ""); !tainted {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, tainted := localStore.Check(principal, ""); tainted {
		t.Fatal("localStore remained tainted after controller Clear")
	}

	// 3. Violation #2 inside the original TTL must re-taint controller store.
	consumer.HandleResponse(ctx, badBprm)
	if _, ok := ctrlStore.Check(principal, ""); !ok {
		t.Fatal("controller store was not re-tainted on violation #2 after operator Clear")
	}
}
