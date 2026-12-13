package posture

import (
	"context"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
)

func waitForCondition(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestPostureSyncInitialSnapshotLiveStreamAndClear(t *testing.T) {
	ctrlStore := NewStore()
	now := time.Now()
	// Pre-existing taint before Node B's ext_authz boots.
	ctrlStore.Taint(Record{
		Key:       PrincipalKey("spiffe://cluster.local/ns/agents/sa/already-bad"),
		Principal: "spiffe://cluster.local/ns/agents/sa/already-bad",
		RuleID:    "deny-shell",
		Reason:    "spawned /bin/sh before replica booted",
		TaintedAt: now,
		ExpiresAt: now.Add(5 * time.Minute),
	})

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer lis.Close()

	srv := grpc.NewServer()
	RegisterServer(srv, ctrlStore)
	go srv.Serve(lis)
	defer srv.Stop()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Node B ext_authz mirror.
	nodeBStore := NewStore()
	mirror, err := NewMirror(lis.Addr().String(), nodeBStore, ClientOptions{Insecure: true})
	if err != nil {
		t.Fatalf("NewMirror: %v", err)
	}
	go mirror.Run(ctx)

	readyCtx, readyCancel := context.WithTimeout(ctx, 3*time.Second)
	defer readyCancel()
	if err := mirror.WaitReady(readyCtx); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}

	// Pre-existing taint must already be present when WaitReady returns.
	if _, tainted := nodeBStore.Check("spiffe://cluster.local/ns/agents/sa/already-bad", ""); !tainted {
		t.Fatal("WaitReady returned before initial snapshot applied pre-existing taint")
	}

	// Node A Tetragon DaemonSet reports a fresh taint to controller.
	reporter, err := NewReporter(lis.Addr().String(), ClientOptions{Insecure: true})
	if err != nil {
		t.Fatalf("NewReporter: %v", err)
	}
	defer reporter.Close()

	fresh := Record{
		Key:       PrincipalKey("spiffe://cluster.local/ns/agents/sa/runner"),
		Principal: "spiffe://cluster.local/ns/agents/sa/runner",
		RunID:     "run-node-a",
		PodUID:    "uid-node-a",
		RuleID:    "deny-token-read",
		Reason:    "opened serviceaccount token",
		TaintedAt: time.Now(),
		ExpiresAt: time.Now().Add(5 * time.Minute),
	}
	if err := reporter.ReportTaint(ctx, fresh); err != nil {
		t.Fatalf("ReportTaint: %v", err)
	}

	waitForCondition(t, 2*time.Second, func() bool {
		_, ok := nodeBStore.Check("spiffe://cluster.local/ns/agents/sa/runner", "")
		return ok
	}, "live taint propagation from Node A -> controller -> Node B")

	// Operator clears taint via controller/reporter; Node B clears immediately.
	if err := reporter.ClearTaint(ctx, fresh.Key); err != nil {
		t.Fatalf("ClearTaint: %v", err)
	}
	waitForCondition(t, 2*time.Second, func() bool {
		_, ok := nodeBStore.Check("spiffe://cluster.local/ns/agents/sa/runner", "")
		return !ok
	}, "clear propagation to Node B")
}

func TestMirrorRetainsUnexpiredTaintsAcrossControllerDisconnectAndReconnects(t *testing.T) {
	ctrlStore1 := NewStore()
	lis1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := lis1.Addr().String()

	srv1 := grpc.NewServer()
	RegisterServer(srv1, ctrlStore1)
	go srv1.Serve(lis1)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	local := NewStore()
	mirror, err := NewMirror(addr, local, ClientOptions{
		Insecure:       true,
		InitialBackoff: 25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewMirror: %v", err)
	}
	go mirror.Run(ctx)

	readyCtx, readyCancel := context.WithTimeout(ctx, 2*time.Second)
	defer readyCancel()
	if err := mirror.WaitReady(readyCtx); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}

	ctrlStore1.Taint(Record{
		Key:       RunKey("run-compromised"),
		RunID:     "run-compromised",
		Reason:    "partition test",
		TaintedAt: time.Now(),
		ExpiresAt: time.Now().Add(5 * time.Minute),
	})
	waitForCondition(t, 2*time.Second, func() bool {
		_, ok := local.Check("", "run-compromised")
		return ok
	}, "initial taint before disconnect")

	// Simulate controller crash/partition.
	srv1.Stop()
	_ = lis1.Close()
	time.Sleep(80 * time.Millisecond)

	// Unexpired taint MUST remain enforced during controller outage.
	if _, ok := local.Check("", "run-compromised"); !ok {
		t.Fatal("local store dropped unexpired taint during controller outage")
	}

	// Bring replacement controller up on the same address with a new taint.
	ctrlStore2 := NewStore()
	ctrlStore2.Taint(Record{
		Key:       RunKey("run-after-reconnect"),
		RunID:     "run-after-reconnect",
		Reason:    "new controller taint",
		TaintedAt: time.Now(),
		ExpiresAt: time.Now().Add(5 * time.Minute),
	})
	lis2, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("re-listen %s: %v", addr, err)
	}
	defer lis2.Close()
	srv2 := grpc.NewServer()
	RegisterServer(srv2, ctrlStore2)
	go srv2.Serve(lis2)
	defer srv2.Stop()

	waitForCondition(t, 3*time.Second, func() bool {
		_, ok := local.Check("", "run-after-reconnect")
		return ok
	}, "new taint after reconnect")

	// Previous unexpired taint from before controller restart is still retained!
	if _, ok := local.Check("", "run-compromised"); !ok {
		t.Fatal("reconnect wiped previously cached unexpired taint")
	}
}
