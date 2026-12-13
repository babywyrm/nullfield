package posture

import (
	"sync"
	"testing"
	"time"
)

func TestStoreTaintExpiryAndClear(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	s := NewStore()
	s.now = func() time.Time { return now }

	const spiffe = "spiffe://cluster.local/ns/agents/sa/runner"
	first := s.Taint(Record{
		Key:       PrincipalKey(spiffe),
		Principal: spiffe,
		RuleID:    "deny-shell",
		Reason:    "unexpected /bin/sh",
		ExpiresAt: now.Add(5 * time.Minute),
	})
	if !first {
		t.Fatal("first Taint should report newly tainted")
	}
	if s.Taint(Record{
		Key:       PrincipalKey(spiffe),
		Principal: spiffe,
		RuleID:    "deny-shell",
		Reason:    "unexpected /bin/sh again",
		ExpiresAt: now.Add(5 * time.Minute),
	}) {
		t.Fatal("duplicate Taint within window should return false so signals fire once")
	}

	rec, tainted := s.Check(spiffe, "")
	if !tainted || rec.RuleID != "deny-shell" {
		t.Fatalf("Check = (%+v, %v), want tainted deny-shell", rec, tainted)
	}
	// Sidecar topologies sometimes omit spiffe://; must still match.
	if _, tainted := s.Check("cluster.local/ns/agents/sa/runner", ""); !tainted {
		t.Fatal("Check without spiffe:// scheme missed taint")
	}

	now = now.Add(6 * time.Minute)
	if _, tainted := s.Check(spiffe, ""); tainted {
		t.Fatal("expired taint still matched")
	}
	// Re-tainting after expiry must report fresh again so a new incident signals.
	if !s.Taint(Record{Key: PrincipalKey(spiffe), Reason: "new shell", ExpiresAt: now.Add(time.Minute)}) {
		t.Fatal("Taint after expiry should report newly tainted")
	}
	if n := s.Sweep(); n != 0 {
		t.Fatalf("Sweep removed %d live records, want 0", n)
	}
	now = now.Add(2 * time.Minute)
	if n := s.Sweep(); n != 1 {
		t.Fatalf("Sweep removed %d expired records, want 1", n)
	}

	s.Taint(Record{
		Key:       RunKey("run-99"),
		RunID:     "run-99",
		Reason:    "read serviceaccount token",
		ExpiresAt: now.Add(10 * time.Minute),
	})
	if _, tainted := s.Check("", "run-99"); !tainted {
		t.Fatal("run taint did not match")
	}
	if !s.Clear(RunKey("run-99")) {
		t.Fatal("Clear returned false for live record")
	}
	if _, tainted := s.Check("", "run-99"); tainted {
		t.Fatal("cleared taint still matched")
	}
}

func TestStoreSubscribeReceivesSnapshotAndLiveUpdates(t *testing.T) {
	s := NewStore()
	s.Taint(Record{Key: RunKey("run-1"), Reason: "seed"})

	snap, ch, cancel := s.Subscribe()
	defer cancel()
	if len(snap) != 1 || snap[0].Key != "run:run-1" {
		t.Fatalf("snapshot = %+v, want [run:run-1]", snap)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.Taint(Record{Key: RunKey("run-2"), Reason: "live"})
		s.Clear(RunKey("run-1"))
	}()
	wg.Wait()

	u1 := <-ch
	u2 := <-ch
	if u1.Key != "run:run-2" || u1.Cleared {
		t.Fatalf("update 1 = %+v, want taint run:run-2", u1)
	}
	if u2.Key != "run:run-1" || !u2.Cleared {
		t.Fatalf("update 2 = %+v, want clear run:run-1", u2)
	}
}
