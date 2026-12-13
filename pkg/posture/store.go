// Package posture tracks runtime host taints reported by kernel sensors such as
// Tetragon. Once a run or workload principal is tainted in enforce mode, gates
// refuse subsequent calls until the taint expires or an operator clears it.
package posture

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
)

const DefaultTTL = 15 * time.Minute

// RunKey keys a taint on a verified run ID (txn).
func RunKey(runID string) string {
	if runID == "" {
		return ""
	}
	return "run:" + runID
}

// PrincipalKey keys a taint on a SPIFFE workload principal. The optional
// spiffe:// scheme is normalized away so sidecar paths that omit the scheme and
// kernel/ambient paths that include it always address the same entry.
func PrincipalKey(principal string) string {
	p := strings.TrimPrefix(strings.TrimSpace(principal), "spiffe://")
	if p == "" {
		return ""
	}
	return "principal:" + p
}

// Record describes one active or cleared posture taint.
type Record struct {
	Key       string    `json:"key"`
	Principal string    `json:"principal,omitempty"`
	RunID     string    `json:"run_id,omitempty"`
	PodUID    string    `json:"pod_uid,omitempty"`
	RuleID    string    `json:"rule_id,omitempty"`
	Reason    string    `json:"reason"`
	TaintedAt time.Time `json:"tainted_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Cleared   bool      `json:"cleared,omitempty"`
}

// Store holds active taints in memory and fans updates out to WatchTaints
// subscribers.
type Store struct {
	mu      sync.RWMutex
	records map[string]Record
	subs    map[chan Record]struct{}
	now     func() time.Time
}

func NewStore() *Store {
	return &Store{
		records: map[string]Record{},
		subs:    map[chan Record]struct{}{},
		now:     time.Now,
	}
}

// Taint stores r and returns true when Key transitioned from untainted (absent
// or expired) to tainted, so callers signal once per taint window rather than
// once per violating syscall.
func (s *Store) Taint(r Record) bool {
	if r.Key == "" {
		return false
	}
	now := s.now()
	if r.TaintedAt.IsZero() {
		r.TaintedAt = now
	}
	if r.ExpiresAt.IsZero() {
		r.ExpiresAt = now.Add(DefaultTTL)
	}
	r.Cleared = false

	s.mu.Lock()
	existing, ok := s.records[r.Key]
	fresh := !ok || !existing.ExpiresAt.After(now)
	s.records[r.Key] = r
	subs := slices.Collect(maps.Keys(s.subs))
	s.mu.Unlock()

	for _, ch := range subs {
		select {
		case ch <- r:
		default:
		}
	}
	return fresh
}

// Check reports whether session (run ID) or subject (workload principal) is
// currently tainted.
func (s *Store) Check(subject, session string) (Record, bool) {
	now := s.now()
	s.mu.RLock()
	defer s.mu.RUnlock()

	if k := RunKey(session); k != "" {
		if r, ok := s.records[k]; ok && r.ExpiresAt.After(now) {
			return r, true
		}
	}
	if k := PrincipalKey(subject); k != "" {
		if r, ok := s.records[k]; ok && r.ExpiresAt.After(now) {
			return r, true
		}
	}
	return Record{}, false
}

// Clear removes a taint by key and notifies subscribers.
func (s *Store) Clear(key string) bool {
	s.mu.Lock()
	r, ok := s.records[key]
	if ok {
		delete(s.records, key)
	}
	subs := slices.Collect(maps.Keys(s.subs))
	s.mu.Unlock()

	if ok {
		r.Cleared = true
		for _, ch := range subs {
			select {
			case ch <- r:
			default:
			}
		}
	}
	return ok
}

// Active returns all unexpired taints ordered by Key.
func (s *Store) Active() []Record {
	now := s.now()
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]Record, 0, len(s.records))
	for _, r := range s.records {
		if r.ExpiresAt.After(now) {
			out = append(out, r)
		}
	}
	slices.SortFunc(out, func(a, b Record) int {
		return strings.Compare(a.Key, b.Key)
	})
	return out
}

// Sweep deletes expired taints and returns how many were removed.
func (s *Store) Sweep() int {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()

	removed := 0
	for k, r := range s.records {
		if !r.ExpiresAt.After(now) {
			delete(s.records, k)
			removed++
		}
	}
	return removed
}

// Subscribe atomically captures the active taint snapshot and registers a
// buffered channel for subsequent Taint and Clear updates.
func (s *Store) Subscribe() ([]Record, chan Record, func()) {
	ch := make(chan Record, 64)
	s.mu.Lock()
	now := s.now()
	snap := make([]Record, 0, len(s.records))
	for _, r := range s.records {
		if r.ExpiresAt.After(now) {
			snap = append(snap, r)
		}
	}
	s.subs[ch] = struct{}{}
	s.mu.Unlock()

	cancel := func() {
		s.mu.Lock()
		delete(s.subs, ch)
		s.mu.Unlock()
	}
	return snap, ch, cancel
}

// FormatReason formats a taint record for gate refusal messages.
func FormatReason(r Record) string {
	if r.Reason != "" {
		return fmt.Sprintf("host posture tainted: %s", r.Reason)
	}
	return "host posture tainted"
}
