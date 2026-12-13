package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/babywyrm/nullfield/pkg/posture"
)

func TestPostureAdminListAndClearSlashKey(t *testing.T) {
	store := posture.NewStore()
	key := posture.PrincipalKey("spiffe://cluster.local/ns/agents/sa/runner")
	store.Taint(posture.Record{
		Key:       key,
		Principal: "spiffe://cluster.local/ns/agents/sa/runner",
		Reason:    "spawned /bin/sh",
		TaintedAt: time.Now(),
		ExpiresAt: time.Now().Add(5 * time.Minute),
	})

	mux := http.NewServeMux()
	registerPostureAdmin(mux, store)

	// GET /admin/posture lists the active taint.
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/posture", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /admin/posture status = %d", rec.Code)
	}
	var listed []posture.Record
	if err := json.NewDecoder(rec.Body).Decode(&listed); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(listed) != 1 || listed[0].Key != key {
		t.Fatalf("listed = %+v, want [%s]", listed, key)
	}

	// DELETE /admin/posture/principal:cluster.local/ns/agents/sa/runner clears it.
	del := httptest.NewRecorder()
	mux.ServeHTTP(del, httptest.NewRequest(http.MethodDelete, "/admin/posture/"+key, nil))
	if del.Code != http.StatusOK {
		t.Fatalf("DELETE /admin/posture/%s status = %d: %s", key, del.Code, del.Body.String())
	}
	if _, tainted := store.Check("spiffe://cluster.local/ns/agents/sa/runner", ""); tainted {
		t.Fatal("taint remained active after admin DELETE")
	}
}
