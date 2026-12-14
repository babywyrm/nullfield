package tetragon

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1alpha1 "github.com/babywyrm/nullfield/api/v1alpha1"
	"github.com/babywyrm/nullfield/internal/tetragonpb"
	"github.com/babywyrm/nullfield/pkg/audit"
	"github.com/babywyrm/nullfield/pkg/gates"
	"github.com/babywyrm/nullfield/pkg/identity"
	"github.com/babywyrm/nullfield/pkg/kube"
	"github.com/babywyrm/nullfield/pkg/policy"
	"github.com/babywyrm/nullfield/pkg/posture"
)

type captureEmitter struct {
	mu     sync.Mutex
	events []audit.Event
}

func (c *captureEmitter) Emit(_ context.Context, e audit.Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, e)
}

func (c *captureEmitter) snapshot() []audit.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]audit.Event, len(c.events))
	copy(out, c.events)
	return out
}

func TestValidateAddrEnforcesSocketOrMTLSInvariant(t *testing.T) {
	if err := ValidateAddr("unix:///var/run/tetragon/tetragon.sock", nil); err != nil {
		t.Fatalf("unix:// rejected: %v", err)
	}
	if err := ValidateAddr("unix:/var/run/tetragon/tetragon.sock", nil); err != nil {
		t.Fatalf("unix: rejected: %v", err)
	}
	for _, bad := range []string{"", "127.0.0.1:54321", "tcp://10.0.0.2:54321", "tetragon.kube-system.svc:54321"} {
		if err := ValidateAddr(bad, nil); err == nil {
			t.Errorf("ValidateAddr(%q, nil) succeeded; unauthenticated TCP must be refused", bad)
		}
	}
}

func TestPodResolverCachesByPodUIDAndVerifiesUIDMatch(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "Bearer test-sa-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/api/v1/namespaces/camazotz/pods/brain-gateway-1" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"metadata": map[string]any{"uid": "uid-real"},
			"spec":     map[string]any{"serviceAccountName": "brain-gateway"},
		})
	}))
	defer srv.Close()

	client := &kube.Client{
		Base:  srv.URL,
		HTTP:  srv.Client(),
		Token: func() (string, error) { return "test-sa-token", nil },
	}
	res := NewPodResolver(client, "cluster.local")

	att1, ok := res.Resolve(context.Background(), "camazotz", "brain-gateway-1", "uid-real")
	if !ok {
		t.Fatal("expected first Resolve to succeed")
	}
	if att1.Principal != "spiffe://cluster.local/ns/camazotz/sa/brain-gateway" || att1.Attester != identity.AttesterTetragon {
		t.Fatalf("att1 = %+v", att1)
	}
	// Second lookup with same UID must hit cache without calling apiserver.
	att2, ok := res.Resolve(context.Background(), "camazotz", "brain-gateway-1", "uid-real")
	if !ok || att2.Principal != att1.Principal {
		t.Fatalf("att2 = %+v, ok=%v", att2, ok)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("apiserver hits = %d, want 1", got)
	}
	// Mismatched UID (pod name reused) must fail closed.
	if bad, ok := res.Resolve(context.Background(), "camazotz", "brain-gateway-1", "uid-stale"); ok {
		t.Fatalf("Resolve with mismatched UID succeeded: %+v", bad)
	}
}

func TestTranslateProtoAndNDJSONEvents(t *testing.T) {
	inTree := false
	uid := uint32(0)

	ev, ok := TranslateResponse(&tetragonpb.GetEventsResponse{
		ProcessExec: &tetragonpb.ProcessExec{
			Process: &tetragonpb.Process{
				UID:        &uid,
				CWD:        "/app",
				Binary:     "/bin/sh",
				Arguments:  "-c whoami",
				InInitTree: &inTree,
				Pod: &tetragonpb.Pod{
					Namespace: "camazotz",
					Name:      "brain-gateway-1",
					UID:       "uid-1",
					Container: &tetragonpb.Container{Name: "brain-gateway"},
					PodLabels: map[string]string{"nullfield.io/run-id": "run-abc"},
					Workload:  "brain-gateway",
				},
			},
			Parent: &tetragonpb.Process{Binary: "/usr/local/bin/python3"},
		},
	})
	if !ok {
		t.Fatal("TranslateResponse(exec) skipped pod event")
	}
	if ev.Request.Transport != policy.TransportSubprocess || ev.Request.Operation != "execve" || ev.Request.Target != "/bin/sh" {
		t.Fatalf("exec request = %+v", ev.Request)
	}
	if ev.RunID != "run-abc" || ev.Request.Arguments["in_init_tree"] != false || ev.Request.Arguments["parent_binary"] != "/usr/local/bin/python3" {
		t.Fatalf("exec metadata = %+v, args=%+v", ev, ev.Request.Arguments)
	}

	// Exec probe must be ignored so K8s health checks never taint workloads.
	if _, ok := TranslateResponse(&tetragonpb.GetEventsResponse{
		ProcessExec: &tetragonpb.ProcessExec{
			Process: &tetragonpb.Process{
				Binary: "/bin/grpc_health_probe",
				Pod: &tetragonpb.Pod{
					Namespace: "camazotz",
					Name:      "p1",
					UID:       "u1",
					Container: &tetragonpb.Container{Name: "app", MaybeExecProbe: true},
				},
			},
		},
	}); ok {
		t.Fatal("exec probe event should be skipped")
	}

	// NDJSON parsing for file open and tcp_connect.
	ndjson := strings.Join([]string{
		`{"process_kprobe":{"process":{"binary":"/usr/bin/cat","pod":{"namespace":"agents","name":"r-1","uid":"u-1","pod_labels":{"nullfield.io/run-id":"run-2"}}},"function_name":"security_file_open","args":[{"file_arg":{"path":"/var/run/secrets/kubernetes.io/serviceaccount/token","flags":"O_RDONLY"}}]}}`,
		`{"process_kprobe":{"process":{"binary":"/usr/bin/curl","pod":{"namespace":"agents","name":"r-1","uid":"u-1"}},"function_name":"tcp_connect","args":[{"sock_arg":{"family":"AF_INET","daddr":"169.254.169.254","dport":80}}]}}`,
	}, "\n")

	decoded, err := DecodeNDJSON(strings.NewReader(ndjson))
	if err != nil {
		t.Fatalf("DecodeNDJSON: %v", err)
	}
	if len(decoded) != 2 {
		t.Fatalf("decoded %d events, want 2", len(decoded))
	}
	if decoded[0].Request.Transport != policy.TransportInProcessSDK ||
		decoded[0].Request.Operation != "file.open" ||
		decoded[0].Request.Target != "/var/run/secrets/kubernetes.io/serviceaccount/token" {
		t.Fatalf("file_open = %+v", decoded[0].Request)
	}
	if decoded[1].Request.Transport != policy.TransportWireAPI ||
		decoded[1].Request.Operation != "tcp.connect" ||
		decoded[1].Request.Target != "169.254.169.254:80" {
		t.Fatalf("tcp_connect = %+v", decoded[1].Request)
	}
}

func TestConsumerObserveCounterfactualAndEnforceTaintOverStream(t *testing.T) {
	rules := []v1alpha1.Rule{
		{
			ID:            "deny-shell",
			Action:        v1alpha1.ActionDeny,
			CELExpression: `request.transport == "D" && request.target in ["/bin/sh", "/bin/bash"]`,
			Reason:        "shells forbidden in workload container",
		},
		{
			ID:     "allow-rest",
			Action: v1alpha1.ActionAllow,
		},
	}
	eng := policy.NewRuleEngine(rules)
	staticSA := ResolverFunc(func(_ context.Context, ns, _, _ string) (*identity.Attestation, bool) {
		return (identity.TetragonAttester{}).Attest("spiffe://cluster.local/ns/" + ns + "/sa/runner")
	})

	shellEvent := &tetragonpb.GetEventsResponse{
		ProcessExec: &tetragonpb.ProcessExec{
			Process: &tetragonpb.Process{
				Binary: "/bin/sh",
				Pod: &tetragonpb.Pod{
					Namespace: "agents",
					Name:      "runner-pod",
					UID:       "pod-uid-9",
					PodLabels: map[string]string{"nullfield.io/run-id": "run-42"},
				},
			},
		},
	}

	// 1. Observe mode: records counterfactual DENY, does NOT taint store.
	obsStore := posture.NewStore()
	obsAudit := &captureEmitter{}
	obsConsumer := NewConsumer(Config{
		Mode:     ModeObserve,
		Engine:   eng,
		Posture:  obsStore,
		Resolver: staticSA,
		Audit:    obsAudit,
	})
	obsConsumer.HandleResponse(context.Background(), shellEvent)

	if _, tainted := obsStore.Check("spiffe://cluster.local/ns/agents/sa/runner", "run-42"); tainted {
		t.Fatal("observe mode tainted posture store")
	}
	obsEvents := obsAudit.snapshot()
	if len(obsEvents) != 1 || obsEvents[0].Counterfactual != "DENY" || obsEvents[0].Attester != identity.AttesterTetragon {
		t.Fatalf("observe events = %+v", obsEvents)
	}

	// 2. Enforce mode over real unix:// gRPC stream: taints store, emits
	// host.tainted once across duplicate events, and gates.Admit immediately refuses.
	dir, err := os.MkdirTemp("/tmp", "nf-")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "t.sock")
	lis, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer lis.Close()

	srv := tetragonpb.NewTestServer(func(_ *tetragonpb.GetEventsRequest, send func(*tetragonpb.GetEventsResponse) error) error {
		_ = send(shellEvent)
		return send(shellEvent) // duplicate within window
	})
	go srv.Serve(lis)
	defer srv.Stop()

	enfStore := posture.NewStore()
	enfAudit := &captureEmitter{}
	var reported []posture.Record
	var repMu sync.Mutex

	enfConsumer := NewConsumer(Config{
		Mode:     ModeEnforce,
		Engine:   eng,
		Posture:  enfStore,
		Resolver: staticSA,
		Audit:    enfAudit,
		OnTaint: func(_ context.Context, r posture.Record) {
			repMu.Lock()
			reported = append(reported, r)
			repMu.Unlock()
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := enfConsumer.RunOnce(ctx, "unix://"+sock, nil); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	// Follow-on mesh call through Gates.Admit must fail closed with GatePosture.
	g := gates.Gates{Posture: enfStore}
	refusal := g.Admit(gates.Call{Subject: "spiffe://cluster.local/ns/agents/sa/runner", Tool: "github.create_issue"})
	if refusal == nil || refusal.Gate != gates.GatePosture || refusal.ReasonClass != gates.ReasonHostTainted {
		t.Fatalf("Gates.Admit after taint = %+v, want posture/host_tainted", refusal)
	}

	hostTaints := 0
	for _, ev := range enfAudit.snapshot() {
		if ev.Type == audit.EventHostTainted {
			hostTaints++
		}
	}
	if hostTaints != 1 {
		t.Fatalf("host.tainted events = %d, want 1 (deduplicated across taint window)", hostTaints)
	}
	repMu.Lock()
	defer repMu.Unlock()
	if len(reported) != 2 { // run:run-42 and principal:cluster.local/ns/agents/sa/runner
		t.Fatalf("reported taints = %+v, want 2 keys (run + principal)", reported)
	}
}

func TestDecodeLinuxBinprmAndProcessLSM(t *testing.T) {
	ndjson := strings.Join([]string{
		`{"node_name":"node-1","process_kprobe":{"process":{"exec_id":"e1","binary":"/usr/bin/python3","pod":{"namespace":"agents","name":"worker-1","uid":"u-1"}},"function_name":"security_bprm_check","args":[{"linux_binprm_arg":{"path":"/bin/sh"}}]}}`,
		`{"node_name":"node-1","process_lsm":{"process":{"exec_id":"e2","binary":"/usr/bin/python3","pod":{"namespace":"agents","name":"worker-1","uid":"u-1"}},"function_name":"file_open","args":[{"file_arg":{"mount":"","path":"/var/lib/teleport/bot/id"}}]}}`,
	}, "\n")
	evs, err := DecodeNDJSON(strings.NewReader(ndjson))
	if err != nil {
		t.Fatalf("DecodeNDJSON: %v", err)
	}
	if len(evs) != 2 {
		t.Fatalf("events = %d, want 2", len(evs))
	}
	if evs[0].Request.Transport != "D" || evs[0].Request.Operation != "execve" || evs[0].Request.Target != "/bin/sh" {
		t.Fatalf("bprm event = %+v, want D/execve//bin/sh", evs[0].Request)
	}
	if evs[1].Request.Transport != "C" || evs[1].Request.Operation != "file.open" || evs[1].Request.Target != "/var/lib/teleport/bot/id" {
		t.Fatalf("lsm event = %+v, want C/file.open//var/lib/teleport/bot/id", evs[1].Request)
	}
}

func TestSkipsRuncMemfdInitButKeepsWorkloadMemfdExecAndPodLabels(t *testing.T) {
	ndjson := strings.Join([]string{
		// 1. OCI runtime CVE-2019-5736 memfd trampoline (parent=/usr/bin/runc, binary=/proc/self/fd/6, args=init) -> skipped.
		`{"node_name":"node-1","process_exec":{"process":{"exec_id":"r1","binary":"/proc/self/fd/6","arguments":"init","pod":{"namespace":"agents","name":"worker-1","uid":"u-1","pod_labels":{"app":"worker"}}},"parent":{"binary":"/var/lib/rancher/k3s/bin/runc"}}}`,
		// 2. Fileless memfd exec spawned by python3 inside the container -> MUST NOT be skipped.
		`{"node_name":"node-1","process_exec":{"process":{"exec_id":"r2","binary":"/proc/self/fd/6","arguments":"init","pod":{"namespace":"agents","name":"worker-1","uid":"u-1","pod_labels":{"app":"worker"}}},"parent":{"binary":"/usr/bin/python3"}}}`,
	}, "\n")
	evs, err := DecodeNDJSON(strings.NewReader(ndjson))
	if err != nil {
		t.Fatalf("DecodeNDJSON: %v", err)
	}
	if len(evs) != 1 {
		t.Fatalf("events = %d, want 1 (runc init filtered, python3 memfd kept)", len(evs))
	}
	labels, ok := evs[0].Request.Arguments["pod_labels"].(map[string]any)
	if !ok || labels["app"] != "worker" {
		t.Fatalf("pod_labels = %#v, want map[app:worker]", evs[0].Request.Arguments["pod_labels"])
	}
}
