package tetragonpb

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
)

func TestGetEventsRequestWireRoundTrip(t *testing.T) {
	inTree := false
	req := &GetEventsRequest{
		AllowList: []Filter{
			{
				Namespace:  []string{"camazotz", "nullfield-mesh-demo"},
				EventSet:   []EventType{EventTypeProcessExec, EventTypeProcessKprobe},
				Labels:     []string{"app=agent"},
				InInitTree: &inTree,
			},
		},
		DenyList: []Filter{
			{Namespace: []string{"kube-system", "istio-system"}},
		},
	}

	wire := MarshalGetEventsRequest(req)
	got, err := UnmarshalGetEventsRequest(wire)
	if err != nil {
		t.Fatalf("UnmarshalGetEventsRequest: %v", err)
	}
	if !reflect.DeepEqual(got, req) {
		t.Fatalf("got  %+v\nwant %+v", got, req)
	}
}

func TestGetEventsResponseWireRoundTripAndUnknownFields(t *testing.T) {
	pid := uint32(4242)
	uid := uint32(1000)
	inTree := false

	execResp := &GetEventsResponse{
		NodeName: "brainbox",
		ProcessExec: &ProcessExec{
			Process: &Process{
				ExecID:    "exec-1",
				PID:       &pid,
				UID:       &uid,
				CWD:       "/app",
				Binary:    "/bin/sh",
				Arguments: "-c id",
				Pod: &Pod{
					Namespace:    "camazotz",
					Name:         "brain-gateway-abc",
					UID:          "pod-uid-123",
					Container:    &Container{ID: "containerd://123", Name: "brain-gateway", MaybeExecProbe: false},
					PodLabels:    map[string]string{"app": "brain-gateway", "nullfield.io/run-id": "run-77"},
					Workload:     "brain-gateway",
					WorkloadKind: "Deployment",
				},
				InInitTree: &inTree,
			},
			Parent: &Process{Binary: "/usr/local/bin/python3"},
		},
	}

	raw := MarshalGetEventsResponse(execResp)
	// Append unknown fields of every supported wire type (varint, fixed32,
	// fixed64, bytes) to prove proto3 forward compatibility against newer
	// Tetragon daemons.
	raw = protowire.AppendTag(raw, 999, protowire.VarintType)
	raw = protowire.AppendVarint(raw, 12345)
	raw = protowire.AppendTag(raw, 1003, protowire.BytesType)
	raw = protowire.AppendString(raw, "cluster-name-ignored")
	raw = protowire.AppendTag(raw, 2000, protowire.Fixed64Type)
	raw = protowire.AppendFixed64(raw, 99)
	raw = protowire.AppendTag(raw, 2001, protowire.Fixed32Type)
	raw = protowire.AppendFixed32(raw, 7)

	gotExec, err := UnmarshalGetEventsResponse(raw)
	if err != nil {
		t.Fatalf("UnmarshalGetEventsResponse(exec): %v", err)
	}
	if !reflect.DeepEqual(gotExec, execResp) {
		t.Fatalf("got  %+v\nwant %+v", gotExec, execResp)
	}

	kprobeResp := &GetEventsResponse{
		NodeName: "brainbox",
		ProcessKprobe: &ProcessKprobe{
			Process:      &Process{Binary: "/usr/bin/curl", Pod: &Pod{Namespace: "agents", Name: "runner-1", UID: "u-1"}},
			FunctionName: "security_file_open",
			PolicyName:   "guard-secrets",
			Args: []KprobeArgument{
				{FileArg: &KprobeFile{Mount: "/var/run/secrets", Path: "/var/run/secrets/kubernetes.io/serviceaccount/token", Flags: "O_RDONLY"}},
				{IntArg: 0, HasIntArg: true},
				{SockArg: &KprobeSock{Family: "AF_INET", DAddr: "169.254.169.254", DPort: 80}},
				{SockaddrArg: &KprobeSockaddr{Family: "AF_INET", Addr: "10.0.0.1", Port: 443}},
				{LinuxBinprmArg: &KprobeLinuxBinprm{Path: "/bin/sh", Flags: "0"}},
			},
		},
		ProcessLSM: &ProcessKprobe{
			Process:      &Process{Binary: "/usr/bin/python3", Pod: &Pod{Namespace: "agents", Name: "runner-1", UID: "u-1"}},
			FunctionName: "bprm_check_security",
			Args:         []KprobeArgument{{LinuxBinprmArg: &KprobeLinuxBinprm{Path: "/bin/dash"}}},
		},
	}
	gotKprobe, err := UnmarshalGetEventsResponse(MarshalGetEventsResponse(kprobeResp))
	if err != nil {
		t.Fatalf("UnmarshalGetEventsResponse(kprobe): %v", err)
	}
	if !reflect.DeepEqual(gotKprobe, kprobeResp) {
		t.Fatalf("got  %+v\nwant %+v", gotKprobe, kprobeResp)
	}
}

func TestStreamEventsOverUnixSocket(t *testing.T) {
	// Darwin caps sockaddr_un.sun_path at 104 bytes, which t.TempDir() under
	// /var/folders/... exceeds for long test names.
	dir, err := os.MkdirTemp("/tmp", "nf-")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "t.sock")
	lis, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer lis.Close()

	var seenReq *GetEventsRequest
	srv := NewTestServer(func(req *GetEventsRequest, send func(*GetEventsResponse) error) error {
		seenReq = req
		if err := send(&GetEventsResponse{
			NodeName:    "node-1",
			ProcessExec: &ProcessExec{Process: &Process{Binary: "/bin/sh"}},
		}); err != nil {
			return err
		}
		return send(&GetEventsResponse{
			NodeName:      "node-1",
			ProcessKprobe: &ProcessKprobe{FunctionName: "tcp_connect"},
		})
	})
	go srv.Serve(lis)
	defer srv.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var got []*GetEventsResponse
	err = StreamEvents(ctx, "unix://"+sock, nil, &GetEventsRequest{
		DenyList: []Filter{{Namespace: []string{"kube-system"}}},
	}, func(ev *GetEventsResponse) error {
		got = append(got, ev)
		if len(got) == 2 {
			cancel()
		}
		return nil
	})
	if err != nil && ctx.Err() == nil {
		t.Fatalf("StreamEvents: %v", err)
	}
	if len(got) != 2 || got[0].ProcessExec.Process.Binary != "/bin/sh" || got[1].ProcessKprobe.FunctionName != "tcp_connect" {
		t.Fatalf("got events = %+v", got)
	}
	if seenReq == nil || len(seenReq.DenyList) != 1 || seenReq.DenyList[0].Namespace[0] != "kube-system" {
		t.Fatalf("server received request = %+v", seenReq)
	}
}
