// Package tetragon adapts Cilium Tetragon's kernel event stream onto
// nullfield's policy engine and posture taint store.
package tetragon

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"path"
	"strconv"
	"strings"

	"github.com/babywyrm/nullfield/internal/tetragonpb"
	"github.com/babywyrm/nullfield/pkg/policy"
)

// RunIDLabel links a pod-per-run workload's kernel events to the same run ID
// its Txn-Token carries over HTTP.
const RunIDLabel = "nullfield.io/run-id"

// TranslatedEvent is one pod-scoped Tetragon event normalized for policy.Engine.
type TranslatedEvent struct {
	Request   policy.Request
	Namespace string
	PodName   string
	PodUID    string
	RunID     string
	NodeName  string
}

// TranslateResponse normalizes one GetEventsResponse. Host-namespace processes
// (no Pod) and Kubernetes liveness/readiness exec probes return false.
func TranslateResponse(resp *tetragonpb.GetEventsResponse) (*TranslatedEvent, bool) {
	if resp == nil {
		return nil, false
	}
	switch {
	case resp.ProcessExec != nil:
		return translateExec(resp.NodeName, resp.ProcessExec)
	case resp.ProcessKprobe != nil:
		return translateKprobe(resp.NodeName, resp.ProcessKprobe)
	case resp.ProcessLSM != nil:
		return translateKprobe(resp.NodeName, resp.ProcessLSM)
	default:
		return nil, false
	}
}

func translateExec(node string, pe *tetragonpb.ProcessExec) (*TranslatedEvent, bool) {
	proc := pe.Process
	pod, ok := validPod(proc)
	if !ok || isRuntimeInit(proc, pe.Parent) {
		return nil, false
	}
	args := baseArgs(proc, pod, pe.Parent)
	args["argv"] = proc.Arguments
	if proc.CWD != "" {
		args["cwd"] = proc.CWD
	}

	return &TranslatedEvent{
		Request: policy.Request{
			Transport: policy.TransportSubprocess,
			Operation: "execve",
			Target:    proc.Binary,
			Arguments: args,
		},
		Namespace: pod.Namespace,
		PodName:   pod.Name,
		PodUID:    pod.UID,
		RunID:     pod.PodLabels[RunIDLabel],
		NodeName:  node,
	}, true
}

func translateKprobe(node string, kp *tetragonpb.ProcessKprobe) (*TranslatedEvent, bool) {
	proc := kp.Process
	pod, ok := validPod(proc)
	if !ok {
		return nil, false
	}
	args := baseArgs(proc, pod, kp.Parent)
	if proc.Binary != "" {
		args["binary"] = proc.Binary
	}
	if kp.PolicyName != "" {
		args["tracing_policy"] = kp.PolicyName
	}

	transport := policy.TransportInProcessSDK
	operation := kp.FunctionName
	target := proc.Binary

	for _, a := range kp.Args {
		switch {
		case a.LinuxBinprmArg != nil && a.LinuxBinprmArg.Path != "":
			transport = policy.TransportSubprocess
			operation = "execve"
			target = joinMountPath("", a.LinuxBinprmArg.Path)
			if a.LinuxBinprmArg.Flags != "" {
				args["flags"] = a.LinuxBinprmArg.Flags
			}
		case a.FileArg != nil:
			transport = policy.TransportInProcessSDK
			operation = "file.open"
			target = joinMountPath(a.FileArg.Mount, a.FileArg.Path)
			if a.FileArg.Flags != "" {
				args["flags"] = a.FileArg.Flags
			}
		case a.PathArg != nil:
			transport = policy.TransportInProcessSDK
			operation = "file.open"
			target = joinMountPath(a.PathArg.Mount, a.PathArg.Path)
			if a.PathArg.Flags != "" {
				args["flags"] = a.PathArg.Flags
			}
		case a.SockArg != nil && a.SockArg.DAddr != "":
			transport = policy.TransportWireAPI
			operation = "tcp.connect"
			target = formatAddrPort(a.SockArg.DAddr, a.SockArg.DPort)
			if a.SockArg.Family != "" {
				args["family"] = a.SockArg.Family
			}
		case a.SockaddrArg != nil && a.SockaddrArg.Addr != "":
			transport = policy.TransportWireAPI
			operation = "tcp.connect"
			target = formatAddrPort(a.SockaddrArg.Addr, a.SockaddrArg.Port)
			if a.SockaddrArg.Family != "" {
				args["family"] = a.SockaddrArg.Family
			}
		}
	}

	return &TranslatedEvent{
		Request: policy.Request{
			Transport: transport,
			Operation: operation,
			Target:    target,
			Arguments: args,
		},
		Namespace: pod.Namespace,
		PodName:   pod.Name,
		PodUID:    pod.UID,
		RunID:     pod.PodLabels[RunIDLabel],
		NodeName:  node,
	}, true
}

func validPod(proc *tetragonpb.Process) (*tetragonpb.Pod, bool) {
	if proc == nil || proc.Pod == nil || proc.Pod.Namespace == "" || proc.Pod.Name == "" {
		return nil, false
	}
	if proc.Pod.Container != nil && proc.Pod.Container.MaybeExecProbe {
		return nil, false
	}
	return proc.Pod, true
}

// isRuntimeInit identifies runc/crun's CVE-2019-5736 memfd self-clone
// (/proc/self/fd/<n> "init") executed after joining a container cgroup and
// before execve of the container process. Workload-spawned memfd execs have a
// non-runtime parent and are intentionally preserved.
func isRuntimeInit(proc, parent *tetragonpb.Process) bool {
	if proc == nil || parent == nil {
		return false
	}
	if !strings.HasPrefix(proc.Binary, "/proc/self/fd/") || proc.Arguments != "init" {
		return false
	}
	switch path.Base(parent.Binary) {
	case "runc", "crun":
		return true
	default:
		return false
	}
}

func baseArgs(proc *tetragonpb.Process, pod *tetragonpb.Pod, parent *tetragonpb.Process) map[string]any {
	podLabels := make(map[string]any, len(pod.PodLabels))
	for k, v := range pod.PodLabels {
		podLabels[k] = v
	}
	args := map[string]any{
		"namespace":  pod.Namespace,
		"pod_name":   pod.Name,
		"pod_labels": podLabels,
	}
	if pod.UID != "" {
		args["pod_uid"] = pod.UID
	}
	if pod.Workload != "" {
		args["workload"] = pod.Workload
	}
	if pod.Container != nil && pod.Container.Name != "" {
		args["container"] = pod.Container.Name
	}
	if proc.UID != nil {
		args["uid"] = int64(*proc.UID)
	}
	if proc.InInitTree != nil {
		args["in_init_tree"] = *proc.InInitTree
	}
	if parent != nil && parent.Binary != "" {
		args["parent_binary"] = parent.Binary
	}
	return args
}

func joinMountPath(mount, p string) string {
	if mount == "" || strings.HasPrefix(p, mount) {
		if strings.HasPrefix(p, "/") {
			return path.Clean(p)
		}
		return p
	}
	return path.Join(mount, p)
}

func formatAddrPort(addr string, port uint32) string {
	if port == 0 {
		return addr
	}
	return net.JoinHostPort(addr, strconv.FormatUint(uint64(port), 10))
}

// --- NDJSON support (tetra getevents -o json / tetragon.log) ---

type jsonLine struct {
	NodeName      string            `json:"node_name"`
	ProcessExec   *jsonProcessExec  `json:"process_exec"`
	ProcessKprobe *jsonProcessProbe `json:"process_kprobe"`
	ProcessLSM    *jsonProcessProbe `json:"process_lsm"`
}

type jsonProcessExec struct {
	Process *jsonProcess `json:"process"`
	Parent  *jsonProcess `json:"parent"`
}

type jsonProcessProbe struct {
	Process      *jsonProcess  `json:"process"`
	Parent       *jsonProcess  `json:"parent"`
	FunctionName string        `json:"function_name"`
	PolicyName   string        `json:"policy_name"`
	Args         []jsonProbeArg `json:"args"`
}

type jsonProcess struct {
	ExecID     string   `json:"exec_id"`
	PID        *uint32  `json:"pid"`
	UID        *uint32  `json:"uid"`
	CWD        string   `json:"cwd"`
	Binary     string   `json:"binary"`
	Arguments  string   `json:"arguments"`
	Pod        *jsonPod `json:"pod"`
	InInitTree *bool    `json:"in_init_tree"`
}

type jsonPod struct {
	Namespace    string            `json:"namespace"`
	Name         string            `json:"name"`
	UID          string            `json:"uid"`
	Workload     string            `json:"workload"`
	WorkloadKind string            `json:"workload_kind"`
	PodLabels    map[string]string `json:"pod_labels"`
	Container    *struct {
		ID             string `json:"id"`
		Name           string `json:"name"`
		MaybeExecProbe bool   `json:"maybe_exec_probe"`
	} `json:"container"`
}

type jsonProbeArg struct {
	StringArg string `json:"string_arg"`
	IntArg    *int32 `json:"int_arg"`
	Label     string `json:"label"`
	FileArg   *struct {
		Mount string `json:"mount"`
		Path  string `json:"path"`
		Flags string `json:"flags"`
	} `json:"file_arg"`
	PathArg *struct {
		Mount string `json:"mount"`
		Path  string `json:"path"`
		Flags string `json:"flags"`
	} `json:"path_arg"`
	SockArg *struct {
		Family   string `json:"family"`
		Type     string `json:"type"`
		Protocol string `json:"protocol"`
		SAddr    string `json:"saddr"`
		DAddr    string `json:"daddr"`
		SPort    uint32 `json:"sport"`
		DPort    uint32 `json:"dport"`
	} `json:"sock_arg"`
	SockaddrArg *struct {
		Family string `json:"family"`
		Addr   string `json:"addr"`
		Port   uint32 `json:"port"`
	} `json:"sockaddr_arg"`
	LinuxBinprmArg *struct {
		Path  string `json:"path"`
		Flags string `json:"flags"`
	} `json:"linux_binprm_arg"`
	LinuxBinprm *struct {
		Path  string `json:"path"`
		Flags string `json:"flags"`
	} `json:"linux_binprm"`
}

// DecodeNDJSON reads newline-delimited Tetragon JSON events and returns all
// pod-scoped TranslatedEvents.
func DecodeNDJSON(r io.Reader) ([]*TranslatedEvent, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
	var out []*TranslatedEvent
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var jl jsonLine
		if err := json.Unmarshal([]byte(line), &jl); err != nil {
			return nil, fmt.Errorf("tetragon ndjson line %d: %w", lineNo, err)
		}
		if ev, ok := TranslateResponse(jl.toProto()); ok {
			out = append(out, ev)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (jl jsonLine) toProto() *tetragonpb.GetEventsResponse {
	resp := &tetragonpb.GetEventsResponse{NodeName: jl.NodeName}
	if jl.ProcessExec != nil {
		resp.ProcessExec = &tetragonpb.ProcessExec{
			Process: toProtoProcess(jl.ProcessExec.Process),
			Parent:  toProtoProcess(jl.ProcessExec.Parent),
		}
	}
	if jl.ProcessKprobe != nil {
		resp.ProcessKprobe = toProtoProbe(jl.ProcessKprobe)
	}
	if jl.ProcessLSM != nil {
		resp.ProcessLSM = toProtoProbe(jl.ProcessLSM)
	}
	return resp
}

func toProtoProbe(jp *jsonProcessProbe) *tetragonpb.ProcessKprobe {
	args := make([]tetragonpb.KprobeArgument, 0, len(jp.Args))
	for _, a := range jp.Args {
		pa := tetragonpb.KprobeArgument{StringArg: a.StringArg, Label: a.Label}
		if a.IntArg != nil {
			pa.IntArg = *a.IntArg
			pa.HasIntArg = true
		}
		if a.FileArg != nil {
			pa.FileArg = &tetragonpb.KprobeFile{Mount: a.FileArg.Mount, Path: a.FileArg.Path, Flags: a.FileArg.Flags}
		}
		if a.PathArg != nil {
			pa.PathArg = &tetragonpb.KprobePath{Mount: a.PathArg.Mount, Path: a.PathArg.Path, Flags: a.PathArg.Flags}
		}
		if a.SockArg != nil {
			pa.SockArg = &tetragonpb.KprobeSock{
				Family: a.SockArg.Family, Type: a.SockArg.Type, Protocol: a.SockArg.Protocol,
				SAddr: a.SockArg.SAddr, DAddr: a.SockArg.DAddr, SPort: a.SockArg.SPort, DPort: a.SockArg.DPort,
			}
		}
		if a.SockaddrArg != nil {
			pa.SockaddrArg = &tetragonpb.KprobeSockaddr{
				Family: a.SockaddrArg.Family, Addr: a.SockaddrArg.Addr, Port: a.SockaddrArg.Port,
			}
		}
		if a.LinuxBinprmArg != nil {
			pa.LinuxBinprmArg = &tetragonpb.KprobeLinuxBinprm{Path: a.LinuxBinprmArg.Path, Flags: a.LinuxBinprmArg.Flags}
		} else if a.LinuxBinprm != nil {
			pa.LinuxBinprmArg = &tetragonpb.KprobeLinuxBinprm{Path: a.LinuxBinprm.Path, Flags: a.LinuxBinprm.Flags}
		}
		args = append(args, pa)
	}
	return &tetragonpb.ProcessKprobe{
		Process:      toProtoProcess(jp.Process),
		Parent:       toProtoProcess(jp.Parent),
		FunctionName: jp.FunctionName,
		PolicyName:   jp.PolicyName,
		Args:         args,
	}
}

func toProtoProcess(p *jsonProcess) *tetragonpb.Process {
	if p == nil {
		return nil
	}
	out := &tetragonpb.Process{
		ExecID:     p.ExecID,
		PID:        p.PID,
		UID:        p.UID,
		CWD:        p.CWD,
		Binary:     p.Binary,
		Arguments:  p.Arguments,
		InInitTree: p.InInitTree,
	}
	if p.Pod != nil {
		pod := &tetragonpb.Pod{
			Namespace:    p.Pod.Namespace,
			Name:         p.Pod.Name,
			UID:          p.Pod.UID,
			Workload:     p.Pod.Workload,
			WorkloadKind: p.Pod.WorkloadKind,
			PodLabels:    p.Pod.PodLabels,
		}
		if p.Pod.Container != nil {
			pod.Container = &tetragonpb.Container{
				ID:             p.Pod.Container.ID,
				Name:           p.Pod.Container.Name,
				MaybeExecProbe: p.Pod.Container.MaybeExecProbe,
			}
		}
		out.Pod = pod
	}
	return out
}
