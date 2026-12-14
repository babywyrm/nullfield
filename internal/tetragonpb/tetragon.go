// Package tetragonpb encodes and decodes the subset of Cilium Tetragon's
// FineGuidanceSensors/GetEvents protobuf wire protocol that nullfield consumes.
//
// Using encoding/protowire avoids importing github.com/cilium/tetragon/api,
// which carries monorepo replace directives and pins a newer Go toolchain, and
// avoids requiring an external protoc binary to build nullfield.
package tetragonpb

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
	"google.golang.org/protobuf/encoding/protowire"
)

const GetEventsMethod = "/tetragon.FineGuidanceSensors/GetEvents"

type EventType int32

const (
	EventTypeUndef         EventType = 0
	EventTypeProcessExec   EventType = 1
	EventTypeProcessExit   EventType = 5
	EventTypeProcessKprobe EventType = 9
	EventTypeProcessLSM    EventType = 28
)

type Filter struct {
	BinaryRegex []string
	Namespace   []string
	EventSet    []EventType
	Labels      []string
	InInitTree  *bool
}

type GetEventsRequest struct {
	AllowList []Filter
	DenyList  []Filter
}

type GetEventsResponse struct {
	ProcessExec   *ProcessExec
	ProcessKprobe *ProcessKprobe
	ProcessLSM    *ProcessKprobe
	NodeName      string
}

type ProcessExec struct {
	Process *Process
	Parent  *Process
}

type ProcessKprobe struct {
	Process      *Process
	Parent       *Process
	FunctionName string
	Args         []KprobeArgument
	PolicyName   string
}

type Process struct {
	ExecID     string
	PID        *uint32
	UID        *uint32
	CWD        string
	Binary     string
	Arguments  string
	Pod        *Pod
	InInitTree *bool
}

type Pod struct {
	Namespace    string
	Name         string
	UID          string
	Container    *Container
	PodLabels    map[string]string
	Workload     string
	WorkloadKind string
}

type Container struct {
	ID             string
	Name           string
	MaybeExecProbe bool
}

type KprobeArgument struct {
	StringArg      string
	IntArg         int32
	HasIntArg      bool
	PathArg        *KprobePath
	FileArg        *KprobeFile
	SockArg        *KprobeSock
	LinuxBinprmArg *KprobeLinuxBinprm
	SockaddrArg    *KprobeSockaddr
	Label          string
}

type KprobeLinuxBinprm struct {
	Path  string
	Flags string
}

type KprobePath struct {
	Mount string
	Path  string
	Flags string
}

type KprobeFile struct {
	Mount string
	Path  string
	Flags string
}

type KprobeSock struct {
	Family   string
	Type     string
	Protocol string
	SAddr    string
	DAddr    string
	SPort    uint32
	DPort    uint32
}

type KprobeSockaddr struct {
	Family string
	Addr   string
	Port   uint32
}

// --- Wire marshaling ---

func MarshalGetEventsRequest(req *GetEventsRequest) []byte {
	if req == nil {
		return nil
	}
	var b []byte
	for _, f := range req.AllowList {
		b = appendBytesField(b, 1, marshalFilter(f))
	}
	for _, f := range req.DenyList {
		b = appendBytesField(b, 2, marshalFilter(f))
	}
	return b
}

func marshalFilter(f Filter) []byte {
	var b []byte
	for _, s := range f.BinaryRegex {
		b = appendStringField(b, 1, s)
	}
	for _, s := range f.Namespace {
		b = appendStringField(b, 2, s)
	}
	if len(f.EventSet) > 0 {
		var packed []byte
		for _, ev := range f.EventSet {
			packed = protowire.AppendVarint(packed, uint64(ev))
		}
		b = appendBytesField(b, 6, packed)
	}
	for _, s := range f.Labels {
		b = appendStringField(b, 9, s)
	}
	if f.InInitTree != nil {
		b = appendBoolValueField(b, 16, *f.InInitTree)
	}
	return b
}

func UnmarshalGetEventsRequest(b []byte) (*GetEventsRequest, error) {
	out := &GetEventsRequest{}
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			f, err := unmarshalFilter(raw)
			if err != nil {
				return nil, err
			}
			out.AllowList = append(out.AllowList, f)
		case num == 2 && typ == protowire.BytesType:
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			f, err := unmarshalFilter(raw)
			if err != nil {
				return nil, err
			}
			out.DenyList = append(out.DenyList, f)
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return out, nil
}

func unmarshalFilter(b []byte) (Filter, error) {
	var f Filter
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return f, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return f, protowire.ParseError(m)
			}
			b = b[m:]
			f.BinaryRegex = append(f.BinaryRegex, s)
		case num == 2 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return f, protowire.ParseError(m)
			}
			b = b[m:]
			f.Namespace = append(f.Namespace, s)
		case num == 6 && typ == protowire.BytesType:
			packed, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return f, protowire.ParseError(m)
			}
			b = b[m:]
			for len(packed) > 0 {
				v, k := protowire.ConsumeVarint(packed)
				if k < 0 {
					return f, protowire.ParseError(k)
				}
				packed = packed[k:]
				f.EventSet = append(f.EventSet, EventType(v))
			}
		case num == 6 && typ == protowire.VarintType:
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return f, protowire.ParseError(m)
			}
			b = b[m:]
			f.EventSet = append(f.EventSet, EventType(v))
		case num == 9 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return f, protowire.ParseError(m)
			}
			b = b[m:]
			f.Labels = append(f.Labels, s)
		case num == 16 && typ == protowire.BytesType:
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return f, protowire.ParseError(m)
			}
			b = b[m:]
			val, err := unmarshalBoolValue(raw)
			if err != nil {
				return f, err
			}
			f.InInitTree = &val
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return f, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return f, nil
}

func MarshalGetEventsResponse(resp *GetEventsResponse) []byte {
	if resp == nil {
		return nil
	}
	var b []byte
	if resp.ProcessExec != nil {
		b = appendBytesField(b, 1, marshalProcessExec(resp.ProcessExec))
	}
	if resp.ProcessKprobe != nil {
		b = appendBytesField(b, 9, marshalProcessKprobe(resp.ProcessKprobe))
	}
	if resp.ProcessLSM != nil {
		b = appendBytesField(b, 28, marshalProcessKprobe(resp.ProcessLSM))
	}
	if resp.NodeName != "" {
		b = appendStringField(b, 1000, resp.NodeName)
	}
	return b
}

func marshalProcessExec(e *ProcessExec) []byte {
	var b []byte
	if e.Process != nil {
		b = appendBytesField(b, 1, marshalProcess(e.Process))
	}
	if e.Parent != nil {
		b = appendBytesField(b, 2, marshalProcess(e.Parent))
	}
	return b
}

func marshalProcessKprobe(k *ProcessKprobe) []byte {
	var b []byte
	if k.Process != nil {
		b = appendBytesField(b, 1, marshalProcess(k.Process))
	}
	if k.Parent != nil {
		b = appendBytesField(b, 2, marshalProcess(k.Parent))
	}
	if k.FunctionName != "" {
		b = appendStringField(b, 3, k.FunctionName)
	}
	for _, a := range k.Args {
		b = appendBytesField(b, 4, marshalKprobeArg(a))
	}
	if k.PolicyName != "" {
		b = appendStringField(b, 8, k.PolicyName)
	}
	return b
}

func marshalProcess(p *Process) []byte {
	var b []byte
	if p.ExecID != "" {
		b = appendStringField(b, 1, p.ExecID)
	}
	if p.PID != nil {
		b = appendUInt32ValueField(b, 2, *p.PID)
	}
	if p.UID != nil {
		b = appendUInt32ValueField(b, 3, *p.UID)
	}
	if p.CWD != "" {
		b = appendStringField(b, 4, p.CWD)
	}
	if p.Binary != "" {
		b = appendStringField(b, 5, p.Binary)
	}
	if p.Arguments != "" {
		b = appendStringField(b, 6, p.Arguments)
	}
	if p.Pod != nil {
		b = appendBytesField(b, 10, marshalPod(p.Pod))
	}
	if p.InInitTree != nil {
		b = appendBoolValueField(b, 20, *p.InInitTree)
	}
	return b
}

func marshalPod(p *Pod) []byte {
	var b []byte
	if p.Namespace != "" {
		b = appendStringField(b, 1, p.Namespace)
	}
	if p.Name != "" {
		b = appendStringField(b, 2, p.Name)
	}
	if p.UID != "" {
		b = appendStringField(b, 3, p.UID)
	}
	if p.Container != nil {
		var cb []byte
		if p.Container.ID != "" {
			cb = appendStringField(cb, 1, p.Container.ID)
		}
		if p.Container.Name != "" {
			cb = appendStringField(cb, 2, p.Container.Name)
		}
		if p.Container.MaybeExecProbe {
			cb = protowire.AppendTag(cb, 13, protowire.VarintType)
			cb = protowire.AppendVarint(cb, 1)
		}
		b = appendBytesField(b, 4, cb)
	}
	for _, k := range slices.Sorted(maps.Keys(p.PodLabels)) {
		var entry []byte
		entry = appendStringField(entry, 1, k)
		entry = appendStringField(entry, 2, p.PodLabels[k])
		b = appendBytesField(b, 5, entry)
	}
	if p.Workload != "" {
		b = appendStringField(b, 6, p.Workload)
	}
	if p.WorkloadKind != "" {
		b = appendStringField(b, 7, p.WorkloadKind)
	}
	return b
}

func marshalKprobeArg(a KprobeArgument) []byte {
	var b []byte
	if a.StringArg != "" {
		b = appendStringField(b, 1, a.StringArg)
	}
	if a.HasIntArg {
		b = protowire.AppendTag(b, 2, protowire.VarintType)
		b = protowire.AppendVarint(b, uint64(uint32(a.IntArg)))
	}
	if a.PathArg != nil {
		var pb []byte
		if a.PathArg.Mount != "" {
			pb = appendStringField(pb, 1, a.PathArg.Mount)
		}
		if a.PathArg.Path != "" {
			pb = appendStringField(pb, 2, a.PathArg.Path)
		}
		if a.PathArg.Flags != "" {
			pb = appendStringField(pb, 3, a.PathArg.Flags)
		}
		b = appendBytesField(b, 6, pb)
	}
	if a.FileArg != nil {
		var fb []byte
		if a.FileArg.Mount != "" {
			fb = appendStringField(fb, 1, a.FileArg.Mount)
		}
		if a.FileArg.Path != "" {
			fb = appendStringField(fb, 2, a.FileArg.Path)
		}
		if a.FileArg.Flags != "" {
			fb = appendStringField(fb, 3, a.FileArg.Flags)
		}
		b = appendBytesField(b, 7, fb)
	}
	if a.SockArg != nil {
		var sb []byte
		if a.SockArg.Family != "" {
			sb = appendStringField(sb, 1, a.SockArg.Family)
		}
		if a.SockArg.Type != "" {
			sb = appendStringField(sb, 2, a.SockArg.Type)
		}
		if a.SockArg.Protocol != "" {
			sb = appendStringField(sb, 3, a.SockArg.Protocol)
		}
		if a.SockArg.SAddr != "" {
			sb = appendStringField(sb, 6, a.SockArg.SAddr)
		}
		if a.SockArg.DAddr != "" {
			sb = appendStringField(sb, 7, a.SockArg.DAddr)
		}
		if a.SockArg.SPort != 0 {
			sb = protowire.AppendTag(sb, 8, protowire.VarintType)
			sb = protowire.AppendVarint(sb, uint64(a.SockArg.SPort))
		}
		if a.SockArg.DPort != 0 {
			sb = protowire.AppendTag(sb, 9, protowire.VarintType)
			sb = protowire.AppendVarint(sb, uint64(a.SockArg.DPort))
		}
		b = appendBytesField(b, 9, sb)
	}
	if a.SockaddrArg != nil {
		var sab []byte
		if a.SockaddrArg.Family != "" {
			sab = appendStringField(sab, 1, a.SockaddrArg.Family)
		}
		if a.SockaddrArg.Addr != "" {
			sab = appendStringField(sab, 2, a.SockaddrArg.Addr)
		}
		if a.SockaddrArg.Port != 0 {
			sab = protowire.AppendTag(sab, 3, protowire.VarintType)
			sab = protowire.AppendVarint(sab, uint64(a.SockaddrArg.Port))
		}
		b = appendBytesField(b, 30, sab)
	}
	if a.LinuxBinprmArg != nil {
		var lbb []byte
		if a.LinuxBinprmArg.Path != "" {
			lbb = appendStringField(lbb, 1, a.LinuxBinprmArg.Path)
		}
		if a.LinuxBinprmArg.Flags != "" {
			lbb = appendStringField(lbb, 2, a.LinuxBinprmArg.Flags)
		}
		b = appendBytesField(b, 26, lbb)
	}
	if a.Label != "" {
		b = appendStringField(b, 18, a.Label)
	}
	return b
}

func UnmarshalGetEventsResponse(b []byte) (*GetEventsResponse, error) {
	out := &GetEventsResponse{}
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			pe, err := unmarshalProcessExec(raw)
			if err != nil {
				return nil, err
			}
			out.ProcessExec = pe
		case num == 9 && typ == protowire.BytesType:
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			pk, err := unmarshalProcessKprobe(raw)
			if err != nil {
				return nil, err
			}
			out.ProcessKprobe = pk
		case num == 28 && typ == protowire.BytesType:
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			pl, err := unmarshalProcessKprobe(raw)
			if err != nil {
				return nil, err
			}
			out.ProcessLSM = pl
		case num == 1000 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.NodeName = s
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return out, nil
}

func unmarshalProcessExec(b []byte) (*ProcessExec, error) {
	out := &ProcessExec{}
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			p, err := unmarshalProcess(raw)
			if err != nil {
				return nil, err
			}
			out.Process = p
		case num == 2 && typ == protowire.BytesType:
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			p, err := unmarshalProcess(raw)
			if err != nil {
				return nil, err
			}
			out.Parent = p
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return out, nil
}

func unmarshalProcessKprobe(b []byte) (*ProcessKprobe, error) {
	out := &ProcessKprobe{}
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			p, err := unmarshalProcess(raw)
			if err != nil {
				return nil, err
			}
			out.Process = p
		case num == 2 && typ == protowire.BytesType:
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			p, err := unmarshalProcess(raw)
			if err != nil {
				return nil, err
			}
			out.Parent = p
		case num == 3 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.FunctionName = s
		case num == 4 && typ == protowire.BytesType:
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			arg, err := unmarshalKprobeArg(raw)
			if err != nil {
				return nil, err
			}
			out.Args = append(out.Args, arg)
		case num == 8 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.PolicyName = s
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return out, nil
}

func unmarshalProcess(b []byte) (*Process, error) {
	out := &Process{}
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.ExecID = s
		case num == 2 && typ == protowire.BytesType:
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			v, err := unmarshalUInt32Value(raw)
			if err != nil {
				return nil, err
			}
			out.PID = &v
		case num == 3 && typ == protowire.BytesType:
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			v, err := unmarshalUInt32Value(raw)
			if err != nil {
				return nil, err
			}
			out.UID = &v
		case num == 4 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.CWD = s
		case num == 5 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.Binary = s
		case num == 6 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.Arguments = s
		case num == 10 && typ == protowire.BytesType:
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			pod, err := unmarshalPod(raw)
			if err != nil {
				return nil, err
			}
			out.Pod = pod
		case num == 20 && typ == protowire.BytesType:
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			v, err := unmarshalBoolValue(raw)
			if err != nil {
				return nil, err
			}
			out.InInitTree = &v
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return out, nil
}

func unmarshalPod(b []byte) (*Pod, error) {
	out := &Pod{}
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.Namespace = s
		case num == 2 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.Name = s
		case num == 3 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.UID = s
		case num == 4 && typ == protowire.BytesType:
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			c, err := unmarshalContainer(raw)
			if err != nil {
				return nil, err
			}
			out.Container = c
		case num == 5 && typ == protowire.BytesType:
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			k, v, err := unmarshalMapEntry(raw)
			if err != nil {
				return nil, err
			}
			if out.PodLabels == nil {
				out.PodLabels = map[string]string{}
			}
			out.PodLabels[k] = v
		case num == 6 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.Workload = s
		case num == 7 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.WorkloadKind = s
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return out, nil
}

func unmarshalContainer(b []byte) (*Container, error) {
	out := &Container{}
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.ID = s
		case num == 2 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.Name = s
		case num == 13 && typ == protowire.VarintType:
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.MaybeExecProbe = v != 0
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return out, nil
}

func unmarshalKprobeArg(b []byte) (KprobeArgument, error) {
	var a KprobeArgument
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return a, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return a, protowire.ParseError(m)
			}
			b = b[m:]
			a.StringArg = s
		case num == 2 && typ == protowire.VarintType:
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return a, protowire.ParseError(m)
			}
			b = b[m:]
			a.IntArg = int32(v)
			a.HasIntArg = true
		case num == 6 && typ == protowire.BytesType:
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return a, protowire.ParseError(m)
			}
			b = b[m:]
			mnt, pth, flg, err := unmarshalPathLike(raw)
			if err != nil {
				return a, err
			}
			a.PathArg = &KprobePath{Mount: mnt, Path: pth, Flags: flg}
		case num == 7 && typ == protowire.BytesType:
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return a, protowire.ParseError(m)
			}
			b = b[m:]
			mnt, pth, flg, err := unmarshalPathLike(raw)
			if err != nil {
				return a, err
			}
			a.FileArg = &KprobeFile{Mount: mnt, Path: pth, Flags: flg}
		case num == 9 && typ == protowire.BytesType:
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return a, protowire.ParseError(m)
			}
			b = b[m:]
			sk, err := unmarshalSock(raw)
			if err != nil {
				return a, err
			}
			a.SockArg = sk
		case num == 18 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return a, protowire.ParseError(m)
			}
			b = b[m:]
			a.Label = s
		case num == 26 && typ == protowire.BytesType:
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return a, protowire.ParseError(m)
			}
			b = b[m:]
			lb, err := unmarshalLinuxBinprm(raw)
			if err != nil {
				return a, err
			}
			a.LinuxBinprmArg = lb
		case num == 30 && typ == protowire.BytesType:
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return a, protowire.ParseError(m)
			}
			b = b[m:]
			sa, err := unmarshalSockaddr(raw)
			if err != nil {
				return a, err
			}
			a.SockaddrArg = sa
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return a, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return a, nil
}

func unmarshalPathLike(b []byte) (mount, path, flags string, err error) {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return "", "", "", protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return "", "", "", protowire.ParseError(m)
			}
			b = b[m:]
			mount = s
		case num == 2 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return "", "", "", protowire.ParseError(m)
			}
			b = b[m:]
			path = s
		case num == 3 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return "", "", "", protowire.ParseError(m)
			}
			b = b[m:]
			flags = s
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return "", "", "", protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return mount, path, flags, nil
}

func unmarshalLinuxBinprm(b []byte) (*KprobeLinuxBinprm, error) {
	out := &KprobeLinuxBinprm{}
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.Path = s
		case num == 2 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.Flags = s
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return out, nil
}

func unmarshalSock(b []byte) (*KprobeSock, error) {
	out := &KprobeSock{}
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.Family = s
		case num == 2 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.Type = s
		case num == 3 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.Protocol = s
		case num == 6 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.SAddr = s
		case num == 7 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.DAddr = s
		case num == 8 && typ == protowire.VarintType:
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.SPort = uint32(v)
		case num == 9 && typ == protowire.VarintType:
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.DPort = uint32(v)
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return out, nil
}

func unmarshalSockaddr(b []byte) (*KprobeSockaddr, error) {
	out := &KprobeSockaddr{}
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.Family = s
		case num == 2 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.Addr = s
		case num == 3 && typ == protowire.VarintType:
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			out.Port = uint32(v)
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return out, nil
}

func unmarshalMapEntry(b []byte) (k, v string, err error) {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return "", "", protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return "", "", protowire.ParseError(m)
			}
			b = b[m:]
			k = s
		case num == 2 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return "", "", protowire.ParseError(m)
			}
			b = b[m:]
			v = s
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return "", "", protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return k, v, nil
}

func appendStringField(b []byte, num protowire.Number, s string) []byte {
	b = protowire.AppendTag(b, num, protowire.BytesType)
	return protowire.AppendString(b, s)
}

func appendBytesField(b []byte, num protowire.Number, v []byte) []byte {
	b = protowire.AppendTag(b, num, protowire.BytesType)
	return protowire.AppendBytes(b, v)
}

func appendBoolValueField(b []byte, num protowire.Number, v bool) []byte {
	var inner []byte
	if v {
		inner = protowire.AppendTag(inner, 1, protowire.VarintType)
		inner = protowire.AppendVarint(inner, 1)
	}
	return appendBytesField(b, num, inner)
}

func appendUInt32ValueField(b []byte, num protowire.Number, v uint32) []byte {
	var inner []byte
	if v != 0 {
		inner = protowire.AppendTag(inner, 1, protowire.VarintType)
		inner = protowire.AppendVarint(inner, uint64(v))
	}
	return appendBytesField(b, num, inner)
}

func unmarshalBoolValue(b []byte) (bool, error) {
	var out bool
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return false, protowire.ParseError(n)
		}
		b = b[n:]
		if num == 1 && typ == protowire.VarintType {
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return false, protowire.ParseError(m)
			}
			b = b[m:]
			out = v != 0
		} else {
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return false, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return out, nil
}

func unmarshalUInt32Value(b []byte) (uint32, error) {
	var out uint32
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return 0, protowire.ParseError(n)
		}
		b = b[n:]
		if num == 1 && typ == protowire.VarintType {
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return 0, protowire.ParseError(m)
			}
			b = b[m:]
			out = uint32(v)
		} else {
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return 0, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return out, nil
}

// --- Per-call gRPC wire codec ---

// rawProtoCodec speaks content-type application/grpc+proto without touching
// global codec registration, so Envoy ext_authz and controller proto services
// in the same binary keep standard proto.Message marshaling.
type rawProtoCodec struct{}

func (rawProtoCodec) Name() string { return "proto" }

func (rawProtoCodec) Marshal(v any) ([]byte, error) {
	switch m := v.(type) {
	case *GetEventsRequest:
		return MarshalGetEventsRequest(m), nil
	case *GetEventsResponse:
		return MarshalGetEventsResponse(m), nil
	default:
		return nil, fmt.Errorf("tetragonpb: unsupported marshal type %T", v)
	}
}

func (rawProtoCodec) Unmarshal(data []byte, v any) error {
	switch m := v.(type) {
	case *GetEventsRequest:
		parsed, err := UnmarshalGetEventsRequest(data)
		if err != nil {
			return err
		}
		*m = *parsed
		return nil
	case *GetEventsResponse:
		parsed, err := UnmarshalGetEventsResponse(data)
		if err != nil {
			return err
		}
		*m = *parsed
		return nil
	default:
		return fmt.Errorf("tetragonpb: unsupported unmarshal type %T", v)
	}
}

var _ encoding.Codec = rawProtoCodec{}

// StreamEvents connects to Tetragon's FineGuidanceSensors.GetEvents stream and
// calls fn for every decoded event until EOF or ctx cancellation.
//
// Pass nil creds for unix:// domain sockets; pass mutual TLS credentials for
// remote connections.
func StreamEvents(ctx context.Context, target string, creds credentials.TransportCredentials, req *GetEventsRequest, fn func(*GetEventsResponse) error) error {
	if creds == nil {
		creds = insecure.NewCredentials()
	}
	cc, err := grpc.NewClient(target, grpc.WithTransportCredentials(creds))
	if err != nil {
		return fmt.Errorf("tetragonpb: dial %s: %w", target, err)
	}
	defer cc.Close()

	desc := &grpc.StreamDesc{ServerStreams: true}
	stream, err := cc.NewStream(ctx, desc, GetEventsMethod, grpc.ForceCodec(rawProtoCodec{}))
	if err != nil {
		return fmt.Errorf("tetragonpb: GetEvents stream: %w", err)
	}
	if req == nil {
		req = &GetEventsRequest{}
	}
	if err := stream.SendMsg(req); err != nil {
		return fmt.Errorf("tetragonpb: send GetEventsRequest: %w", err)
	}
	if err := stream.CloseSend(); err != nil {
		return fmt.Errorf("tetragonpb: close send: %w", err)
	}

	for {
		var resp GetEventsResponse
		if err := stream.RecvMsg(&resp); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if err := fn(&resp); err != nil {
			return err
		}
	}
}

type testSensorsServer interface{}

// NewTestServer constructs an in-process gRPC server implementing
// FineGuidanceSensors/GetEvents for unit and integration tests.
func NewTestServer(handler func(*GetEventsRequest, func(*GetEventsResponse) error) error) *grpc.Server {
	srv := grpc.NewServer(grpc.ForceServerCodec(rawProtoCodec{}))
	srv.RegisterService(&grpc.ServiceDesc{
		ServiceName: "tetragon.FineGuidanceSensors",
		HandlerType: (*testSensorsServer)(nil),
		Streams: []grpc.StreamDesc{
			{
				StreamName:    "GetEvents",
				ServerStreams: true,
				Handler: func(_ any, stream grpc.ServerStream) error {
					var req GetEventsRequest
					if err := stream.RecvMsg(&req); err != nil {
						return err
					}
					return handler(&req, func(resp *GetEventsResponse) error {
						return stream.SendMsg(resp)
					})
				},
			},
		},
	}, struct{}{})
	return srv
}
