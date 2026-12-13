package posture

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const (
	serviceName       = "nullfield.v1alpha1.PostureSync"
	methodReportTaint = "/" + serviceName + "/ReportTaint"
	methodClearTaint  = "/" + serviceName + "/ClearTaint"
	methodWatchTaints = "/" + serviceName + "/WatchTaints"
)

type wireFrame struct {
	SnapshotComplete bool   `json:"snapshot_complete,omitempty"`
	Record           Record `json:"record,omitempty"`
}

type postureSyncServer interface {
	ReportTaint(context.Context, *wrapperspb.BytesValue) (*emptypb.Empty, error)
	ClearTaint(context.Context, *wrapperspb.BytesValue) (*emptypb.Empty, error)
	WatchTaints(*emptypb.Empty, grpc.ServerStreamingServer[wrapperspb.BytesValue]) error
}

type serverImpl struct {
	store *Store
}

// RegisterServer registers nullfield.v1alpha1.PostureSync on s backed by store.
func RegisterServer(s grpc.ServiceRegistrar, store *Store) {
	if store == nil {
		store = NewStore()
	}
	s.RegisterService(&serviceDesc, &serverImpl{store: store})
}

func (s *serverImpl) ReportTaint(_ context.Context, msg *wrapperspb.BytesValue) (*emptypb.Empty, error) {
	var r Record
	if err := json.Unmarshal(msg.GetValue(), &r); err != nil {
		return nil, fmt.Errorf("posture: decode taint: %w", err)
	}
	if r.Key == "" {
		return nil, errors.New("posture: empty taint key")
	}
	s.store.Taint(r)
	return &emptypb.Empty{}, nil
}

func (s *serverImpl) ClearTaint(_ context.Context, msg *wrapperspb.BytesValue) (*emptypb.Empty, error) {
	key := string(msg.GetValue())
	if key == "" {
		return nil, errors.New("posture: empty clear key")
	}
	s.store.Clear(key)
	return &emptypb.Empty{}, nil
}

func (s *serverImpl) WatchTaints(_ *emptypb.Empty, stream grpc.ServerStreamingServer[wrapperspb.BytesValue]) error {
	snap, ch, unsub := s.store.Subscribe()
	defer unsub()

	send := func(f wireFrame) error {
		b, err := json.Marshal(f)
		if err != nil {
			return err
		}
		return stream.Send(wrapperspb.Bytes(b))
	}

	for _, r := range snap {
		if err := send(wireFrame{Record: r}); err != nil {
			return err
		}
	}
	if err := send(wireFrame{SnapshotComplete: true}); err != nil {
		return err
	}

	ctx := stream.Context()
	for {
		select {
		case <-ctx.Done():
			return nil
		case r, ok := <-ch:
			if !ok {
				return nil
			}
			if err := send(wireFrame{Record: r}); err != nil {
				return err
			}
		}
	}
}

var serviceDesc = grpc.ServiceDesc{
	ServiceName: serviceName,
	HandlerType: (*postureSyncServer)(nil),
	Methods: []grpc.MethodDesc{
		{
			MethodName: "ReportTaint",
			Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				in := new(wrapperspb.BytesValue)
				if err := dec(in); err != nil {
					return nil, err
				}
				if interceptor == nil {
					return srv.(postureSyncServer).ReportTaint(ctx, in)
				}
				info := &grpc.UnaryServerInfo{Server: srv, FullMethod: methodReportTaint}
				return interceptor(ctx, in, info, func(ctx context.Context, req any) (any, error) {
					return srv.(postureSyncServer).ReportTaint(ctx, req.(*wrapperspb.BytesValue))
				})
			},
		},
		{
			MethodName: "ClearTaint",
			Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				in := new(wrapperspb.BytesValue)
				if err := dec(in); err != nil {
					return nil, err
				}
				if interceptor == nil {
					return srv.(postureSyncServer).ClearTaint(ctx, in)
				}
				info := &grpc.UnaryServerInfo{Server: srv, FullMethod: methodClearTaint}
				return interceptor(ctx, in, info, func(ctx context.Context, req any) (any, error) {
					return srv.(postureSyncServer).ClearTaint(ctx, req.(*wrapperspb.BytesValue))
				})
			},
		},
	},
	Streams: []grpc.StreamDesc{
		{
			StreamName:    "WatchTaints",
			ServerStreams: true,
			Handler: func(srv any, stream grpc.ServerStream) error {
				m := new(emptypb.Empty)
				if err := stream.RecvMsg(m); err != nil {
					return err
				}
				return srv.(postureSyncServer).WatchTaints(m, &grpc.GenericServerStream[emptypb.Empty, wrapperspb.BytesValue]{ServerStream: stream})
			},
		},
	},
}

// ClientOptions configures gRPC clients for PostureSync.
type ClientOptions struct {
	TLS            *tls.Config
	Insecure       bool
	InitialBackoff time.Duration
	Logger         *slog.Logger
}

// LoadMTLSConfig loads a mutual-TLS client config from PEM files when certFile
// is set, returning (nil, nil) when all three paths are empty.
func LoadMTLSConfig(certFile, keyFile, caFile, serverName string) (*tls.Config, error) {
	if certFile == "" && keyFile == "" && caFile == "" {
		return nil, nil
	}
	if certFile == "" || keyFile == "" || caFile == "" {
		return nil, errors.New("mutual TLS requires cert, key, and CA files")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load client cert/key: %w", err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read CA bundle: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("no PEM certificates in %s", caFile)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		ServerName:   serverName,
	}, nil
}

// ClientOptionsFromEnv reads <prefix>_TLS_{CERT,KEY,CA,SERVER_NAME} when set,
// otherwise defaulting to Insecure (matching controller.NewClient inside an
// Istio ambient HBONE mesh).
func ClientOptionsFromEnv(prefix string, logger *slog.Logger) (ClientOptions, error) {
	tlsCfg, err := LoadMTLSConfig(
		os.Getenv(prefix+"_TLS_CERT"),
		os.Getenv(prefix+"_TLS_KEY"),
		os.Getenv(prefix+"_TLS_CA"),
		os.Getenv(prefix+"_TLS_SERVER_NAME"),
	)
	if err != nil {
		return ClientOptions{}, err
	}
	return ClientOptions{
		TLS:      tlsCfg,
		Insecure: tlsCfg == nil,
		Logger:   logger,
	}, nil
}

func dial(addr string, opts ClientOptions) (*grpc.ClientConn, error) {
	if addr == "" {
		return nil, errors.New("posture: empty controller address")
	}
	var tc credentials.TransportCredentials
	switch {
	case opts.TLS != nil:
		tc = credentials.NewTLS(opts.TLS)
	case opts.Insecure:
		tc = insecure.NewCredentials()
	default:
		return nil, errors.New("posture: TLS config or explicit Insecure (mesh HBONE) required")
	}
	return grpc.NewClient(addr, grpc.WithTransportCredentials(tc))
}

// Reporter pushes node-local taints from nullfield-tetragon to nullfield-controller.
type Reporter struct {
	conn *grpc.ClientConn
}

func NewReporter(addr string, opts ClientOptions) (*Reporter, error) {
	conn, err := dial(addr, opts)
	if err != nil {
		return nil, err
	}
	return &Reporter{conn: conn}, nil
}

func (r *Reporter) ReportTaint(ctx context.Context, rec Record) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	out := new(emptypb.Empty)
	return r.conn.Invoke(ctx, methodReportTaint, wrapperspb.Bytes(b), out)
}

func (r *Reporter) ClearTaint(ctx context.Context, key string) error {
	out := new(emptypb.Empty)
	return r.conn.Invoke(ctx, methodClearTaint, wrapperspb.Bytes([]byte(key)), out)
}

func (r *Reporter) Close() error {
	if r == nil || r.conn == nil {
		return nil
	}
	return r.conn.Close()
}

// Mirror maintains an in-memory replica of controller taints inside
// nullfield-extauthz so CheckAuthorization performs zero network hops on the
// request path across multi-node clusters.
type Mirror struct {
	addr           string
	store          *Store
	opts           ClientOptions
	initialBackoff time.Duration
	logger         *slog.Logger

	readyOnce sync.Once
	readyCh   chan struct{}
}

func NewMirror(addr string, store *Store, opts ClientOptions) (*Mirror, error) {
	if store == nil {
		return nil, errors.New("posture: nil store")
	}
	conn, err := dial(addr, opts)
	if err != nil {
		return nil, err
	}
	_ = conn.Close()

	backoff := opts.InitialBackoff
	if backoff <= 0 {
		backoff = 500 * time.Millisecond
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	return &Mirror{
		addr:           addr,
		store:          store,
		opts:           opts,
		initialBackoff: backoff,
		logger:         logger,
		readyCh:        make(chan struct{}),
	}, nil
}

// WaitReady blocks until the initial WatchTaints snapshot has been applied to
// the local store, or ctx expires.
func (m *Mirror) WaitReady(ctx context.Context) error {
	select {
	case <-m.readyCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Run subscribes to WatchTaints until ctx is cancelled, retaining unexpired
// local taints across controller disconnects and reconnecting with backoff.
func (m *Mirror) Run(ctx context.Context) {
	backoff := m.initialBackoff
	for {
		start := time.Now()
		err := m.streamOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > 10*time.Second {
			backoff = m.initialBackoff
		}
		m.logger.Warn("posture watch stream disconnected; retaining local taints and reconnecting",
			"addr", m.addr, "error", err, "backoff", backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 15*time.Second {
			backoff *= 2
		}
	}
}

func (m *Mirror) streamOnce(ctx context.Context) error {
	conn, err := dial(m.addr, m.opts)
	if err != nil {
		return err
	}
	defer conn.Close()

	desc := &grpc.StreamDesc{StreamName: "WatchTaints", ServerStreams: true}
	stream, err := conn.NewStream(ctx, desc, methodWatchTaints)
	if err != nil {
		return err
	}
	if err := stream.SendMsg(&emptypb.Empty{}); err != nil {
		return err
	}
	if err := stream.CloseSend(); err != nil {
		return err
	}

	for {
		msg := new(wrapperspb.BytesValue)
		if err := stream.RecvMsg(msg); err != nil {
			return err
		}
		var f wireFrame
		if err := json.Unmarshal(msg.GetValue(), &f); err != nil {
			return fmt.Errorf("posture: decode frame: %w", err)
		}
		if f.SnapshotComplete {
			m.readyOnce.Do(func() { close(m.readyCh) })
			continue
		}
		if f.Record.Cleared {
			m.store.Clear(f.Record.Key)
		} else {
			m.store.Taint(f.Record)
		}
	}
}
