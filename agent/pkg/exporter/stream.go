package exporter

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdk "go.opentelemetry.io/otel/sdk/trace"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"kubeshield.ai/agent/pkg/config"
	"kubeshield.ai/agent/pkg/enricher"
	"kubeshield.ai/agent/pkg/wire"
	"log/slog"
	"os"
	"time"
)

var lost = promauto.NewCounter(prometheus.CounterOpts{Name: "kubeshield_agent_drops_total", Help: "Overflow, serialization or exhausted delivery budget"})
var sent = promauto.NewCounter(prometheus.CounterOpts{Name: "kubeshield_agent_sent_total", Help: "Events acknowledged by collector"})

type Stream struct {
	queue chan enricher.Record
	conn  *grpc.ClientConn
	sdk   *sdk.TracerProvider
}

func New(ctx context.Context, c config.Config) (*Stream, error) {
	dir := c.CertDir + "/"
	pem, e := os.ReadFile(dir + "ca.crt")
	if e != nil {
		return nil, e
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("invalid detector CA")
	}
	cert := func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		pair, e := tls.LoadX509KeyPair(dir+"tls.crt", dir+"tls.key")
		return &pair, e
	}
	if _, e = cert(nil); e != nil {
		return nil, e
	}
	tc := &tls.Config{ServerName: c.ServerName, MinVersion: tls.VersionTLS13, RootCAs: pool, GetClientCertificate: cert}
	conn, e := grpc.NewClient(c.Address, grpc.WithTransportCredentials(credentials.NewTLS(tc)))
	if e != nil {
		return nil, e
	}
	s := &Stream{queue: make(chan enricher.Record, 16384), conn: conn}
	if os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != "" {
		exp, e := otlptracehttp.New(ctx)
		if e != nil {
			conn.Close()
			return nil, e
		}
		s.sdk = sdk.NewTracerProvider(sdk.WithBatcher(exp), sdk.WithResource(resource.Default()))
		otel.SetTracerProvider(s.sdk)
	}
	return s, nil
}
func (s *Stream) Submit(r enricher.Record) {
	select {
	case s.queue <- r:
	default:
		lost.Inc()
	}
}
func (s *Stream) Close() {
	if s.sdk != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := s.sdk.Shutdown(ctx); err != nil {
			slog.Warn("tracer shutdown failed")
		}
	}
	s.conn.Close()
}
func (s *Stream) publish(ctx context.Context, b *wire.Batch) error {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	stream, err := wire.NewTelemetryClient(s.conn).Stream(ctx, grpc.WaitForReady(true))
	if err != nil {
		return err
	}
	if err = stream.Send(b); err != nil {
		return err
	}
	if err = stream.CloseSend(); err != nil {
		return err
	}
	ack, err := stream.Recv()
	if err != nil {
		return err
	}
	if ack.Id != b.Id || int(ack.Accepted) != len(b.Json) {
		return errors.New("invalid acknowledgment")
	}
	return nil
}
func (s *Stream) Run(ctx context.Context) {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for ctx.Err() == nil {
		var data [][]byte
		size := 0
	drain:
		for len(data) < 128 && size < 512*1024 {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				break drain
			case e := <-s.queue:
				b, err := json.Marshal(e)
				if err != nil || len(b) > 16384 {
					lost.Inc()
					continue
				}
				data = append(data, b)
				size += len(b)
			}
		}
		if len(data) == 0 {
			continue
		}
		c, span := otel.Tracer("agent").Start(ctx, "telemetry.export")
		carrier := propagation.MapCarrier{}
		propagation.TraceContext{}.Inject(c, carrier)
		b := &wire.Batch{Id: uuid.NewString(), Json: data, Traceparent: carrier["traceparent"]}
		var err error
		for i := 0; i < 4; i++ {
			if i > 0 {
				select {
				case <-ctx.Done():
					span.End()
					return
				case <-time.After((100 * time.Millisecond) << i):
				}
			}
			if err = s.publish(c, b); err == nil {
				break
			}
		}
		if err != nil {
			lost.Add(float64(len(data)))
			slog.Warn("collector unavailable or rejected batch", "count", len(data))
			span.RecordError(err)
		} else {
			sent.Add(float64(len(data)))
		}
		span.End()
	}
}
