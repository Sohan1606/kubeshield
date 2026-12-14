package exporter

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"kubeshield.ai/agent/pkg/wire"
)

// No TCP listener: an in-memory pipe lets us test corrupted replies without
// introducing a plaintext option to the exporter or cluster configuration.
type fixture struct {
	wire.UnimplementedTelemetryServer
}

func (fixture) Stream(s grpc.BidiStreamingServer[wire.Batch, wire.Receipt]) error {
	b, err := s.Recv()
	if err != nil {
		return err
	}
	ack := &wire.Receipt{Id: b.Id, Accepted: uint32(len(b.Json))}
	switch b.Id {
	case "bad-id":
		ack.Id = "other"
	case "bad-count":
		ack.Accepted = 0
	case "lost":
		return errors.New("interrupted")
	}
	return s.Send(ack)
}
func TestReceiptValidation(t *testing.T) {
	listener := bufconn.Listen(65536)
	defer listener.Close()
	server := grpc.NewServer()
	wire.RegisterTelemetryServer(server, fixture{})
	defer server.Stop()
	go func() { _ = server.Serve(listener) }()
	client, err := grpc.NewClient("passthrough:///fixture", grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	s := Stream{conn: client}
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, id := range []string{"ok", "bad-id", "bad-count", "lost"} {
		err = s.publish(ctx, &wire.Batch{Id: id, Json: [][]byte{[]byte(`{"example":true}`)}})
		if (err == nil) != (id == "ok") {
			t.Fatalf("unexpected receipt for %q: %v", id, err)
		}
	}
}
