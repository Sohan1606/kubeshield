package main

import (
	"context"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"kubeshield.ai/agent/pkg/config"
	"kubeshield.ai/agent/pkg/ebpf"
	"kubeshield.ai/agent/pkg/enricher"
	"kubeshield.ai/agent/pkg/exporter"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"
)

func run() error {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	c, e := config.Load()
	if e != nil {
		return e
	}
	cache, e := enricher.New(c)
	if e != nil {
		return e
	}
	if e = cache.Refresh(ctx); e != nil {
		return e
	}
	s, e := exporter.New(ctx, c)
	if e != nil {
		return e
	}
	defer s.Close()
	var ready atomic.Bool
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if !ready.Load() {
			w.WriteHeader(503)
		}
	})
	srv := http.Server{Addr: c.Metrics, Handler: mux, ReadHeaderTimeout: 3 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 15 * time.Second}
	defer srv.Close()
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("metrics server failed", "reason", err)
			cancel()
		}
	}()
	go cache.Watch(ctx, s.Submit)
	go s.Run(ctx)
	return ebpf.Run(ctx, c.ObjDir, c.Sample, func(ev ebpf.Event) {
		if r, ok := cache.Resolve(ev); ok {
			s.Submit(r)
		}
	}, func() { ready.Store(true); slog.Info("attached CO-RE probes", "node", c.Node) })
}
func main() {
	if err := run(); err != nil {
		slog.Error("agent stopped", "reason", err)
		os.Exit(1)
	}
}
