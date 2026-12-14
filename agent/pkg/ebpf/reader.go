// Package ebpf owns all native pointers on one polling goroutine.
package ebpf

/*
#cgo LDFLAGS: -lbpf -lelf -lz
#include "bridge.h"
*/
import "C"
import (
	"context"
	"fmt"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"golang.org/x/sys/unix"
	"net"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var drops = promauto.NewGauge(prometheus.GaugeOpts{Name: "kubeshield_probe_lost_total", Help: "Native samples lost since attach"})

type Event struct {
	Timestamp float64 `json:"timestamp"`
	Cgroup    uint64  `json:"-"`
	PID       uint32  `json:"pid"`
	TID       uint32  `json:"tid"`
	PPID      uint32  `json:"ppid"`
	UID       uint32  `json:"uid"`
	Arg       uint32  `json:"arg"`
	FD        int32   `json:"fd"`
	Port      uint16  `json:"port"`
	Remote    string  `json:"remote,omitempty"`
	Kind      string  `json:"event_type"`
	Comm      string  `json:"comm,omitempty"`
	Parent    string  `json:"parent,omitempty"`
	Path      string  `json:"path,omitempty"`
	DNS       string  `json:"dns,omitempty"`
	Verb      string  `json:"verb,omitempty"`
	Protocol  string  `json:"protocol,omitempty"`
}

func domain(data []byte) string {
	var labels []string
	for len(data) > 0 {
		n := int(data[0])
		data = data[1:]
		if n == 0 {
			if len(labels) > 3 {
				labels = labels[len(labels)-3:]
			}
			return strings.ToLower(strings.Join(labels, "."))
		}
		if n > 63 || n > len(data) {
			return ""
		}
		for _, b := range data[:n] {
			if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b == '-' || b == '_') {
				return ""
			}
		}
		labels = append(labels, string(data[:n]))
		data = data[n:]
	}
	return ""
}

// Untrusted names can include control bytes. Keep one such name from
// invalidating the other records in a validated transport batch.
func metadata(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return '\uFFFD'
		}
		return r
	}, s)
}
func decode(s *C.struct_sample, boot int64) Event {
	e := Event{Timestamp: float64(boot+int64(s.ns)) / 1e9, Cgroup: uint64(s.cgroup), PID: uint32(s.pid), TID: uint32(s.tid), PPID: uint32(s.ppid), UID: uint32(s.uid), Arg: uint32(s.arg), FD: int32(s.fd), Port: uint16(s.port), Kind: C.GoString(&s.kind[0]), Comm: C.GoString(&s.comm[0]), Parent: C.GoString(&s.parent[0]), Path: C.GoString(&s.path[0]), Verb: C.GoString(&s.verb[0])}
	e.Comm = metadata(e.Comm)
	e.Parent = metadata(e.Parent)
	e.Path = metadata(e.Path)
	if s.family == 2 || s.family == 10 {
		n := 4
		if s.family == 10 {
			n = 16
		}
		e.Remote = net.IP(C.GoBytes(unsafe.Pointer(&s.addr[0]), C.int(n))).String()
	}
	if e.Port == 53 {
		e.DNS = domain(C.GoBytes(unsafe.Pointer(&s.dns[0]), 96))
	}
	if e.Kind == "socket" {
		e.Protocol = map[uint32]string{1: "tcp", 2: "udp"}[e.Arg]
	}
	if s._type_hint == 1 {
		e.Protocol = "tcp"
	} else if s._type_hint == 2 {
		e.Protocol = "udp"
	}
	if e.Kind == "accept" {
		e.Protocol = "tcp"
	}
	return e
}
func Run(ctx context.Context, dir string, sample int, receive func(Event), ready func()) error {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return err
	}
	var major, minor int
	if _, err := fmt.Sscanf(unix.ByteSliceToString(u.Release[:]), "%d.%d", &major, &minor); err != nil {
		return err
	}
	if major < 5 || major == 5 && minor < 4 {
		return fmt.Errorf("Linux >=5.4 and kernel BTF required")
	}
	name := "ring.bpf.o"
	legacy := 0
	if major == 5 && minor < 8 {
		name = "perf.bpf.o"
		legacy = 1
	}
	path := C.CString(filepath.Join(dir, name))
	defer C.free(unsafe.Pointer(path))
	var errno C.int
	p := C.attach_probes(path, C.int(legacy), C.uint(sample), &errno)
	if p == nil {
		return fmt.Errorf("attach %s (check BTF, tracefs, capabilities): %w", name, syscall.Errno(errno))
	}
	defer C.destroy_probes(p)
	samples := make([]C.struct_sample, 4096)
	var clock unix.Timespec
	ready()
	var next time.Time
	for ctx.Err() == nil {
		n := int(C.poll_probes(p, &samples[0], C.uint(len(samples))))
		if n < 0 {
			return syscall.Errno(-n)
		}
		if time.Now().After(next) {
			drops.Set(float64(C.lost_count(p)))
			next = time.Now().Add(5 * time.Second)
		}
		if n == 0 {
			continue
		}
		if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &clock); err != nil {
			return err
		}
		boot := time.Now().UnixNano() - clock.Nano()
		for i := 0; i < n; i++ {
			receive(decode(&samples[i], boot))
		}
	}
	return nil
}
