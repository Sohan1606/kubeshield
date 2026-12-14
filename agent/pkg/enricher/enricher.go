// Package enricher atomically publishes a node-local, paginated pod inventory.
// Unknown cgroups never turn into unverified workload telemetry.
package enricher

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"io"
	"io/fs"
	"kubeshield.ai/agent/pkg/config"
	"kubeshield.ai/agent/pkg/ebpf"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const service = "/var/run/secrets/kubernetes.io/serviceaccount/"

var cid = regexp.MustCompile(`[a-f0-9]{64}`)

type Meta struct {
	Node           string            `json:"node"`
	Namespace      string            `json:"namespace"`
	Pod            string            `json:"pod"`
	PodUID         string            `json:"pod_uid"`
	Workload       string            `json:"workload"`
	Container      string            `json:"container"`
	ContainerID    string            `json:"container_id"`
	Image          string            `json:"image"`
	ServiceAccount string            `json:"service_account"`
	Labels         map[string]string `json:"labels"`
	Revision       string            `json:"revision"`
}
type Record struct {
	ebpf.Event
	Meta
	ID     string  `json:"id"`
	Peer   string  `json:"peer,omitempty"`
	CPU    float64 `json:"cpu,omitempty"`
	Memory uint64  `json:"memory,omitempty"`
	IO     float64 `json:"io,omitempty"`
}
type status struct{ ContainerID, Image, Name string }
type pod struct {
	Metadata struct {
		Name, Namespace, UID string
		Labels               map[string]string
		OwnerReferences      []struct {
			Name, Kind string
			Controller bool
		}
	}
	Spec struct {
		ServiceAccountName string
		HostNetwork        bool
	}
	Status struct {
		PodIP                                                                string
		ContainerStatuses, InitContainerStatuses, EphemeralContainerStatuses []status
	}
}
type index struct {
	groups map[uint64]Meta
	ids    map[string]Meta
	peers  map[string]string
	dirs   map[string]string
	since  time.Time
	v2     bool
}
type Cache struct {
	c      config.Config
	client *http.Client
	idx    atomic.Pointer[index]
}

func New(c config.Config) (*Cache, error) {
	pem, err := os.ReadFile(service + "ca.crt")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("invalid Kubernetes CA")
	}
	return &Cache{c: c, client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 8 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}}, nil
}
func workload(p pod) string {
	for _, o := range p.Metadata.OwnerReferences {
		if o.Controller {
			if o.Kind == "ReplicaSet" && p.Metadata.Labels["pod-template-hash"] != "" {
				return strings.TrimSuffix(o.Name, "-"+p.Metadata.Labels["pod-template-hash"])
			}
			return o.Name
		}
	}
	return p.Metadata.Name
}
func (c *Cache) Refresh(ctx context.Context) error {
	tok, err := os.ReadFile(service + "token")
	if err != nil {
		return err
	}
	q := url.Values{"limit": {"200"}, "fieldSelector": {"spec.nodeName=" + c.c.Node}}
	host := net.JoinHostPort(os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT_HTTPS"))
	base := "https://" + host + "/api/v1/pods?"
	x := &index{groups: map[uint64]Meta{}, ids: map[string]Meta{}, peers: map[string]string{}, dirs: map[string]string{}, since: time.Now()}
	for {
		req, err := http.NewRequestWithContext(ctx, "GET", base+q.Encode(), nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
		resp, err := c.client.Do(req)
		if err != nil {
			return err
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			return fmt.Errorf("pod inventory status %d", resp.StatusCode)
		}
		var page struct {
			Items    []pod
			Metadata struct{ Continue string }
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&page)
		resp.Body.Close()
		if err != nil {
			return err
		}
		for _, p := range page.Items {
			m := p.Metadata
			if strings.Contains(","+c.c.Exclude+",", ","+m.Namespace+",") {
				continue
			}
			labels := map[string]string{}
			for k, v := range m.Labels {
				if len(labels) >= 32 {
					break
				}
				if strings.Contains(strings.ToLower(k), "token") || strings.Contains(strings.ToLower(k), "secret") {
					continue
				}
				labels[k] = v
			}
			name := workload(p)
			if p.Status.PodIP != "" && !p.Spec.HostNetwork {
				x.peers[p.Status.PodIP] = m.Namespace + "/" + name
			}
			for _, s := range append(append(p.Status.ContainerStatuses, p.Status.InitContainerStatuses...), p.Status.EphemeralContainerStatuses...) {
				id := cid.FindString(s.ContainerID)
				if id == "" {
					continue
				}
				rev := m.Labels["pod-template-hash"]
				if rev == "" {
					rev = m.Labels["controller-revision-hash"]
				}
				if rev == "" {
					rev = s.Image
				}
				x.ids[id] = Meta{c.c.Node, m.Namespace, m.Name, m.UID, name, s.Name, id, s.Image, p.Spec.ServiceAccountName, labels, rev}
			}
		}
		if page.Metadata.Continue == "" {
			break
		}
		q.Set("continue", page.Metadata.Continue)
	}
	if _, err := os.Stat(filepath.Join(c.c.Cgroups, "cgroup.controllers")); err == nil {
		x.v2 = true
		err = filepath.WalkDir(c.c.Cgroups, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if path == c.c.Cgroups {
					return err
				}
				return nil
			}
			if !d.IsDir() {
				return nil
			}
			id := cid.FindString(d.Name())
			if id == "" {
				return nil
			}
			if m, ok := x.ids[id]; ok {
				if i, e := d.Info(); e == nil {
					x.groups[i.Sys().(*syscall.Stat_t).Ino] = m
					x.dirs[id] = path
				}
			}
			return filepath.SkipDir
		})
		if err != nil {
			return err
		}
	}
	c.idx.Store(x)
	return nil
}
func (c *Cache) Resolve(e ebpf.Event) (Record, bool) {
	x := c.idx.Load()
	if x == nil || time.Since(x.since) > time.Minute {
		return Record{}, false
	}
	m, ok := x.groups[e.Cgroup]
	if !ok && !x.v2 {
		b, err := os.ReadFile(filepath.Join(c.c.Proc, strconv.Itoa(int(e.PID)), "cgroup"))
		if err != nil {
			return Record{}, false
		}
		m, ok = x.ids[cid.FindString(string(b))]
	}
	if !ok {
		return Record{}, false
	}
	if e.Kind == "read" || e.Kind == "write" || (e.Kind == "chmod" && e.Path == "") {
		if p, err := os.Readlink(filepath.Join(c.c.Proc, strconv.Itoa(int(e.PID)), "fd", strconv.Itoa(int(e.FD)))); err == nil && strings.HasPrefix(p, "/") && len(p) <= 256 {
			e.Path = strings.Map(func(r rune) rune {
				if r < 32 || r == 127 {
					return '\uFFFD'
				}
				return r
			}, p)
		}
	}
	return Record{Event: e, Meta: m, ID: uuid.NewString(), Peer: x.peers[e.Remote]}, true
}

type stats struct {
	CPU, IO uint64
	When    time.Time
}

func values(file string, fields ...string) (uint64, error) {
	f, err := os.Open(file)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var v uint64
	s := bufio.NewScanner(f)
	for s.Scan() {
		l := strings.ReplaceAll(s.Text(), "=", " ")
		a := strings.Fields(l)
		if len(fields) == 0 && len(a) == 1 {
			return strconv.ParseUint(a[0], 10, 64)
		}
		for i, w := range a {
			for _, k := range fields {
				if w == k && i+1 < len(a) {
					n, err := strconv.ParseUint(a[i+1], 10, 64)
					if err != nil {
						return 0, err
					}
					v += n
				}
			}
		}
	}
	return v, s.Err()
}
func (c *Cache) Watch(ctx context.Context, out func(Record)) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	prev := map[string]stats{}
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			if err := c.Refresh(ctx); err != nil {
				slog.Warn("inventory refresh failed", "reason", err)
				continue
			}
			x := c.idx.Load()
			next := map[string]stats{}
			for id, dir := range x.dirs {
				cpu, a := values(dir+"/cpu.stat", "usage_usec")
				mem, b := values(dir + "/memory.current")
				ioBytes, d := values(dir+"/io.stat", "rbytes", "wbytes")
				if a != nil || b != nil || d != nil {
					continue
				}
				next[id] = stats{cpu, ioBytes, now}
				p, ok := prev[id]
				if !ok || cpu < p.CPU || ioBytes < p.IO {
					continue
				}
				dt := now.Sub(p.When).Seconds()
				if dt <= 0 {
					continue
				}
				out(Record{Meta: x.ids[id], Event: ebpf.Event{Kind: "resource", Timestamp: float64(now.UnixNano()) / 1e9}, ID: uuid.NewString(), CPU: float64(cpu-p.CPU) / 1e6 / dt, Memory: mem, IO: float64(ioBytes-p.IO) / dt})
			}
			prev = next
		}
	}
}
