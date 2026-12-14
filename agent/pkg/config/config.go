package config

import (
	"fmt"
	"os"
	"strconv"
)

type Config struct {
	Node, Address, CertDir, ObjDir, Metrics, ServerName, Proc, Cgroups, Exclude string
	Sample                                                                      int
}

func env(k, f string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return f
}
func Load() (Config, error) {
	n, e := strconv.Atoi(env("SAMPLE_HOT_EVERY", "64"))
	c := Config{os.Getenv("NODE_NAME"), env("DETECTOR", "detection-engine:50051"), env("TLS_DIR", "/etc/kubeshield/tls"), env("BPF_DIR", "/opt/agent"), env("METRICS_ADDR", ":19100"), env("SERVER_NAME", "detection-engine"), env("HOST_PROC", "/proc"), env("CGROUP_ROOT", "/host/cgroup"), env("EXCLUDE_NAMESPACES", "kube-system,kube-public,kube-node-lease,kubeshield-system"), n}
	if c.Node == "" || e != nil || n < 1 || n > 65536 {
		return c, fmt.Errorf("NODE_NAME and valid SAMPLE_HOT_EVERY [1,65536] required")
	}
	return c, nil
}
