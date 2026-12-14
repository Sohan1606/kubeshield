package enricher

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWorkload(t *testing.T) {
	var p pod
	p.Metadata.Labels = map[string]string{"pod-template-hash": "abc"}
	p.Metadata.OwnerReferences = []struct {
		Name, Kind string
		Controller bool
	}{{"billing-abc", "ReplicaSet", true}}
	if workload(p) != "billing" {
		t.Fatal("replica grouping")
	}
}
func TestResourceParse(t *testing.T) {
	file := filepath.Join(t.TempDir(), "io.stat")
	if err := os.WriteFile(file, []byte("8:0 rbytes=12 wbytes=3 rios=2\n8:1 rbytes=12 wbytes=5\n"), 0600); err != nil {
		t.Fatal(err)
	}
	v, e := values(file, "rbytes", "wbytes")
	if e != nil || v != 32 {
		t.Fatal(v, e)
	}
}
