package config

import "testing"

func TestFailClosedConfiguration(t *testing.T) {
	t.Setenv("NODE_NAME", "")
	if _, err := Load(); err == nil {
		t.Fatal("node identity must be explicit")
	}
	t.Setenv("NODE_NAME", "worker-test")
	for _, bad := range []string{"invalid", "-1", "0", "65537"} {
		t.Setenv("SAMPLE_HOT_EVERY", bad)
		if _, err := Load(); err == nil {
			t.Fatalf("accepted sample %q", bad)
		}
	}
	t.Setenv("SAMPLE_HOT_EVERY", "1")
	if c, err := Load(); err != nil || c.Sample != 1 || c.Node != "worker-test" {
		t.Fatal(c, err)
	}
}
