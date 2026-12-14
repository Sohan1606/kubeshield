package ebpf

import "testing"

func TestDomain(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{{"\x03api\x07Example\x03org\x00", "api.example.org"}, {"\x03abc\x03api\x07example\x03org\x00", "api.example.org"}, {"\xc0\x0c", ""}, {"\x05bad", ""}, {"\x03a/b\x00", ""}} {
		if got := domain([]byte(tc.raw)); got != tc.want {
			t.Errorf("got %q expected %q", got, tc.want)
		}
	}
}

func TestMetadata(t *testing.T) {
	if got := metadata("batch\nname\x7f"); got != "batch\uFFFDname\uFFFD" {
		t.Fatalf("bad normalization %q", got)
	}
	if got := metadata("/data/öss"); got != "/data/öss" {
		t.Fatal("unexpected UTF-8 mangling")
	}
}
