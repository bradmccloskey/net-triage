package target

import "testing"

// Cases cover the full parse_target grammar.
func TestParse(t *testing.T) {
	cases := []struct {
		in     string
		host   string
		port   int
		scheme string
		path   string
		isURL  bool
	}{
		{"https://app.example.com/some/path?x=1", "app.example.com", 443, "https", "/some/path?x=1", true},
		{"http://intranet:8080", "intranet", 8080, "http", "/", true},
		{"fileserver01:445", "fileserver01", 445, "tcp", "/", false},
		{"10.20.30.40", "10.20.30.40", 443, "https", "/", false},
		{"HTTPS://Example.com", "Example.com", 443, "https", "/", true},
		{"host:443", "host", 443, "https", "/", false},
	}
	for _, c := range cases {
		got := Parse(c.in)
		if got == nil {
			t.Fatalf("Parse(%q) = nil", c.in)
		}
		if got.Host != c.host || got.Port != c.port || got.Scheme != c.scheme || got.Path != c.path || got.IsURL != c.isURL {
			t.Errorf("Parse(%q) = %+v", c.in, got)
		}
	}
	if Parse("bad target with spaces") != nil {
		t.Error("garbage should be rejected")
	}
}

func TestIsIPLiteral(t *testing.T) {
	if !IsIPLiteral("8.8.8.8") {
		t.Error("v4 literal")
	}
	if IsIPLiteral("app.example.com") {
		t.Error("hostname is not a literal")
	}
	if !IsIPLiteral("2606:4700::1111") {
		t.Error("v6 literal")
	}
	if IsIPLiteral("https://x") {
		t.Error("url is not a literal")
	}
}

func TestIsPingableGw(t *testing.T) {
	if !IsPingableGw("10.0.0.1") {
		t.Error("10.0.0.1 pingable")
	}
	for _, bad := range []string{"", "0.0.0.0", "::", "link#22"} {
		if IsPingableGw(bad) {
			t.Errorf("%q should be unpingable", bad)
		}
	}
}
