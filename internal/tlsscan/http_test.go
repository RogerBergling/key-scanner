package tlsscan

import "testing"

func TestRequestHostOmitsDefaultPorts(t *testing.T) {
	cases := []struct {
		scheme string
		host   string
		port   int
		want   string
	}{
		{"https", "apps.example", 443, "apps.example"},
		{"http", "apps.example", 80, "apps.example"},
		{"https", "apps.example", 8443, "apps.example:8443"},
		{"http", "apps.example", 8080, "apps.example:8080"},
		{"https", "2001:db8::1", 443, "[2001:db8::1]"},
		{"https", "2001:db8::1", 8443, "[2001:db8::1]:8443"},
	}
	for _, tc := range cases {
		if got := requestHost(tc.scheme, tc.host, tc.port); got != tc.want {
			t.Fatalf("%s %s:%d: got %q want %q", tc.scheme, tc.host, tc.port, got, tc.want)
		}
	}
}
