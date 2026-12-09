package domainfilter

import "testing"

func TestNormalizePattern(t *testing.T) {
	cases := map[string]string{
		"Example.COM":    "example.com",
		".example.com":   "example.com",
		"*.Example.COM":  "*example.com", // wildcard prefix is re-added below
		"example.com.":   "example.com",
		"münich.example": "xn--mnich-kva.example",
	}
	for input, want := range cases {
		got, err := NormalizePattern(input)
		if err != nil {
			t.Fatalf("NormalizePattern(%q): %v", input, err)
		}
		if input == "*.Example.COM" {
			want = "*.example.com"
		}
		if got != want {
			t.Errorf("NormalizePattern(%q) = %q, want %q", input, got, want)
		}
	}
	for _, input := range []string{"", "192.168.10.11", "https://example.com", "example.com:443", "foo/bar", "*"} {
		if _, err := NormalizePattern(input); err == nil {
			t.Errorf("NormalizePattern(%q) unexpectedly succeeded", input)
		}
	}
}

func TestMatches(t *testing.T) {
	cases := []struct {
		pattern string
		host    string
		want    bool
	}{
		{"example.com", "example.com", true},
		{"example.com", "www.example.com", true},
		{"example.com", "deep.www.example.com", true},
		{"example.com", "notexample.com", false},
		{"example.com", "example.com.evil", false},
		{"*.example.com", "www.example.com", true},
		{"*.example.com", "deep.example.com", true},
		{"*.example.com", "example.com", false},
		{"*.example.com", "notexample.com", false},
	}
	for _, tc := range cases {
		if got := Matches(tc.pattern, tc.host); got != tc.want {
			t.Errorf("Matches(%q,%q) = %v, want %v", tc.pattern, tc.host, got, tc.want)
		}
	}
}

func TestNormalizeHost(t *testing.T) {
	if got, err := NormalizeHost("WWW.Example.COM."); err != nil || got != "www.example.com" {
		t.Fatalf("NormalizeHost = %q, %v", got, err)
	}
	if _, err := NormalizeHost("192.168.10.11"); err == nil {
		t.Fatal("IP hostname accepted")
	}
}
