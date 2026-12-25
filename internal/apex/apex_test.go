package apex

import (
	"strings"
	"testing"
)

func TestApexParsing(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		wantErr  bool
	}{
		{"EXAMPLE.COM", "example.com", false},
		{"  example.com.  ", "example.com", false},
		{"xn--bcher-kva.example", "xn--bcher-kva.example", false},
		{"_bad.example.com", "", true},
		{"foo.local", "", true},
		{"ab\x00cd.com", "", true},
		{"", "", true},
	} {
		got, err := Normalize(tc.in)
		if (err != nil) != tc.wantErr || (!tc.wantErr && got != tc.want) {
			t.Errorf("Normalize(%q) = (%q, %v), want (%q, err=%v)", tc.in, got, err, tc.want, tc.wantErr)
		}
	}

	if got, err := ValidateApex("example.com"); err != nil || got != "example.com" {
		t.Errorf("ValidateApex(example.com) = %q, %v", got, err)
	}
	for _, bad := range []string{"www.example.com", "co.uk"} {
		if _, err := ValidateApex(bad); err == nil {
			t.Errorf("ValidateApex(%q) accepted", bad)
		}
	}

	if a, ok := ApexOf("a.b.example.co.uk"); !ok || a != "example.co.uk" {
		t.Errorf("ApexOf co.uk = %q, %v", a, ok)
	}
	if a, ok := ApexOf("myapp.github.io"); !ok || a != "myapp.github.io" {
		t.Errorf("ApexOf github.io = %q, %v", a, ok)
	}

	for _, tc := range []struct {
		in, want string
		ok       bool
	}{
		{"bücher.example.com", "xn--bcher-kva.example.com", true},
		{"*.example.com", "example.com", true},
		{"_dmarc.example.com", "_dmarc.example.com", true},
		{"a..b.com", "", false},
		{strings.Repeat("a", 64) + ".com", "", false},
	} {
		if got, ok := Canonical(tc.in); ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("Canonical(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}
