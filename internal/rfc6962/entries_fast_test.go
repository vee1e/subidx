package rfc6962

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func buildSampleCTJSON(n int) []byte {
	var b bytes.Buffer
	b.WriteString(`{"entries":[`)
	extra := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("X"), 3600))
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		leaf := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{byte(i)}, 900))
		b.WriteString(`{"leaf_input":"`)
		b.WriteString(leaf)
		b.WriteString(`","extra_data":"`)
		b.WriteString(extra)
		b.WriteString(`"}`)
	}
	b.WriteString(`]}`)
	return b.Bytes()
}

func TestParseEntriesFastMatchesStdJSON(t *testing.T) {
	raw := buildSampleCTJSON(16)
	got, ok := parseEntriesFast(raw)
	if !ok {
		t.Fatal("parseEntriesFast returned ok=false on standard CT JSON")
	}
	var want getEntriesWireResp
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want.Entries) {
		t.Fatalf("len=%d, want %d", len(got), len(want.Entries))
	}
	for i := range got {
		if !bytes.Equal(got[i].LeafInput, want.Entries[i].LeafInput) {
			t.Fatalf("entry %d mismatch", i)
		}
	}

	// Empty array
	if empty, ok := parseEntriesFast([]byte(`{"entries":[]}`)); !ok || len(empty) != 0 {
		t.Fatalf("empty array: got len=%d ok=%v", len(empty), ok)
	}

	// Escaped quote triggers fallback (ok=false)
	escaped := []byte(`{"entries":[{"leaf_input":"AA\u003d\u003d","extra_data":""}]}`)
	if _, ok := parseEntriesFast(escaped); ok {
		t.Fatal("expected fallback on JSON escape sequence")
	}

	// Whitespace around colon still works
	spaced := []byte(strings.ReplaceAll(string(buildSampleCTJSON(2)), `"leaf_input":`, `"leaf_input" : `))
	if got, ok := parseEntriesFast(spaced); !ok || len(got) != 2 {
		t.Fatalf("spaced JSON failed: len=%d ok=%v", len(got), ok)
	}
}

func BenchmarkParseEntriesFast(b *testing.B) {
	raw := buildSampleCTJSON(256)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ents, ok := parseEntriesFast(raw)
		if !ok || len(ents) != 256 {
			b.Fatal("unexpected")
		}
	}
}

func BenchmarkParseEntriesStdJSON(b *testing.B) {
	raw := buildSampleCTJSON(256)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var wire getEntriesWireResp
		if err := json.Unmarshal(raw, &wire); err != nil || len(wire.Entries) != 256 {
			b.Fatal("unexpected")
		}
	}
}
