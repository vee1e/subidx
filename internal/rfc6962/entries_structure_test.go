package rfc6962

import (
	"encoding/json"
	"testing"
)

func TestFastEntriesRejectsUnexpectedStructure(t *testing.T) {
	cases := []string{
		`{"entries":[{"leaf_input":"AA==","ignored":{"leaf_input":"AQ=="}}]}`,
		`{"entries":[{"leaf_input":"AA==","leaf_input":"AQ=="}]}`,
		`{"entries":[{"leaf_input":"AA=="}],"ignored":{"leaf_input":"AQ=="}}`,
		`{"entries":[{"leaf_input":"AA=="}],"other":[]}`,
		`{"entries":[{"leaf_input":"AA=="}]`,
		`{"entries":[],}`,
		"{\"entries\":[{\"leaf_input\":\"AA==\",\"extra_data\":\"bad\nvalue\"}]}",
	}
	for _, s := range cases {
		got, ok := parseEntriesFast([]byte(s))
		var want getEntriesWireResp
		err := json.Unmarshal([]byte(s), &want)
		if ok && (err != nil || len(got) != len(want.Entries)) {
			t.Errorf("accepted %q: entries=%d, standard entries=%d, error=%v", s, len(got), len(want.Entries), err)
		}
		if ok {
			t.Errorf("unexpected fast path for %q", s)
		}
	}
}

func TestFastEntriesRejectsStringControls(t *testing.T) {
	for offset := 0; offset < 24; offset++ {
		for c := byte(0); c < 32; c++ {
			value := make([]byte, 24)
			for i := range value {
				value[i] = 'a'
			}
			value[offset] = c
			raw := append([]byte(`{"entries":[{"leaf_input":"AA==","extra_data":"`), value...)
			raw = append(raw, []byte(`"}]}`)...)
			if _, ok := parseEntriesFast(raw); ok {
				t.Fatalf("accepted control %#x at offset %d", c, offset)
			}
		}
	}
}
