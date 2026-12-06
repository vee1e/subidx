package rfc6962

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParseEntriesFastMatchesStdlib(t *testing.T) {
	leaf1 := base64.StdEncoding.EncodeToString([]byte("hello-leaf-1"))
	leaf2 := base64.StdEncoding.EncodeToString([]byte("second-leaf-payload"))
	extra := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("X"), 4096))

	cases := []struct {
		name     string
		body     string
		wantFast bool
		wantLen  int
	}{
		{
			name:     "standard",
			body:     `{"entries":[{"leaf_input":"` + leaf1 + `","extra_data":"` + extra + `"},{"extra_data":"` + extra + `","leaf_input":"` + leaf2 + `"}]}`,
			wantFast: true,
			wantLen:  2,
		},
		{
			name:     "empty",
			body:     `{"entries":[]}`,
			wantFast: true,
			wantLen:  0,
		},
		{
			name:     "whitespace",
			body:     " { \"entries\" : [ { \"leaf_input\" : \"" + leaf1 + "\" , \"extra_data\" : \"\" } ] } \n",
			wantFast: true,
			wantLen:  1,
		},
		{
			name:     "escaped-falls-back",
			body:     `{"entries":[{"leaf_input":"` + leaf1 + `","extra_data":"abc\u0020def"}]}`,
			wantFast: false,
			wantLen:  1,
		},
		{
			name:     "unknown-field-falls-back",
			body:     `{"entries":[{"leaf_input":"` + leaf1 + `","other":"1"}]}`,
			wantFast: false,
			wantLen:  1,
		},
		{
			name:     "invalid-json-falls-back",
			body:     `{"entries":[{"leaf_input":"` + leaf1 + `",}]}`,
			wantFast: false,
		},
		{
			name:     "trailing-garbage-falls-back",
			body:     `{"entries":[]} trailing`,
			wantFast: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseEntriesFast([]byte(tc.body))
			if ok != tc.wantFast {
				t.Fatalf("parseEntriesFast ok = %v; want %v", ok, tc.wantFast)
			}
			if !ok {
				return
			}
			var wire getEntriesWireResp
			if err := json.Unmarshal([]byte(tc.body), &wire); err != nil {
				t.Fatalf("stdlib unmarshal failed: %v", err)
			}
			if len(got) != tc.wantLen || len(got) != len(wire.Entries) {
				t.Fatalf("len = %d; want %d (stdlib %d)", len(got), tc.wantLen, len(wire.Entries))
			}
			for i := range got {
				if !bytes.Equal(got[i].LeafInput, wire.Entries[i].LeafInput) {
					t.Errorf("entry[%d] mismatch: got %q, want %q", i, got[i].LeafInput, wire.Entries[i].LeafInput)
				}
			}
		})
	}
}

func TestClientEntriesGzipAndFallback(t *testing.T) {
	leaf := base64.StdEncoding.EncodeToString([]byte("gzip-leaf-data"))
	payload := `{"entries":[{"leaf_input":"` + leaf + `","extra_data":"AAAA"}]}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept-Encoding") == "gzip" {
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			_, _ = gz.Write([]byte(payload))
			_ = gz.Close()
			return
		}
		_, _ = w.Write([]byte(payload))
	}))
	defer srv.Close()

	c, err := NewClient(srv.URL, testKeyB64(t))
	if err != nil {
		t.Fatal(err)
	}
	// Run twice to exercise gzip reader pool reuse.
	for i := 0; i < 2; i++ {
		entries, err := c.Entries(context.Background(), 0, 0)
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		if len(entries) != 1 || string(entries[0].LeafInput) != "gzip-leaf-data" {
			t.Fatalf("call %d: unexpected entries: %+v", i, entries)
		}
	}
}
