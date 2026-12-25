package server

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"subidx/internal/store"
)

func newTestServer(t *testing.T, rate int64) *Server {
	t.Helper()
	st, err := store.Open(t.TempDir() + "/db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	for _, r := range []store.Record{
		{Apex: "example.com", Sub: "example.com", FirstSeen: 1210000000000, Source: 1},
		{Apex: "example.com", Sub: "www.example.com", FirstSeen: 1220000000000, Source: 1},
		{Apex: "example.com", Sub: "api.example.com", FirstSeen: 1230000000000, Source: 1},
	} {
		if err := st.Ingest(r); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 200; i++ {
		if n, err := st.Total(); err == nil && n >= 3 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	s := &Server{Store: st, RateLimit: rate}
	if rate > 0 {
		s.Limiter = NewLimiter(rate, time.Hour)
	}
	return s
}

func doReq(s *Server, method, target, host, acceptEnc string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.Host = host
	if acceptEnc != "" {
		req.Header.Set("Accept-Encoding", acceptEnc)
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func TestSearchStatsHealthAndGuards(t *testing.T) {
	s := newTestServer(t, 0)

	// /v1/search text, case-fold, dates, json, ndjson, miss, invalid
	if r := doReq(s, "GET", "/v1/search?apex=EXAMPLE.COM", "localhost", ""); r.Code != 200 || r.Body.String() != "example.com\nwww.example.com\napi.example.com\n" {
		t.Fatalf("text search: code=%d body=%q", r.Code, r.Body.String())
	}
	if r := doReq(s, "GET", "/v1/search?apex=example.com&format=json&dates=1", "localhost", ""); r.Code != 200 || !strings.Contains(r.Body.String(), `"first_seen":"2008-05-`) {
		t.Fatalf("json dates: code=%d body=%q", r.Code, r.Body.String())
	}
	if r := doReq(s, "GET", "/v1/search?apex=example.com&format=ndjson", "localhost", ""); r.Code != 200 || r.Header().Get("x-total-count") != "3" {
		t.Fatalf("ndjson: code=%d hdr=%q", r.Code, r.Header().Get("x-total-count"))
	}
	if r := doReq(s, "GET", "/v1/search?apex=noexist999.com", "localhost", ""); r.Code != 200 || r.Body.Len() != 0 {
		t.Fatalf("miss: code=%d body=%q", r.Code, r.Body.String())
	}
	for _, bad := range []string{"/v1/search", "/v1/search?apex=not_a_domain", "/v1/search?apex=www.example.com"} {
		if r := doReq(s, "GET", bad, "localhost", ""); r.Code != 400 {
			t.Errorf("%s: code=%d, want 400", bad, r.Code)
		}
	}

	// Gzip compression
	gz := doReq(s, "GET", "/v1/search?apex=example.com", "localhost", "gzip")
	if gz.Code != 200 || gz.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("gzip: code=%d enc=%q", gz.Code, gz.Header().Get("Content-Encoding"))
	}
	zr, err := gzip.NewReader(gz.Body)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(zr); err != nil || !strings.HasPrefix(string(b), "example.com\n") {
		t.Fatalf("gunzip: %q err=%v", string(b), err)
	}

	// /v1/stats
	st := doReq(s, "GET", "/v1/stats", "localhost", "")
	var out struct {
		Total uint64 `json:"total"`
		Top   []struct {
			Apex  string `json:"apex"`
			Count uint64 `json:"count"`
		} `json:"top"`
	}
	if err := json.Unmarshal(st.Body.Bytes(), &out); err != nil || st.Code != 200 || out.Total != 3 || len(out.Top) != 1 {
		t.Fatalf("stats: code=%d out=%+v err=%v", st.Code, out, err)
	}
	if r := doReq(s, "GET", "/v1/stats?n=bad", "localhost", ""); r.Code != 400 {
		t.Errorf("bad stats n: code=%d", r.Code)
	}

	// Host allow-list (DNS rebinding protection)
	if r := doReq(s, "GET", "/v1/search?apex=example.com", "evil.example.net", ""); r.Code != http.StatusMisdirectedRequest {
		t.Errorf("rebound host: code=%d, want 421", r.Code)
	}

	// Rate limiter + /healthz bypass
	ls := newTestServer(t, 2)
	for i := 0; i < 3; i++ {
		r := doReq(ls, "GET", "/v1/search?apex=example.com", "localhost", "")
		if (i < 2 && r.Code != 200) || (i == 2 && (r.Code != 429 || r.Header().Get("Retry-After") == "")) {
			t.Fatalf("rate req %d: code=%d retry=%q", i, r.Code, r.Header().Get("Retry-After"))
		}
	}
	if hz := doReq(ls, "GET", "/healthz", "localhost", ""); hz.Code != 200 {
		t.Errorf("healthz behind limiter: code=%d", hz.Code)
	}
}
