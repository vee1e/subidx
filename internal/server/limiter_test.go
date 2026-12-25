package server

import (
	"fmt"
	"net/http/httptest"
	"testing"
	"time"
)

func TestClientKeyAndLimiter(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.1:1234"
	direct := ClientKey(req, 1)

	req.Header.Set("X-Forwarded-For", "not-an-ip")
	if got := ClientKey(req, 1); got != direct {
		t.Errorf("bogus XFF = %q, want %q", got, direct)
	}
	req.Header.Set("X-Forwarded-For", "203.0.113.7, 10.0.0.2")
	if got := ClientKey(req, 1); got != "10.0.0.2" {
		t.Errorf("proxied XFF = %q, want 10.0.0.2", got)
	}

	// Verify LRU eviction inside a single bounded shard.
	l := &Limiter{limit: 10, window: time.Hour, maxBuckets: 2}
	for i := range l.shards {
		l.shards[i].buckets = make(map[string]*bucket)
	}
	first := "client-a"
	var stale, peer string
	for i := 0; i < 100000 && peer == ""; i++ {
		if k := fmt.Sprintf("k%d", i); shardIndex(k) == shardIndex(first) && k != first {
			if stale == "" {
				stale = k
			} else {
				peer = k
			}
		}
	}
	l.Allow(first)
	l.Allow(stale)
	l.Allow(first) // touch first so stale is LRU
	l.Allow(peer)  // evicts stale
	if rem, ok, _ := l.Allow(first); !ok || rem != 7 {
		t.Fatalf("first remaining=%d ok=%v, want 7, true", rem, ok)
	}
	if rem, ok, _ := l.Allow(stale); !ok || rem != 9 {
		t.Fatalf("re-admitted stale remaining=%d ok=%v, want 9, true", rem, ok)
	}
}
