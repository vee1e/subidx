package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/cockroachdb/pebble/v2"
)

func TestBackfillBloomRewritesL6(t *testing.T) {
	dir := t.TempDir()

	// Seed a legacy Pebble store with NO Bloom filters and compact to L6.
	db, err := pebble.Open(dir, &pebble.Options{})
	if err != nil {
		t.Fatalf("pebble.Open: %v", err)
	}
	const n = 500
	b := db.NewBatch()
	for i := 0; i < n; i++ {
		apex := fmt.Sprintf("example%03d.com", i%25)
		sub := fmt.Sprintf("sub%04d", i)
		k := recordKey(apex, sub)
		v := encodeValue(int64(1000+i), 1, uint64(i+1))
		if err := b.Set(k, v, nil); err != nil {
			t.Fatalf("set: %v", err)
		}
	}
	if err := b.Commit(pebble.Sync); err != nil {
		t.Fatalf("commit: %v", err)
	}
	b.Close()
	if err := db.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if err := db.Compact(context.Background(), []byte{0x00}, []byte{0xff, 0xff}, false); err != nil {
		t.Fatalf("compact: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close legacy db: %v", err)
	}

	// Reopen with store.Open (8-bit Bloom filters enabled) and verify L6 backfill.
	st, err := Open(dir, WithSeenCache(1024), WithCompactionConcurrency(2))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	before, err := st.BloomCoverage()
	if err != nil {
		t.Fatalf("BloomCoverage before: %v", err)
	}
	if before.TotalTables == 0 || before.WithBloom != 0 {
		t.Fatalf("expected legacy tables without Bloom filters, got %+v", before)
	}

	after, err := st.BackfillBloom(context.Background(), func(done, total int, dt time.Duration) {})
	if err != nil {
		t.Fatalf("BackfillBloom: %v", err)
	}
	if after.TotalTables == 0 || after.WithBloom != after.TotalTables || after.FilterBytes == 0 {
		t.Fatalf("expected 100%% Bloom coverage after backfill, got %+v", after)
	}

	// Verify all original records are intact and zero probe keys leak into scans.
	found := 0
	for i := 0; i < 25; i++ {
		apex := fmt.Sprintf("example%03d.com", i)
		res, err := st.Scan(apex, 1000)
		if err != nil {
			t.Fatalf("Scan(%s): %v", apex, err)
		}
		found += len(res)
	}
	if found != n {
		t.Fatalf("expected %d intact records after backfill, got %d", n, found)
	}
}
