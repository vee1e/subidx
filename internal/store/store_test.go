package store

import (
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestStoreBatchWatermarkAndFirstSeen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "db")
	st, err := Open(dir, WithSeenCache(1024), WithFlushInterval(20*time.Millisecond), WithNoSync(true))
	if err != nil {
		t.Fatal(err)
	}
	batch := []Record{
		{Apex: "example.com", Sub: "a.example.com", FirstSeen: 500, Source: 1},
		{Apex: "example.com", Sub: "b.example.com", FirstSeen: 500, Source: 1},
		{Apex: "example.com", Sub: "a.example.com", FirstSeen: 600, Source: 1}, // newer dup skipped
		{Apex: "example.com", Sub: "a.example.com", FirstSeen: 100, Source: 1}, // earlier updates
	}
	if err := st.IngestBatch(batch, "log1", 77); err != nil {
		t.Fatal(err)
	}
	if err := st.AdvanceWatermark("log1", 50); err != nil { // must not rewind
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if wm, err := st2.Watermark("log1"); err != nil || wm != 77 {
		t.Fatalf("watermark = %d, %v; want 77", wm, err)
	}
	res, err := st2.Scan("example.com", 10)
	if err != nil || len(res) != 2 || res[0].Sub != "a.example.com" || res[0].FirstSeen != 100 {
		t.Fatalf("Scan = %+v, err=%v", res, err)
	}
	if total, err := st2.Total(); err != nil || total != 2 {
		t.Fatalf("Total = %d, %v; want 2", total, err)
	}
}

func TestStoreOnNewScanAfterTopAndRecount(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var mu sync.Mutex
	var hooked []Record
	st.OnNew = func(r Record) {
		mu.Lock()
		hooked = append(hooked, r)
		mu.Unlock()
	}

	recs := []Record{
		{Apex: "x.com", Sub: "s1.x.com", FirstSeen: 1000, Source: 1},
		{Apex: "x.com", Sub: "s2.x.com", FirstSeen: 1000, Source: 1},
		{Apex: "x.com", Sub: "s3.x.com", FirstSeen: 1000, Source: 1},
		{Apex: "x.com", Sub: "s1.x.com", FirstSeen: 1000, Source: 1}, // dup must not re-fire
		{Apex: "y.com", Sub: "a.y.com", FirstSeen: 1000, Source: 1},
	}
	for _, r := range recs {
		if err := st.Ingest(r); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(150 * time.Millisecond)

	mu.Lock()
	hookCount := len(hooked)
	mu.Unlock()
	if hookCount != 4 {
		t.Fatalf("OnNew fired %d times, want 4", hookCount)
	}

	rows, maxSeq, trunc, err := st.ScanAfter("x.com", 0, 10)
	if err != nil || trunc || len(rows) != 3 || maxSeq == 0 {
		t.Fatalf("ScanAfter: rows=%d max=%d trunc=%v err=%v", len(rows), maxSeq, trunc, err)
	}
	delta, _, _, err := st.ScanAfter("x.com", rows[1].Seq, 10)
	if err != nil || len(delta) != 1 || delta[0].Sub != "s3.x.com" {
		t.Fatalf("ScanAfter delta = %+v, err=%v", delta, err)
	}
	if top, err := st.Top(2); err != nil || len(top) != 2 || top[0].Apex != "x.com" || top[0].Count != 3 {
		t.Fatalf("Top = %+v, err=%v", top, err)
	}
	if total, err := st.Recount(); err != nil || total != 4 {
		t.Fatalf("Recount = %d, %v; want 4", total, err)
	}
}
