// Package store implements the on-disk subdomain index on top of
// Pebble: a single-writer ingest loop, crash-safe watermarks committed
// atomically with records, and scan/top queries.
package store

import (
	"bytes"
	"container/heap"
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cespare/xxhash/v2"
	"github.com/cockroachdb/pebble/v2"
	"github.com/cockroachdb/pebble/v2/bloom"
)

type Record struct {
	Apex      string
	Sub       string
	FirstSeen int64
	Source    byte
	// Seq is filled in only by the OnNew hook (see below); ingest callers
	// leave it zero and the store assigns sequence numbers itself.
	Seq uint64
}

type Result struct {
	Sub       string
	FirstSeen int64
	Seq       uint64
}

type ApexCount struct {
	Apex  string
	Count uint64
}

const (
	pfxMeta  byte = 0xff
	pfxCount byte = 0xfe
)

var errStoreClosed = fmt.Errorf("store closed")


// seenEntry stores a 128-bit fingerprint of (apex + 0x00 + sub) plus the
// earliest FirstSeen timestamp already committed in Pebble. Value struct with
// zero Go pointers so the garbage collector skips the entire backing slice.
type seenEntry struct {
	h1        uint64
	h2        uint64
	firstSeen int64
}

type seenTable struct {
	slots []seenEntry
	mask  uint64
}

func newSeenTable(size int) seenTable {
	if size < 1024 {
		size = 1024
	}
	// Round down to a power of two (minimum 2 for 2-way buckets).
	n := 1
	for n<<1 <= size {
		n <<= 1
	}
	return seenTable{
		slots: make([]seenEntry, n),
		mask:  uint64(n - 2), // even bucket index; pair is idx and idx|1
	}
}

func (t *seenTable) reset() {
	clear(t.slots)
}

func keyHash128(apex, sub string) (uint64, uint64) {
	// h1: xxhash64 of apex + 0x00 + sub (stack buffer avoids heap alloc).
	var stack [256]byte
	n := len(apex) + 1 + len(sub)
	var h1 uint64
	if n <= len(stack) {
		copy(stack[:], apex)
		stack[len(apex)] = 0
		copy(stack[len(apex)+1:], sub)
		h1 = xxhash.Sum64(stack[:n])
	} else {
		d := xxhash.New()
		d.WriteString(apex)
		d.Write([]byte{0})
		d.WriteString(sub)
		h1 = d.Sum64()
	}
	// h2: independent 64-bit FNV-1a over reversed order (sub + 0x01 + apex)
	// followed by SplitMix64 finalizer for full avalanche.
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	h2 := uint64(offset64)
	for i := 0; i < len(sub); i++ {
		h2 ^= uint64(sub[i])
		h2 *= prime64
	}
	h2 ^= 1
	h2 *= prime64
	for i := 0; i < len(apex); i++ {
		h2 ^= uint64(apex[i])
		h2 *= prime64
	}
	h2 ^= h2 >> 30
	h2 *= 0xbf58476d1ce4e5b9
	h2 ^= h2 >> 27
	h2 *= 0x94d049bb133111eb
	h2 ^= h2 >> 31
	return h1, h2
}

// lookup returns (firstSeen, true) if (h1, h2) is present in the 2-way bucket.
func (t *seenTable) lookup(h1, h2 uint64) (int64, bool) {
	if len(t.slots) == 0 {
		return 0, false
	}
	idx := h1 & t.mask
	s0 := &t.slots[idx]
	if s0.firstSeen != 0 && s0.h1 == h1 && s0.h2 == h2 {
		return s0.firstSeen, true
	}
	s1 := &t.slots[idx|1]
	if s1.firstSeen != 0 && s1.h1 == h1 && s1.h2 == h2 {
		return s1.firstSeen, true
	}
	return 0, false
}

// put inserts or updates (h1, h2, firstSeen) in its 2-way bucket.
func (t *seenTable) put(h1, h2 uint64, firstSeen int64) {
	if len(t.slots) == 0 || firstSeen <= 0 {
		return
	}
	idx := h1 & t.mask
	s0 := &t.slots[idx]
	if s0.firstSeen == 0 || (s0.h1 == h1 && s0.h2 == h2) {
		s0.h1 = h1
		s0.h2 = h2
		s0.firstSeen = firstSeen
		return
	}
	s1 := &t.slots[idx|1]
	if s1.firstSeen == 0 || (s1.h1 == h1 && s1.h2 == h2) {
		s1.h1 = h1
		s1.h2 = h2
		s1.firstSeen = firstSeen
		return
	}
	// Both ways occupied: rotate s0 -> s1 and place new entry in s0 (simple LRU).
	*s1 = *s0
	s0.h1 = h1
	s0.h2 = h2
	s0.firstSeen = firstSeen
}

type Store struct {
	db      *pebble.DB
	ch      chan ingestOp
	quit    chan struct{}
	done    chan struct{}
	seq     uint64
	mu      sync.Mutex
	closed  bool
	readers sync.WaitGroup

	// OnNew, when set, is called from the ingest loop for every newly
	// stored name, just before the surrounding batch commits.
	OnNew func(r Record)

	flushInterval time.Duration
	commitOpts    *pebble.WriteOptions

	// pendingRecords tracks only keys modified in the current uncommitted
	// batch (cleared on every flush). seen holds committed keys in a large
	// zero-pointer 2-way hash table so Go GC never scans it.
	pendingRecords map[string]*recState
	seen           seenTable
	pendingCounts  map[string]uint64
	dirtyCounts    map[string]struct{}
	pendingWM      map[string]int64
	wmHigh         map[string]int64
	pendingTotal   uint64
	totalBase      uint64
	totalDirty     bool
	keyBuf         []byte

	ingestCalls atomic.Uint64
	ingestNew   atomic.Uint64
	ingestDup   atomic.Uint64
}

const (
	DefaultBlockCacheBytes int64         = 128 << 20
	DefaultMemTableBytes   uint64        = 32 << 20
	DefaultSeenCacheSlots  int           = 1 << 16
	DefaultFlushInterval   time.Duration = 40 * time.Millisecond
)

const maxDedupCache = 1 << 17

// Options tunes the embedded Pebble instance and ingest loop.
type Options struct {
	BlockCacheBytes       int64
	MemTableBytes         uint64
	SeenCacheSlots        int
	FlushInterval         time.Duration
	NoSync                bool
	CompactionConcurrency int
}

// Option mutates Options; pass to Open.
type Option func(*Options)

func WithBlockCache(bytes int64) Option {
	return func(o *Options) {
		if bytes > 0 {
			o.BlockCacheBytes = bytes
		}
	}
}

func WithMemTable(bytes uint64) Option {
	return func(o *Options) {
		if bytes > 0 {
			o.MemTableBytes = bytes
		}
	}
}

func WithSeenCache(slots int) Option {
	return func(o *Options) {
		if slots > 0 {
			o.SeenCacheSlots = slots
		}
	}
}

func WithFlushInterval(d time.Duration) Option {
	return func(o *Options) {
		if d > 0 {
			o.FlushInterval = d
		}
	}
}

func WithNoSync(noSync bool) Option {
	return func(o *Options) {
		o.NoSync = noSync
	}
}

func WithCompactionConcurrency(n int) Option {
	return func(o *Options) {
		if n > 0 {
			o.CompactionConcurrency = n
		}
	}
}

type ingestOp struct {
	hasRec  bool
	rec     Record
	batch   []Record
	hasWM   bool
	logID   string
	wm      int64
	recount chan recountResult
}

type recountResult struct {
	total uint64
	err   error
}

func Open(dir string, opts ...Option) (*Store, error) {
	o := Options{
		BlockCacheBytes: DefaultBlockCacheBytes,
		MemTableBytes:   DefaultMemTableBytes,
		SeenCacheSlots:  DefaultSeenCacheSlots,
		FlushInterval:   DefaultFlushInterval,
	}
	for _, fn := range opts {
		fn(&o)
	}
	// 8-bit Bloom filters (~2% FP rate) keep all 300M+ keys' filters under
	// ~305 MiB so they stay 100% resident in a 512 MiB Pebble block cache.
	var levels [7]pebble.LevelOptions
	for i := range levels {
		levels[i].FilterPolicy = bloom.FilterPolicy(8)
		levels[i].FilterType = pebble.TableFilter
	}
	optsPebble := &pebble.Options{
		CacheSize:    o.BlockCacheBytes,
		MemTableSize: o.MemTableBytes,
		MaxOpenFiles: 2000,
		Levels:       levels,
	}
	if o.CompactionConcurrency > 1 {
		n := o.CompactionConcurrency
		optsPebble.CompactionConcurrencyRange = func() (int, int) { return 1, n }
	}
	optsPebble.Experimental.ReadSamplingMultiplier = -1
	db, err := pebble.Open(dir, optsPebble)
	if err != nil {
		return nil, err
	}
	commitOpts := pebble.Sync
	if o.NoSync {
		commitOpts = pebble.NoSync
	}
	s := &Store{
		db:             db,
		ch:             make(chan ingestOp, 4096),
		quit:           make(chan struct{}),
		done:           make(chan struct{}),
		flushInterval:  o.FlushInterval,
		commitOpts:     commitOpts,
		pendingRecords: make(map[string]*recState, 2048),
		seen:           newSeenTable(o.SeenCacheSlots),
		pendingCounts:  make(map[string]uint64),
		dirtyCounts:    make(map[string]struct{}),
		pendingWM:      make(map[string]int64),
		wmHigh:         make(map[string]int64),
		keyBuf:         make([]byte, 0, 256),
	}
	if v, err := s.getMeta("seq"); err == nil {
		s.seq = v
	}
	if v, err := s.getMeta("total"); err == nil {
		s.totalBase = v
	}
	go s.ingestLoop()
	return s, nil
}

func (s *Store) ingestLoop() {
	defer close(s.done)
	batch := s.db.NewBatch()
	pending := 0
	defer batch.Close()
	flushWith := func(wopts *pebble.WriteOptions) error {
		if batch.Count() == 0 && len(s.pendingWM) == 0 && len(s.dirtyCounts) == 0 && !s.totalDirty {
			return nil
		}
		var numBuf [8]byte
		for apex := range s.dirtyCounts {
			binary.BigEndian.PutUint64(numBuf[:], s.pendingCounts[apex])
			if err := batch.Set(countKey(apex), numBuf[:], nil); err != nil {
				return err
			}
		}
		if s.totalDirty {
			binary.BigEndian.PutUint64(numBuf[:], s.totalBase+s.pendingTotal)
			if err := batch.Set(totalKey(), numBuf[:], nil); err != nil {
				return err
			}
		}
		binary.BigEndian.PutUint64(numBuf[:], s.seq)
		if err := batch.Set(metaKey("seq"), numBuf[:], nil); err != nil {
			return err
		}
		for id, n := range s.pendingWM {
			binary.BigEndian.PutUint64(numBuf[:], uint64(n))
			if err := batch.Set(metaKey("wm/"+id), numBuf[:], nil); err != nil {
				return err
			}
		}
		if err := batch.Commit(wopts); err != nil {
			return err
		}
		clear(s.pendingRecords)
		if len(s.pendingCounts) > maxDedupCache {
			s.pendingCounts = make(map[string]uint64)
		}
		clear(s.dirtyCounts)
		clear(s.pendingWM)
		s.totalBase += s.pendingTotal
		s.pendingTotal = 0
		s.totalDirty = false
		pending = 0
		batch.Reset()
		return nil
	}
	flush := func() error { return flushWith(s.commitOpts) }
	applyOne := func(r Record) {
		if err := s.apply(batch, r); err != nil {
			log.Printf("store apply %s/%s: %v", r.Apex, r.Sub, err)
			return
		}
		s.seq++
		pending++
		if pending >= 4096 {
			if err := flush(); err != nil {
				log.Printf("store flush: %v", err)
			}
			pending = 0
		}
	}
	handle := func(op ingestOp) {
		if op.recount != nil {
			total, err := s.recountInLoop(flush, batch)
			op.recount <- recountResult{total: total, err: err}
			return
		}
		if len(op.batch) > 0 {
			for i := range op.batch {
				applyOne(op.batch[i])
			}
		}
		if op.hasRec {
			applyOne(op.rec)
		}
		if op.hasWM {
			if cur, ok := s.wmHigh[op.logID]; !ok || op.wm > cur {
				s.wmHigh[op.logID] = op.wm
				s.pendingWM[op.logID] = op.wm
			}
		}
	}
	flushDelay := s.flushInterval
	if flushDelay <= 0 {
		flushDelay = DefaultFlushInterval
	}
	timer := time.NewTimer(flushDelay)
	if !timer.Stop() {
		<-timer.C
	}
	defer timer.Stop()
	var timerCh <-chan time.Time
	armTimer := func() {
		if timerCh == nil && (pending > 0 || len(s.pendingWM) > 0) {
			timer.Reset(flushDelay)
			timerCh = timer.C
		}
	}
	disarmTimer := func() {
		if timerCh != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timerCh = nil
		}
	}
	for {
		select {
		case <-s.quit:
			for {
				select {
				case op := <-s.ch:
					handle(op)
				default:
					if err := flushWith(pebble.Sync); err != nil {
						log.Printf("store final flush: %v", err)
					}
					return
				}
			}
		case op := <-s.ch:
			handle(op)
			if pending == 0 && len(s.pendingWM) == 0 {
				disarmTimer()
			} else {
				armTimer()
			}
		case <-timerCh:
			timerCh = nil
			if pending > 0 || len(s.pendingWM) > 0 {
				if err := flush(); err != nil {
					log.Printf("store flush: %v", err)
				}
				pending = 0
			}
		}
	}
}

type recState struct {
	firstSeen int64
	source    byte
	seq       uint64
}

func (s *Store) apply(batch *pebble.Batch, r Record) error {
	s.ingestCalls.Add(1)

	// Fast path 1: check zero-GC 128-bit committed seen table before touching
	// Go maps or Pebble. Only skips when the incoming timestamp is >= the
	// known earliest FirstSeen (the common live-tailing duplicate case).
	h1, h2 := keyHash128(r.Apex, r.Sub)
	if fs, ok := s.seen.lookup(h1, h2); ok && fs <= r.FirstSeen {
		s.ingestDup.Add(1)
		return nil
	}

	// Build key into reusable buffer (zero heap alloc for db.Get).
	s.keyBuf = append(s.keyBuf[:0], r.Apex...)
	s.keyBuf = append(s.keyBuf, 0x00)
	s.keyBuf = append(s.keyBuf, r.Sub...)
	rkBytes := s.keyBuf

	// Check uncommitted batch map (Go compiler optimizes map[string(bytes)] lookup
	// without allocating a string!).
	st, known := s.pendingRecords[string(rkBytes)]
	if !known {
		existing, closer, err := s.db.Get(rkBytes)
		if err != nil && err != pebble.ErrNotFound {
			return err
		}
		if err == pebble.ErrNotFound {
			st = nil
		} else {
			if len(existing) < 17 {
				closer.Close()
				st = nil
			} else {
				st = &recState{
					firstSeen: int64(binary.BigEndian.Uint64(existing[:8])),
					source:    existing[8],
					seq:       binary.BigEndian.Uint64(existing[9:17]),
				}
				closer.Close()
			}
		}
	}
	if st == nil {
		s.ingestNew.Add(1)
		ns := &recState{firstSeen: r.FirstSeen, source: r.Source, seq: s.seq + 1}
		rk := string(rkBytes)
		s.pendingRecords[rk] = ns
		s.seen.put(h1, h2, r.FirstSeen)
		if err := batch.Set(rkBytes, encodeValue(ns.firstSeen, ns.source, ns.seq), nil); err != nil {
			return err
		}
		cn := s.pendingCount(r.Apex)
		s.pendingCounts[r.Apex] = cn + 1
		s.dirtyCounts[r.Apex] = struct{}{}
		s.pendingTotal++
		s.totalDirty = true
		if s.OnNew != nil {
			s.OnNew(Record{Apex: r.Apex, Sub: r.Sub, FirstSeen: ns.firstSeen, Source: ns.source, Seq: ns.seq})
		}
		return nil
	}
	s.ingestDup.Add(1)
	if st.firstSeen <= r.FirstSeen {
		s.seen.put(h1, h2, st.firstSeen)
		return nil
	}
	st.firstSeen = r.FirstSeen
	s.pendingRecords[string(rkBytes)] = st
	s.seen.put(h1, h2, r.FirstSeen)
	val := encodeValue(r.FirstSeen, st.source, st.seq)
	return batch.Set(rkBytes, val, nil)
}

// IngestStats reports, since process start, how many records reached the
// ingest loop (calls), how many were new to the store (added), and how many
// were already stored (dup). Read-only, safe from any goroutine.
func (s *Store) IngestStats() (calls, added, dup uint64) {
	return s.ingestCalls.Load(), s.ingestNew.Load(), s.ingestDup.Load()
}

func (s *Store) pendingCount(apex string) uint64 {
	if n, ok := s.pendingCounts[apex]; ok {
		return n
	}
	v, err := s.getRaw(countKey(apex))
	if err != nil || v == nil {
		s.pendingCounts[apex] = 0
		return 0
	}
	n, ok := beUint64(v)
	if !ok {
		s.pendingCounts[apex] = 0
		return 0
	}
	s.pendingCounts[apex] = n
	return n
}

func (s *Store) Ingest(r Record) error {
	return s.sendOp(ingestOp{hasRec: true, rec: r})
}

// IngestBatch submits a slice of records and an optional watermark update in a
// single channel operation, amortizing mutex and scheduling overhead across
// the entire window while preserving atomic batch persistence.
func (s *Store) IngestBatch(recs []Record, logID string, wm int64) error {
	return s.sendOp(ingestOp{batch: recs, hasWM: logID != "", logID: logID, wm: wm})
}

// AdvanceWatermark records a new high-water mark for a log. It is persisted in
// the same atomic batch as the records ingested before it, so a crash can
// never persist the marker without the data it covers (or vice versa).
func (s *Store) AdvanceWatermark(logID string, n int64) error {
	return s.sendOp(ingestOp{hasWM: true, logID: logID, wm: n})
}

func (s *Store) beginRead() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errStoreClosed
	}
	s.readers.Add(1)
	return nil
}

func (s *Store) endRead() { s.readers.Done() }

// DefaultScanLimit caps how many results Scan will buffer for a single
// query. Popular apexes can have millions of records; without a cap one
// request can exhaust memory.
const DefaultScanLimit = 100000

type resultHeap []Result

func (h resultHeap) Len() int           { return len(h) }
func (h resultHeap) Less(i, j int) bool { return h[i].Seq < h[j].Seq }
func (h resultHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *resultHeap) Push(x any)        { *h = append(*h, x.(Result)) }
func (h *resultHeap) Pop() any          { old := *h; n := len(old); x := old[n-1]; *h = old[:n-1]; return x }

func (s *Store) Scan(apex string, limit int) ([]Result, error) {
	if limit <= 0 {
		limit = DefaultScanLimit
	}
	if err := s.beginRead(); err != nil {
		return nil, err
	}
	defer s.endRead()
	lo := []byte(recordKey(apex, ""))
	hi := make([]byte, len(apex)+1)
	copy(hi, apex)
	hi[len(apex)] = 0x01
	it, err := s.db.NewIter(&pebble.IterOptions{LowerBound: lo, UpperBound: hi})
	if err != nil {
		return nil, err
	}
	defer it.Close()
	h := &resultHeap{}
	for ok := it.First(); ok; ok = it.Next() {
		v := it.Value()
		if len(v) < 17 {
			continue
		}
		r := Result{
			Sub:       string(it.Key()[len(lo):]),
			FirstSeen: int64(binary.BigEndian.Uint64(v[:8])),
			Seq:       binary.BigEndian.Uint64(v[9:17]),
		}
		if h.Len() < limit {
			heap.Push(h, r)
		} else if r.Seq > (*h)[0].Seq {
			(*h)[0] = r
			heap.Fix(h, 0)
		}
	}
	out := make([]Result, h.Len())
	for i := range out {
		out[i] = heap.Pop(h).(Result)
	}
	return out, it.Error()
}

// ScanAfter returns the apex's records whose Seq is greater than after,
// plus the largest Seq found for the apex (even when nothing matched).
// Rows come back in key order, not seq order, and are capped at limit;
// truncated reports whether the cap cut any matches. It exists so watch
// clients can poll a cheap "what changed since cursor N".
func (s *Store) ScanAfter(apex string, after uint64, limit int) (rows []Result, maxSeq uint64, truncated bool, err error) {
	if limit <= 0 {
		limit = DefaultScanLimit
	}
	if err := s.beginRead(); err != nil {
		return nil, 0, false, err
	}
	defer s.endRead()
	lo := []byte(recordKey(apex, ""))
	hi := make([]byte, len(apex)+1)
	copy(hi, apex)
	hi[len(apex)] = 0x01
	it, err := s.db.NewIter(&pebble.IterOptions{LowerBound: lo, UpperBound: hi})
	if err != nil {
		return nil, 0, false, err
	}
	defer it.Close()
	for ok := it.First(); ok; ok = it.Next() {
		v := it.Value()
		if len(v) < 17 {
			continue
		}
		seq := binary.BigEndian.Uint64(v[9:17])
		if seq > maxSeq {
			maxSeq = seq
		}
		if seq <= after {
			continue
		}
		if len(rows) >= limit {
			truncated = true
			continue
		}
		rows = append(rows, Result{
			Sub:       string(it.Key()[len(lo):]),
			FirstSeen: int64(binary.BigEndian.Uint64(v[:8])),
			Seq:       seq,
		})
	}
	return rows, maxSeq, truncated, it.Error()
}

func (s *Store) Count(apex string) (uint64, error) {
	v, err := s.getRaw(countKey(apex))
	if err != nil {
		return 0, err
	}
	if v == nil {
		return 0, nil
	}
	n, ok := beUint64(v)
	if !ok {
		return 0, fmt.Errorf("corrupt count value for %s", apex)
	}
	return n, nil
}

func (s *Store) Total() (uint64, error) {
	return s.getMeta("total")
}

func (s *Store) Top(n int) ([]ApexCount, error) {
	return s.top(n, 0)
}

// TopApprox is Top, but stops after inspecting maxIter apex counters and
// returns the busiest among those. Exact while the store has fewer than
// maxIter apexes; a bounded approximation beyond that.
func (s *Store) TopApprox(n, maxIter int) ([]ApexCount, error) {
	if maxIter <= 0 {
		return nil, fmt.Errorf("invalid maxIter")
	}
	return s.top(n, maxIter)
}

type countHeap []ApexCount

func (h countHeap) Len() int           { return len(h) }
func (h countHeap) Less(i, j int) bool { return h[i].Count < h[j].Count }
func (h countHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *countHeap) Push(x any)        { *h = append(*h, x.(ApexCount)) }
func (h *countHeap) Pop() any          { old := *h; n := len(old); x := old[n-1]; *h = old[:n-1]; return x }

func (s *Store) top(n, maxIter int) ([]ApexCount, error) {
	if err := s.beginRead(); err != nil {
		return nil, err
	}
	defer s.endRead()
	lo := []byte{pfxCount}
	hi := []byte{pfxCount + 1}
	it, err := s.db.NewIter(&pebble.IterOptions{LowerBound: lo, UpperBound: hi})
	if err != nil {
		return nil, err
	}
	defer it.Close()
	h := &countHeap{}
	iterated := 0
	for ok := it.First(); ok; ok = it.Next() {
		iterated++
		if maxIter > 0 && iterated > maxIter {
			break
		}
		c, ok := beUint64(it.Value())
		if !ok {
			continue
		}
		ac := ApexCount{Apex: string(it.Key()[1:]), Count: c}
		if h.Len() < n {
			heap.Push(h, ac)
		} else if c > (*h)[0].Count {
			(*h)[0] = ac
			heap.Fix(h, 0)
		}
	}
	if err := it.Error(); err != nil {
		return nil, err
	}
	out := make([]ApexCount, h.Len())
	for i := range out {
		out[i] = heap.Pop(h).(ApexCount)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

func (s *Store) Watermark(logID string) (int64, error) {
	v, err := s.getMeta("wm/" + logID)
	return int64(v), err
}

func (s *Store) SetWatermarkSync(logID string, n int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errStoreClosed
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(n))
	return s.db.Set(metaKey("wm/"+logID), buf[:], pebble.Sync)
}

func (s *Store) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	close(s.quit)
	<-s.done
	s.readers.Wait()
	return s.db.Close()
}

// Recount rebuilds per-apex counters and the total from a full record scan.
// It runs inside the ingest loop so counter state is never touched from two
// goroutines; the pebble file lock keeps other processes out meanwhile.
func (s *Store) Recount() (uint64, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, errStoreClosed
	}
	s.mu.Unlock()
	ch := make(chan recountResult, 1)
	if err := s.sendOp(ingestOp{recount: ch}); err != nil {
		return 0, err
	}
	r := <-ch
	return r.total, r.err
}

func (s *Store) sendOp(op ingestOp) error {
	// Check closed under the mutex, but never send while holding it: the
	// channel can be full when ingest is saturated, and a blocking send
	// under mu would stall every read that needs the mutex (Total, Count,
	// Watermark) behind the write backlog.
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return errStoreClosed
	}
	select {
	case s.ch <- op:
		return nil
	case <-s.quit:
		return errStoreClosed
	}
}

func (s *Store) recountInLoop(flush func() error, batch *pebble.Batch) (uint64, error) {
	if err := flush(); err != nil {
		return 0, err
	}
	lo := []byte{0x00}
	hi := []byte{pfxCount}
	it, err := s.db.NewIter(&pebble.IterOptions{LowerBound: lo, UpperBound: hi})
	if err != nil {
		return 0, err
	}
	counts := make(map[string]uint64)
	var total uint64
	for ok := it.First(); ok; ok = it.Next() {
		k := it.Key()
		sep := -1
		for i, b := range k {
			if b == 0x00 {
				sep = i
				break
			}
		}
		if sep < 0 {
			continue
		}
		counts[string(k[:sep])]++
		total++
	}
	if err := it.Close(); err != nil {
		return 0, err
	}
	rcBatch := s.db.NewBatch()
	defer rcBatch.Close()
	for apex, n := range counts {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], n)
		if err := rcBatch.Set(countKey(apex), buf[:], nil); err != nil {
			return 0, err
		}
		if rcBatch.Count() >= 4096 {
			if err := rcBatch.Commit(pebble.Sync); err != nil {
				return 0, err
			}
			rcBatch.Reset()
		}
	}
	var totBuf [8]byte
	binary.BigEndian.PutUint64(totBuf[:], total)
	if err := rcBatch.Set(totalKey(), totBuf[:], nil); err != nil {
		return 0, err
	}
	if err := rcBatch.Commit(pebble.Sync); err != nil {
		return 0, err
	}
	s.totalBase = total
	s.pendingTotal = 0
	// Unlike flush, a recount replaces every counter wholesale, so both
	// caches are invalid afterwards and must go.
	s.pendingCounts = make(map[string]uint64)
	s.dirtyCounts = make(map[string]struct{})
	s.pendingRecords = make(map[string]*recState, 2048)
	s.seen.reset()
	s.totalDirty = false
	batch.Reset()
	return total, nil
}

func (s *Store) getRaw(k []byte) ([]byte, error) {
	// Hold mu across the read: Close marks the store closed under mu before
	// closing pebble, so a read that starts before Close finishes safely,
	// and one that starts after returns an error instead of panicking
	// inside pebble ("pebble: closed").
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errStoreClosed
	}
	v, closer, err := s.db.Get(k)
	if err == pebble.ErrNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(v))
	copy(out, v)
	return out, closer.Close()
}

func (s *Store) getMeta(name string) (uint64, error) {
	v, err := s.getRaw(metaKey(name))
	if err != nil || v == nil {
		return 0, err
	}
	n, ok := beUint64(v)
	if !ok {
		return 0, fmt.Errorf("corrupt meta value for %s", name)
	}
	return n, nil
}

func recordKey(apex, sub string) []byte {
	k := make([]byte, 0, len(apex)+1+len(sub))
	k = append(k, apex...)
	k = append(k, 0x00)
	k = append(k, sub...)
	return k
}

func countKey(apex string) []byte {
	k := make([]byte, 0, 1+len(apex))
	k = append(k, pfxCount)
	k = append(k, apex...)
	return k
}

func metaKey(name string) []byte {
	k := make([]byte, 0, 2+len(name))
	k = append(k, pfxMeta, 0x00)
	k = append(k, name...)
	return k
}

func totalKey() []byte { return metaKey("total") }

func beUint64(b []byte) (uint64, bool) {
	if len(b) != 8 {
		return 0, false
	}
	return binary.BigEndian.Uint64(b), true
}

func encodeValue(firstSeen int64, source byte, seq uint64) []byte {
	v := make([]byte, 17)
	binary.BigEndian.PutUint64(v[:8], uint64(firstSeen))
	v[8] = source
	binary.BigEndian.PutUint64(v[9:17], seq)
	return v
}

// CompactRange rewrites SSTables covering [start, end] using the current
// level options (e.g. to backfill Bloom filters on legacy SSTables). Safe to
// call concurrently while serving reads and writes.
func (s *Store) CompactRange(ctx context.Context, start, end []byte, parallelize bool) error {
	if err := s.beginRead(); err != nil {
		return err
	}
	defer s.endRead()
	return s.db.Compact(ctx, start, end, parallelize)
}


// BloomStats summarizes SSTable Bloom filter coverage across all LSM levels.
type BloomStats struct {
	TotalTables int
	WithBloom   int
	FilterBytes uint64
}

// BloomCoverage inspects SSTable properties across all levels.
func (s *Store) BloomCoverage() (BloomStats, error) {
	if err := s.beginRead(); err != nil {
		return BloomStats{}, err
	}
	defer s.endRead()
	return s.bloomCoverageLocked()
}

func (s *Store) bloomCoverageLocked() (BloomStats, error) {
	levels, err := s.db.SSTables(pebble.WithProperties())
	if err != nil {
		return BloomStats{}, err
	}
	var st BloomStats
	for _, lvl := range levels {
		for _, t := range lvl {
			st.TotalTables++
			if t.Properties != nil && t.Properties.FilterSize > 0 {
				st.WithBloom++
				st.FilterBytes += t.Properties.FilterSize
			}
		}
	}
	return st, nil
}

// BackfillBloom rewrites every SSTable missing a Bloom filter (including
// bottommost L6 SSTables, which plain db.Compact skips when no upper-level
// table overlaps them). Safe to run online while serving requests; resumable
// across restarts because tables with FilterSize > 0 are skipped.
func (s *Store) BackfillBloom(ctx context.Context, onProgress func(done, total int, elapsed time.Duration)) (BloomStats, error) {
	if err := s.beginRead(); err != nil {
		return BloomStats{}, err
	}
	defer s.endRead()

	levels, err := s.db.SSTables(pebble.WithProperties())
	if err != nil {
		return BloomStats{}, err
	}

	// 1. Flush/compact any legacy L0..L5 SSTables down to L6 first.
	var upperLo, upperHi []byte
	for l := 0; l < len(levels)-1; l++ {
		for _, t := range levels[l] {
			if t.Properties != nil && t.Properties.FilterSize > 0 {
				continue
			}
			if upperLo == nil || bytes.Compare(t.Smallest.UserKey, upperLo) < 0 {
				upperLo = bytes.Clone(t.Smallest.UserKey)
			}
			if upperHi == nil || bytes.Compare(t.Largest.UserKey, upperHi) > 0 {
				upperHi = bytes.Clone(t.Largest.UserKey)
			}
		}
	}
	if upperLo != nil && bytes.Compare(upperLo, upperHi) < 0 {
		if err := s.db.Compact(ctx, upperLo, upperHi, true); err != nil {
			return BloomStats{}, err
		}
		levels, err = s.db.SSTables(pebble.WithProperties())
		if err != nil {
			return BloomStats{}, err
		}
	}

	// 2. Collect all bottommost L6 SSTables that still lack a Bloom filter.
	bottom := levels[len(levels)-1]
	var legacy []pebble.SSTableInfo
	for _, t := range bottom {
		if t.Properties != nil && t.Properties.FilterSize > 0 {
			continue
		}
		legacy = append(legacy, t)
	}
	if len(legacy) == 0 {
		return s.bloomCoverageLocked()
	}

	// Process legacy L6 tables in contiguous batches. Each table gets one
	// impossible tombstone key (Smallest + 0x00, 0x00 — never a valid subidx
	// key since control bytes are rejected) strictly inside [Smallest, Largest].
	// Compact pushes the tombstones into L6, forcing Pebble to rewrite every
	// legacy L6 SSTable with an 8-bit Bloom filter and immediately eliding the
	// tombstones at the bottommost level.
	const batchSize = 24
	for i := 0; i < len(legacy); i += batchSize {
		if ctx.Err() != nil {
			return BloomStats{}, ctx.Err()
		}
		end := i + batchSize
		if end > len(legacy) {
			end = len(legacy)
		}
		chunk := legacy[i:end]
		b0 := time.Now()
		batch := s.db.NewBatch()
		wrote := 0
		for _, t := range chunk {
			probe := make([]byte, len(t.Smallest.UserKey)+2)
			copy(probe, t.Smallest.UserKey)
			if bytes.Compare(probe, t.Largest.UserKey) < 0 {
				_ = batch.Delete(probe, nil)
				wrote++
			}
		}
		if wrote > 0 {
			if err := batch.Commit(pebble.NoSync); err != nil {
				batch.Close()
				return BloomStats{}, err
			}
		}
		batch.Close()
		if wrote == 0 {
			continue
		}
		lo := bytes.Clone(chunk[0].Smallest.UserKey)
		hi := bytes.Clone(chunk[len(chunk)-1].Largest.UserKey)
		if bytes.Compare(lo, hi) >= 0 {
			hi = append(hi, 0x00)
		}
		if err := s.db.Compact(ctx, lo, hi, true); err != nil {
			return BloomStats{}, err
		}
		if onProgress != nil {
			onProgress(end, len(legacy), time.Since(b0))
		}
	}
	return s.bloomCoverageLocked()
}

// PebbleMetrics returns a human-readable snapshot of Pebble's LSM levels and
// cache/filter hit rates.
func (s *Store) PebbleMetrics() string {
	if err := s.beginRead(); err != nil {
		return ""
	}
	defer s.endRead()
	return s.db.Metrics().String()
}
