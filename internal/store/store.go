// Package store implements the on-disk subdomain index on top of
// Pebble: a single-writer ingest loop, crash-safe watermarks committed
// atomically with records, and scan/top queries.
package store

import (
	"bytes"
	"container/heap"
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
// earliest FirstSeen timestamp stored for that key. It contains zero Go
// pointers so the garbage collector skips the entire backing slice.
type seenEntry struct {
	h1        uint64
	h2        uint64
	firstSeen int64
}

// seenTable is a 4-way set-associative fixed-size hash table. Each bucket holds
// 4 entries in move-to-front order so hot keys stay pinned without ever wiping
// the cache or triggering GC scans.
type seenTable struct {
	slots []seenEntry
	mask  uint64
}

func newSeenTable(size int) seenTable {
	if size < 1024 {
		size = 1024
	}
	// Round down to a power of two (minimum 4 for 4-way buckets).
	n := 4
	for n<<1 <= size {
		n <<= 1
	}
	return seenTable{
		slots: make([]seenEntry, n),
		mask:  uint64(n - 4), // 4-way bucket base index (low 2 bits are 0)
	}
}

func (t *seenTable) reset() {
	clear(t.slots)
}

func keyHash128(apex, sub string) (uint64, uint64) {
	// h1: xxhash64 over apex + 0x00 + sub (stack buffer avoids heap alloc).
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
		_, _ = d.WriteString(apex)
		_, _ = d.Write([]byte{0})
		_, _ = d.WriteString(sub)
		h1 = d.Sum64()
	}
	// h2: independent 64-bit FNV-1a over reversed order (sub + 0x01 + apex)
	// followed by SplitMix64 finalizer for full bit avalanche.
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

// lookup returns (firstSeen, true) if (h1, h2) is present in its 4-way bucket
// and promotes a hit to way 0.
func (t *seenTable) lookup(h1, h2 uint64) (int64, bool) {
	if len(t.slots) == 0 {
		return 0, false
	}
	idx := h1 & t.mask
	b := t.slots[idx : idx+4 : idx+4]
	if b[0].firstSeen != 0 && b[0].h1 == h1 && b[0].h2 == h2 {
		return b[0].firstSeen, true
	}
	for k := 1; k < 4; k++ {
		if b[k].firstSeen != 0 && b[k].h1 == h1 && b[k].h2 == h2 {
			e := b[k]
			b[k] = b[0]
			b[0] = e
			return e.firstSeen, true
		}
	}
	return 0, false
}

// put inserts or updates (h1, h2, firstSeen) at way 0 of its 4-way bucket.
func (t *seenTable) put(h1, h2 uint64, firstSeen int64) {
	if len(t.slots) == 0 || firstSeen <= 0 {
		return
	}
	idx := h1 & t.mask
	b := t.slots[idx : idx+4 : idx+4]
	for k := 0; k < 4; k++ {
		if b[k].firstSeen == 0 || (b[k].h1 == h1 && b[k].h2 == h2) {
			if k > 0 {
				copy(b[1:k+1], b[0:k])
			}
			b[0] = seenEntry{h1: h1, h2: h2, firstSeen: firstSeen}
			return
		}
	}
	// All 4 ways occupied: shift down and place new entry at way 0.
	b[3] = b[2]
	b[2] = b[1]
	b[1] = b[0]
	b[0] = seenEntry{h1: h1, h2: h2, firstSeen: firstSeen}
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
	// stored name, just before the surrounding batch commits. A crash
	// between the call and the commit can lose that record, which is
	// acceptable for ephemeral notification consumers (the live feed);
	// it must not block or panic.
	OnNew func(r Record)

	flushInterval time.Duration
	commitOpts    *pebble.WriteOptions

	// pendingRecords tracks only keys written in the current uncommitted
	// batch (cleared on every flush). seen holds committed and pending keys
	// in a large pointer-free 4-way hash table so Go GC skips it completely.
	pendingRecords map[string]*recState
	seen           seenTable
	pendingCounts  map[string]uint64
	prevCounts     map[string]uint64
	dirtyCounts    map[string]struct{}
	pendingWM      map[string]int64
	wmHigh         map[string]int64
	pendingTotal   uint64
	totalBase      uint64
	totalDirty     bool
	keyBuf         []byte
	auxKeyBuf      []byte
	lookupIter     *pebble.Iterator

	// Counters since process start: records that reached apply(), how many
	// of them were new to the store, and how many were already stored. The
	// gap between the first two is the duplicate rate, which says whether
	// catch-up is downloading data the store already holds.
	ingestCalls atomic.Uint64
	ingestNew   atomic.Uint64
	ingestDup   atomic.Uint64
}

// Pebble's own defaults (8 MB block cache, 4 MB memtables) assume a store
// that fits in memory. subidx holds a multi-GB store behind per-name point
// lookups, so both are raised here: a small cache turns every lookup into a
// disk read plus a decompress, and small memtables flush constantly. The
// cache is sized to keep every file's index and filter blocks resident
// while leaving room under a 1 GB container limit (see -block-cache).
const (
	DefaultBlockCacheBytes int64         = 128 << 20
	DefaultMemTableBytes   uint64        = 64 << 20
	DefaultSeenCacheSlots  int           = 1 << 16
	DefaultFlushInterval   time.Duration = 40 * time.Millisecond
)

// maxDedupCache bounds how many apex counters the ingest loop keeps in memory
// across flushes.
const maxDedupCache = 1 << 18

// Options tunes the embedded Pebble instance and ingest loop.
type Options struct {
	BlockCacheBytes int64
	MemTableBytes   uint64
	SeenCacheSlots  int
	FlushInterval   time.Duration
	NoSync          bool
}

// Option mutates Options; pass to Open.
type Option func(*Options)

// WithBlockCache sets the block cache size in bytes. Values <= 0 are ignored.
func WithBlockCache(bytes int64) Option {
	return func(o *Options) {
		if bytes > 0 {
			o.BlockCacheBytes = bytes
		}
	}
}

// WithMemTable sets the steady-state memtable size in bytes. Values <= 0 are ignored.
func WithMemTable(bytes uint64) Option {
	return func(o *Options) {
		if bytes > 0 {
			o.MemTableBytes = bytes
		}
	}
}

// WithSeenCache sets the zero-GC dedup cache size in slots. Values <= 0 are ignored.
func WithSeenCache(slots int) Option {
	return func(o *Options) {
		if slots > 0 {
			o.SeenCacheSlots = slots
		}
	}
}

// WithFlushInterval sets the max delay before committing a buffered batch.
// Values <= 0 are ignored.
func WithFlushInterval(d time.Duration) Option {
	return func(o *Options) {
		if d > 0 {
			o.FlushInterval = d
		}
	}
}

// WithNoSync toggles whether regular ingest commits skip per-batch fsync.
// Close and Recount always sync regardless of this setting.
func WithNoSync(noSync bool) Option {
	return func(o *Options) {
		o.NoSync = noSync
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
	// Enable 8-bit Bloom filters on every LSM level (~2% FP rate, ~20% smaller
	// than 10-bit so 300M+ keys' filters stay resident in the block cache).
	var levels [7]pebble.LevelOptions
	for i := range levels {
		levels[i].FilterPolicy = bloom.FilterPolicy(8)
		levels[i].FilterType = pebble.TableFilter
	}
	pOpts := &pebble.Options{
		CacheSize:                 o.BlockCacheBytes,
		MemTableSize:              o.MemTableBytes,
		MaxOpenFiles:              safeMaxOpenFiles(2000),
		Levels:                    levels,
		DisableWAL:                  o.NoSync,
		MemTableStopWritesThreshold: 4,
		L0CompactionThreshold:       12,
		L0CompactionFileThreshold:   1000,
	}
	// Disable read-triggered compaction sampling on every point lookup.
	pOpts.Experimental.ReadSamplingMultiplier = -1
	db, err := pebble.Open(dir, pOpts)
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
		prevCounts:     make(map[string]uint64),
		dirtyCounts:    make(map[string]struct{}),
		pendingWM:      make(map[string]int64),
		wmHigh:         make(map[string]int64),
		keyBuf:         make([]byte, 0, 256),
		auxKeyBuf:      make([]byte, 0, 256),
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

func (s *Store) closeLookupIter() {
	if s.lookupIter != nil {
		_ = s.lookupIter.Close()
		s.lookupIter = nil
	}
}

// lookup performs an exact-key lookup using a reusable Pebble iterator with
// UseL6Filters enabled. Pebble v2's db.Get hardcodes UseL6Filters=false,
// which ignores all L6 Bloom filters and forces disk reads on every new key.
// The returned slice is only valid until the next lookup or closeLookupIter.
func (s *Store) lookup(key []byte) ([]byte, bool, error) {
	if s.lookupIter == nil {
		it, err := s.db.NewIter(&pebble.IterOptions{
			UseL6Filters: true,
			KeyTypes:     pebble.IterKeyTypePointsOnly,
		})
		if err != nil {
			return nil, false, err
		}
		s.lookupIter = it
	}
	if s.lookupIter.SeekPrefixGE(key) && bytes.Equal(s.lookupIter.Key(), key) {
		return s.lookupIter.Value(), true, nil
	}
	if err := s.lookupIter.Error(); err != nil {
		s.closeLookupIter()
		return nil, false, err
	}
	return nil, false, nil
}

func (s *Store) ingestLoop() {
	defer close(s.done)
	defer s.closeLookupIter()
	batch := s.db.NewBatch()
	pending := 0
	defer batch.Close()
	hasDirty := func() bool {
		return batch.Count() > 0 || len(s.pendingWM) > 0 || len(s.dirtyCounts) > 0 || s.totalDirty
	}
	flushWith := func(wopts *pebble.WriteOptions) error {
		if !hasDirty() {
			return nil
		}
		s.closeLookupIter()
		var numBuf [8]byte
		for apex := range s.dirtyCounts {
			binary.BigEndian.PutUint64(numBuf[:], s.pendingCounts[apex])
			s.auxKeyBuf = append(s.auxKeyBuf[:0], pfxCount)
			s.auxKeyBuf = append(s.auxKeyBuf, apex...)
			if err := batch.Set(s.auxKeyBuf, numBuf[:], nil); err != nil {
				return err
			}
		}
		if s.totalDirty {
			binary.BigEndian.PutUint64(numBuf[:], s.totalBase+s.pendingTotal)
			s.auxKeyBuf = append(s.auxKeyBuf[:0], pfxMeta, 0x00)
			s.auxKeyBuf = append(s.auxKeyBuf, "total"...)
			if err := batch.Set(s.auxKeyBuf, numBuf[:], nil); err != nil {
				return err
			}
		}
		binary.BigEndian.PutUint64(numBuf[:], s.seq)
		s.auxKeyBuf = append(s.auxKeyBuf[:0], pfxMeta, 0x00)
		s.auxKeyBuf = append(s.auxKeyBuf, "seq"...)
		if err := batch.Set(s.auxKeyBuf, numBuf[:], nil); err != nil {
			return err
		}
		for id, n := range s.pendingWM {
			binary.BigEndian.PutUint64(numBuf[:], uint64(n))
			s.auxKeyBuf = append(s.auxKeyBuf[:0], pfxMeta, 0x00)
			s.auxKeyBuf = append(s.auxKeyBuf, "wm/"...)
			s.auxKeyBuf = append(s.auxKeyBuf, id...)
			if err := batch.Set(s.auxKeyBuf, numBuf[:], nil); err != nil {
				return err
			}
		}
		if err := batch.Commit(wopts); err != nil {
			s.seen.reset()
			return err
		}
		clear(s.pendingRecords)
		if len(s.pendingCounts) > maxDedupCache/2 {
			s.prevCounts = s.pendingCounts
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
		wrote, err := s.apply(batch, r)
		if err != nil {
			log.Printf("store apply %s/%s: %v", r.Apex, r.Sub, err)
			return
		}
		if wrote {
			pending++
			if pending >= 4096 {
				if err := flush(); err != nil {
					log.Printf("store flush: %v", err)
				}
			}
		}
	}
	handle := func(op ingestOp) {
		if op.recount != nil {
			s.closeLookupIter()
			total, err := s.recountInLoop(func() error { return flushWith(s.commitOpts) }, batch)
			op.recount <- recountResult{total: total, err: err}
			return
		}
		if len(op.batch) > 0 {
			for i := range op.batch {
				applyOne(op.batch[i])
			}
			if len(s.ch) == 0 {
				s.closeLookupIter()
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
		if timerCh == nil && hasDirty() {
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
			// Drain whatever is already queued so a shutdown loses no
			// accepted writes, then sync-flush and stop. The channel is never
			// closed; late senders are turned away by the closed flag.
			for {
				select {
				case op := <-s.ch:
					handle(op)
				default:
					if err := flushWith(s.commitOpts); err != nil {
						log.Printf("store final flush: %v", err)
					}
					if s.commitOpts == pebble.NoSync {
						_ = s.db.Flush()
					}
					return
				}
			}
		case op := <-s.ch:
			handle(op)
			if !hasDirty() {
				disarmTimer()
			} else {
				armTimer()
			}
		case <-timerCh:
			timerCh = nil
			if hasDirty() {
				if err := flush(); err != nil {
					log.Printf("store flush: %v", err)
				}
			}
		}
	}
}

type recState struct {
	firstSeen int64
	source    byte
	seq       uint64
}

func (s *Store) apply(batch *pebble.Batch, r Record) (bool, error) {
	s.ingestCalls.Add(1)

	// Fast path: check pointer-free 4-way seenTable before touching Go maps
	// or Pebble. Only skips when incoming FirstSeen >= known earliest FirstSeen.
	h1, h2 := keyHash128(r.Apex, r.Sub)
	if fs, ok := s.seen.lookup(h1, h2); ok && fs <= r.FirstSeen {
		s.ingestDup.Add(1)
		return false, nil
	}

	s.keyBuf = append(s.keyBuf[:0], r.Apex...)
	s.keyBuf = append(s.keyBuf, 0x00)
	s.keyBuf = append(s.keyBuf, r.Sub...)
	rkBytes := s.keyBuf

	st, known := s.pendingRecords[string(rkBytes)]
	if !known {
		existing, found, err := s.lookup(rkBytes)
		if err != nil {
			return false, err
		}
		if !found || len(existing) < 17 {
			st = nil
		} else {
			st = &recState{
				firstSeen: int64(binary.BigEndian.Uint64(existing[:8])),
				source:    existing[8],
				seq:       binary.BigEndian.Uint64(existing[9:17]),
			}
		}
	}
	if st == nil {
		s.ingestNew.Add(1)
		s.seq++
		ns := &recState{firstSeen: r.FirstSeen, source: r.Source, seq: s.seq}
		s.pendingRecords[string(rkBytes)] = ns
		s.seen.put(h1, h2, r.FirstSeen)
		var valBuf [17]byte
		encodeValueInto(valBuf[:], ns.firstSeen, ns.source, ns.seq)
		if err := batch.Set(rkBytes, valBuf[:], nil); err != nil {
			return false, err
		}
		cn := s.pendingCount(r.Apex)
		s.pendingCounts[r.Apex] = cn + 1
		s.dirtyCounts[r.Apex] = struct{}{}
		s.pendingTotal++
		s.totalDirty = true
		if s.OnNew != nil {
			s.OnNew(Record{Apex: r.Apex, Sub: r.Sub, FirstSeen: ns.firstSeen, Source: ns.source, Seq: ns.seq})
		}
		return true, nil
	}
	s.ingestDup.Add(1)
	if st.firstSeen <= r.FirstSeen {
		s.seen.put(h1, h2, st.firstSeen)
		return false, nil
	}
	st.firstSeen = r.FirstSeen
	s.pendingRecords[string(rkBytes)] = st
	s.seen.put(h1, h2, r.FirstSeen)
	var valBuf [17]byte
	encodeValueInto(valBuf[:], r.FirstSeen, st.source, st.seq)
	if err := batch.Set(rkBytes, valBuf[:], nil); err != nil {
		return false, err
	}
	return true, nil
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
	if n, ok := s.prevCounts[apex]; ok {
		s.pendingCounts[apex] = n
		return n
	}
	s.auxKeyBuf = append(s.auxKeyBuf[:0], pfxCount)
	s.auxKeyBuf = append(s.auxKeyBuf, apex...)
	v, found, err := s.lookup(s.auxKeyBuf)
	if err != nil || !found {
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
	return s.db.Set(metaKey("wm/"+logID), buf[:], s.commitOpts)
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
			if err := rcBatch.Commit(s.commitOpts); err != nil {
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
	if err := rcBatch.Commit(s.commitOpts); err != nil {
		return 0, err
	}
	s.totalBase = total
	s.pendingTotal = 0
	// Unlike flush, a recount replaces every counter wholesale, so all
	// caches are invalid afterwards and must go.
	s.pendingCounts = make(map[string]uint64)
	s.prevCounts = make(map[string]uint64)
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

func encodeValueInto(v []byte, firstSeen int64, source byte, seq uint64) {
	binary.BigEndian.PutUint64(v[:8], uint64(firstSeen))
	v[8] = source
	binary.BigEndian.PutUint64(v[9:17], seq)
}
