package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"subidx/internal/loglist"
	"subidx/internal/server"
	"subidx/internal/store"
	"subidx/internal/tailer"
)

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = cmdServe(os.Args[2:])
	case "tail":
		err = cmdTail(os.Args[2:])
	case "stats":
		err = cmdStats(os.Args[2:])
	case "version":
		fmt.Println("subidx 0.1.0")
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		log.Fatal(err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: subidx <serve|tail|stats|version>")
}

func cmdStats(args []string) error {
	fs := flag.NewFlagSet("stats", flag.ExitOnError)
	dir := fs.String("store", "./data", "store directory")
	recount := fs.Bool("recount", false, "rebuild counters and total from a full scan")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := store.Open(*dir)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	if *recount {
		total, err := st.Recount()
		if err != nil {
			return err
		}
		fmt.Printf("recounted records: %d\n", total)
	}
	total, err := st.Total()
	if err != nil {
		return err
	}
	top, err := st.Top(10)
	if err != nil {
		return err
	}
	fmt.Printf("records: %d\n", total)
	for _, ac := range top {
		fmt.Printf("%8d  %s\n", ac.Count, ac.Apex)
	}
	return st.Close()
}

type commonConfig struct {
	storeDir      string
	interval      time.Duration
	window        int64
	headStart     int64
	blockCache    int64
	seenCache     int
	flushInterval time.Duration
	syncWrites    bool
	batchDelay    time.Duration
	pprofAddr     string
}

func addCommon(fs *flag.FlagSet) *commonConfig {
	c := &commonConfig{}
	fs.StringVar(&c.storeDir, "store", "./data", "store directory")
	fs.DurationVar(&c.interval, "poll-interval", 3*time.Second, "base STH poll interval")
	fs.Int64Var(&c.window, "window", 512, "get-entries window size")
	fs.Int64Var(&c.headStart, "head-start", 0, "on a fresh store, start each log this many entries back from its head instead of index 0")
	fs.Int64Var(&c.blockCache, "block-cache", store.DefaultBlockCacheBytes>>20, "pebble block cache in MiB (0 keeps this default)")
	fs.IntVar(&c.seenCache, "seen-cache", store.DefaultSeenCacheSlots, "zero-GC dedup cache slots (power of two; 24 bytes per slot)")
	fs.DurationVar(&c.flushInterval, "flush-interval", store.DefaultFlushInterval, "max delay before committing a buffered ingest batch")
	fs.BoolVar(&c.syncWrites, "sync", true, "fsync every ingest batch commit (false uses Pebble WAL without per-batch fsync; final Close still syncs)")
	fs.DurationVar(&c.batchDelay, "batch-delay", 0, "pause after each get-entries window; paces a large catch-up so it does not pin the CPU (0 = flat out)")
	fs.StringVar(&c.pprofAddr, "pprof", "", "optional net/http/pprof listen address (e.g. 127.0.0.1:6060; empty disables)")
	return c
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	c := addCommon(fs)
	addr := fs.String("addr", "127.0.0.1:8080", "listen address")
	noTail := fs.Bool("no-tail", false, "disable CT tailers")
	noDrain := fs.Bool("no-drain", false, "skip readonly/retired/rejected log drains")
	rateLimit := fs.Int64("rate-limit", 1000, "requests per rolling 24h per IP")
	maxResults := fs.Int("max-results", store.DefaultScanLimit, "max results buffered per search query")
	allowedHosts := fs.String("allowed-hosts", "", "comma-separated Host values to accept (default: localhost, 127.0.0.1, ::1)")
	corsOrigins := fs.String("cors-origins", "", "comma-separated browser origins allowed to call the API (e.g. https://you.vercel.app)")
	trustedHops := fs.Int("trusted-proxy-hops", 0, "trusted proxies in front (0 = ignore X-Forwarded-For)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *trustedHops < 0 || *rateLimit <= 0 || *maxResults <= 0 {
		return fmt.Errorf("invalid config")
	}

	if c.pprofAddr != "" {
		go func() {
			log.Printf("pprof listening on %s", c.pprofAddr)
			if err := http.ListenAndServe(c.pprofAddr, nil); err != nil {
				log.Printf("pprof server: %v", err)
			}
		}()
	}
	st, err := store.Open(
		c.storeDir,
		store.WithBlockCache(c.blockCache<<20),
		store.WithSeenCache(c.seenCache),
		store.WithFlushInterval(c.flushInterval),
		store.WithNoSync(!c.syncWrites),
	)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tailerDone := make(chan struct{})
	if !*noTail {
		go func() {
			defer close(tailerDone)
			runTailers(ctx, st, c, !*noDrain)
		}()
	}

	var hosts []string
	for _, h := range strings.Split(*allowedHosts, ",") {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	var origins []string
	for _, o := range strings.Split(*corsOrigins, ",") {
		if o = strings.TrimSpace(o); o != "" {
			origins = append(origins, o)
		}
	}

	hub := server.NewHub()
	st.OnNew = func(r store.Record) {
		hub.Broadcast(server.FeedEvent{Apex: r.Apex, Sub: r.Sub, FirstSeen: r.FirstSeen, Seq: r.Seq})
	}
	stop := make(chan struct{})

	srv := &server.Server{
		Store:        st,
		Limiter:      server.NewLimiter(*rateLimit, 24*time.Hour),
		TrustedHops:  *trustedHops,
		RateLimit:    *rateLimit,
		MaxResults:   *maxResults,
		AllowedHosts: hosts,
		CORSOrigins:  origins,
		Hub:          hub,
		Stop:         stop,
		ReadyFn: func() bool {
			_, err := st.Total()
			return err == nil
		},
	}
	srv.Limiter.StartSweeper(ctx.Done())

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    8192,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- httpSrv.ListenAndServe() }()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			return err
		}
	case s := <-sig:
		log.Printf("received %s, shutting down", s)
	}
	close(stop)
	hub.Close()
	shutdownCtx, sc := context.WithTimeout(context.Background(), 30*time.Second)
	defer sc()
	httpSrv.Shutdown(shutdownCtx)
	cancel()
	select {
	case <-tailerDone:
	case <-time.After(10 * time.Second):
		log.Printf("timed out waiting for tailers to stop")
	}
	return st.Close()
}

func cmdTail(args []string) error {
	fs := flag.NewFlagSet("tail", flag.ExitOnError)
	c := addCommon(fs)
	noDrain := fs.Bool("no-drain", false, "skip readonly/retired/rejected log drains")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if c.pprofAddr != "" {
		go func() {
			log.Printf("pprof listening on %s", c.pprofAddr)
			if err := http.ListenAndServe(c.pprofAddr, nil); err != nil {
				log.Printf("pprof server: %v", err)
			}
		}()
	}
	st, err := store.Open(
		c.storeDir,
		store.WithBlockCache(c.blockCache<<20),
		store.WithSeenCache(c.seenCache),
		store.WithFlushInterval(c.flushInterval),
		store.WithNoSync(!c.syncWrites),
	)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		cancel()
	}()
	runTailers(ctx, st, c, !*noDrain)
	return st.Close()
}

func runTailers(ctx context.Context, st *store.Store, c *commonConfig, drain bool) {
	t := &tailer.Tailer{Store: st, Interval: c.interval, Window: c.window, Drain: drain, HeadStart: c.headStart, BatchDelay: c.batchDelay}
	for {
		logs, complete, err := loglist.FetchAll(ctx, nil)
		if err == nil {
			t.Sync(ctx, logs, complete)
			log.Printf("loglist sync: %d logs known (complete=%v)", len(logs), complete)
		} else {
			log.Printf("loglist fetch failed: %v", err)
		}
		select {
		case <-ctx.Done():
			t.Wait()
			return
		case <-time.After(time.Hour):
		}
	}
}
