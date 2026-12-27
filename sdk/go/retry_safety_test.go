package trajectdb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDefaultRetryConfigMatchesPythonAndTypeScript(t *testing.T) {
	cli, err := NewClient(ClientConfig{BaseURL: "http://127.0.0.1:4318"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()
	if cli.maxRetries != 3 {
		t.Fatalf("default maxRetries = %d, want 3", cli.maxRetries)
	}
	if cli.backoffMax != 10*time.Second {
		t.Fatalf("default backoffMax = %v, want 10s", cli.backoffMax)
	}

	noRetry, err := NewClient(ClientConfig{BaseURL: "http://127.0.0.1:4318", DisableRetries: true})
	if err != nil {
		t.Fatalf("NewClient(DisableRetries): %v", err)
	}
	defer noRetry.Close()
	if noRetry.maxRetries != 0 {
		t.Fatalf("DisableRetries maxRetries = %d, want 0", noRetry.maxRetries)
	}
}

func TestSlowFirstAttemptThen409ThenReplayCommitsOnce(t *testing.T) {
	var mu sync.Mutex
	var keys []string
	commits := 0
	inflight := map[string]bool{}
	done := map[string][]byte{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		key := r.Header.Get("Idempotency-Key")

		mu.Lock()
		keys = append(keys, key)
		if body, ok := done[key]; ok {
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Idempotency-Replayed", "true")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
			return
		}
		if inflight[key] {
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "0.05")
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"write already in flight"}`))
			return
		}
		inflight[key] = true
		mu.Unlock()

		// Slow first commit so the client times out while the server is still working.
		time.Sleep(240 * time.Millisecond)

		mu.Lock()
		commits++
		respBody, _ := json.Marshal(map[string]any{"accepted": 1, "commits": commits})
		done[key] = respBody
		delete(inflight, key)
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(respBody)
	}))
	defer srv.Close()

	cli, err := NewClient(ClientConfig{
		BaseURL:     srv.URL,
		Timeout:     100 * time.Millisecond,
		MaxRetries:  5,
		BackoffBase: 40 * time.Millisecond,
		BackoffMax:  200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	res, err := cli.IngestSpan(context.Background(), map[string]any{
		"trace_id": NewTraceID(),
		"span_id":  NewSpanID(),
		"name":     "slow_go_op",
	})
	if err != nil {
		t.Fatalf("IngestSpan failed: %v", err)
	}
	if res["accepted"] != json.Number("1") {
		t.Fatalf("unexpected response: %+v", res)
	}

	mu.Lock()
	gotKeys := append([]string(nil), keys...)
	gotCommits := commits
	mu.Unlock()

	if gotCommits != 1 {
		t.Fatalf("commits = %d, want 1", gotCommits)
	}
	if len(gotKeys) < 3 {
		t.Fatalf("expected timeout -> 409 -> replay (>=3 attempts), got %d: %v", len(gotKeys), gotKeys)
	}
	for i, k := range gotKeys {
		if k == "" || k != gotKeys[0] {
			t.Fatalf("attempt %d key = %q, want %q", i, k, gotKeys[0])
		}
	}
}

func TestExhausted409ReturnsAmbiguousWriteError(t *testing.T) {
	var mu sync.Mutex
	var seenKeys []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		mu.Lock()
		seenKeys = append(seenKeys, r.Header.Get("Idempotency-Key"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "0.02")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"still in flight"}`))
	}))
	defer srv.Close()

	cli, err := NewClient(ClientConfig{
		BaseURL:     srv.URL,
		Timeout:     2 * time.Second,
		MaxRetries:  2,
		BackoffBase: 20 * time.Millisecond,
		BackoffMax:  100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	_, err = cli.IngestSpan(context.Background(), map[string]any{
		"trace_id": NewTraceID(),
		"span_id":  NewSpanID(),
		"name":     "stuck_409",
	})
	var amb *AmbiguousWriteError
	if !errors.As(err, &amb) {
		t.Fatalf("expected *AmbiguousWriteError, got %T: %v", err, err)
	}

	mu.Lock()
	gotKeys := append([]string(nil), seenKeys...)
	mu.Unlock()
	if len(gotKeys) != 3 || gotKeys[0] == "" {
		t.Fatalf("want 3 keyed attempts, got %v", gotKeys)
	}
	if amb.IdempotencyKey != gotKeys[0] || amb.Status != http.StatusConflict || amb.Path != "/api/v1/spans" {
		t.Fatalf("unexpected AmbiguousWriteError: %+v (want key %q)", amb, gotKeys[0])
	}
}

func TestPlain409WithoutRetryAfterIsNotRetried(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"duplicate resource"}`))
	}))
	defer srv.Close()

	cli, err := NewClient(ClientConfig{BaseURL: srv.URL, MaxRetries: 3, BackoffBase: 10 * time.Millisecond})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	_, err = cli.IngestSpan(context.Background(), map[string]any{"trace_id": NewTraceID(), "name": "dup"})
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) || httpErr.Status != http.StatusConflict {
		t.Fatalf("expected *HTTPError 409, got %T: %v", err, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("plain 409 without Retry-After retried %d times, want 1", calls.Load())
	}
}

func TestSentTimeoutExhaustedReturnsAmbiguousWriteError(t *testing.T) {
	var mu sync.Mutex
	var seenKeys []string
	unblock := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		mu.Lock()
		seenKeys = append(seenKeys, r.Header.Get("Idempotency-Key"))
		mu.Unlock()
		select {
		case <-unblock:
		case <-r.Context().Done():
		}
	}))
	defer func() {
		close(unblock)
		srv.Close()
	}()

	cli, err := NewClient(ClientConfig{
		BaseURL:     srv.URL,
		Timeout:     60 * time.Millisecond,
		MaxRetries:  1,
		BackoffBase: 15 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	_, err = cli.IngestSpan(context.Background(), map[string]any{"trace_id": NewTraceID(), "name": "lost"})
	var amb *AmbiguousWriteError
	if !errors.As(err, &amb) {
		t.Fatalf("expected *AmbiguousWriteError, got %T: %v", err, err)
	}
	mu.Lock()
	gotKeys := append([]string(nil), seenKeys...)
	mu.Unlock()
	if len(gotKeys) != 2 || amb.IdempotencyKey != gotKeys[0] || amb.Err == nil {
		t.Fatalf("unexpected AmbiguousWriteError %+v for keys %v", amb, gotKeys)
	}
}

func TestPresendConnectionRefusedIsNotAmbiguous(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	cli, err := NewClient(ClientConfig{
		BaseURL:        "http://" + addr,
		Timeout:        500 * time.Millisecond,
		DisableRetries: true,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	_, err = cli.IngestSpan(context.Background(), map[string]any{"trace_id": NewTraceID(), "name": "refused"})
	if err == nil {
		t.Fatalf("expected connection error")
	}
	var amb *AmbiguousWriteError
	if errors.As(err, &amb) {
		t.Fatalf("pre-send connection refused must not return AmbiguousWriteError: %v", err)
	}
}

func TestNonAllowlistedPostIsNotAutoRetried(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"busy"}`))
	}))
	defer srv.Close()

	cli, err := NewClient(ClientConfig{BaseURL: srv.URL, MaxRetries: 3, BackoffBase: 10 * time.Millisecond})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	_, err = cli.doRaw(context.Background(), http.MethodPost, "/api/v1/custom/unlisted", []byte(`{}`))
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) || httpErr.Status != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 HTTPError, got %T: %v", err, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("non-allowlisted POST retried %d times, want 1", calls.Load())
	}
}

func TestParseRetryAfterHTTPDateAndCap(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	future5s := now.Add(5 * time.Second).Format(http.TimeFormat)
	future1h := now.Add(time.Hour).Format(http.TimeFormat)
	past10s := now.Add(-10 * time.Second).Format(http.TimeFormat)

	if d, ok := ParseRetryAfter("1.5", 10*time.Second, now); !ok || d != 1500*time.Millisecond {
		t.Fatalf("delta-seconds = (%v, %v), want (1.5s, true)", d, ok)
	}
	if d, ok := ParseRetryAfter("999", 10*time.Second, now); !ok || d != 10*time.Second {
		t.Fatalf("capped delta-seconds = (%v, %v), want (10s, true)", d, ok)
	}
	if d, ok := ParseRetryAfter(future5s, 10*time.Second, now); !ok || d != 5*time.Second {
		t.Fatalf("http-date 5s = (%v, %v), want (5s, true)", d, ok)
	}
	if d, ok := ParseRetryAfter(future1h, 10*time.Second, now); !ok || d != 10*time.Second {
		t.Fatalf("capped http-date = (%v, %v), want (10s, true)", d, ok)
	}
	if d, ok := ParseRetryAfter(past10s, 10*time.Second, now); !ok || d != 0 {
		t.Fatalf("past http-date = (%v, %v), want (0, true)", d, ok)
	}
	if _, ok := ParseRetryAfter("-5", 10*time.Second, now); ok {
		t.Fatalf("negative Retry-After must not parse")
	}
	if _, ok := ParseRetryAfter("not-a-date", 10*time.Second, now); ok {
		t.Fatalf("invalid Retry-After must not parse")
	}

	// End-to-end against mock server returning far-future HTTP-date Retry-After: must cap at BackoffMax!
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		if attempts.Add(1) == 1 {
			w.Header().Set("Retry-After", time.Now().UTC().Add(time.Hour).Format(http.TimeFormat))
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limited"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"accepted":1}`))
	}))
	defer srv.Close()

	cli, err := NewClient(ClientConfig{
		BaseURL:     srv.URL,
		MaxRetries:  2,
		BackoffBase: 10 * time.Millisecond,
		BackoffMax:  80 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	t0 := time.Now()
	res, err := cli.IngestSpan(context.Background(), map[string]any{"trace_id": NewTraceID(), "name": "cap"})
	elapsed := time.Since(t0)
	if err != nil || res["accepted"] != json.Number("1") {
		t.Fatalf("IngestSpan failed: res=%+v err=%v", res, err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("attempts = %d, want 2", attempts.Load())
	}
	if elapsed < 50*time.Millisecond || elapsed > time.Second {
		t.Fatalf("Retry-After cap elapsed = %v, want ~80ms", elapsed)
	}
}

func TestBatchSpanProcessorFailureCountersCallbacksAndBoundedShutdown(t *testing.T) {
	var mu sync.Mutex
	var dropped []map[string]any
	var failedBatches [][]map[string]any
	var failedErrs []error

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"server boom"}`))
	}))
	defer failSrv.Close()

	cli, err := NewClient(ClientConfig{
		BaseURL:            failSrv.URL,
		DisableRetries:     true,
		BatchExport:        true,
		BatchSize:          10,
		BatchFlushInterval: time.Minute,
		MaxQueueSize:       2,
		OnDrop: func(sp map[string]any) {
			mu.Lock()
			dropped = append(dropped, sp)
			mu.Unlock()
		},
		OnExportError: func(batch []map[string]any, err error) {
			mu.Lock()
			failedBatches = append(failedBatches, batch)
			failedErrs = append(failedErrs, err)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	if !cli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "s1"}) {
		t.Fatalf("enqueue 1 must succeed")
	}
	if !cli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "s2"}) {
		t.Fatalf("enqueue 2 must succeed")
	}
	if cli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "s3"}) {
		t.Fatalf("enqueue 3 must return false when MaxQueueSize=2")
	}
	if cli.DroppedSpans() != 1 {
		t.Fatalf("DroppedSpans = %d, want 1", cli.DroppedSpans())
	}

	if err := cli.BatchProcessor.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if cli.FailedSpans() != 2 || cli.DroppedSpans() != 1 || cli.BatchProcessor.ExportedSpans() != 0 {
		t.Fatalf("counters: failed=%d dropped=%d exported=%d, want 2/1/0",
			cli.FailedSpans(), cli.DroppedSpans(), cli.BatchProcessor.ExportedSpans())
	}
	mu.Lock()
	gotDropped := len(dropped)
	gotErrs := len(failedErrs)
	gotBatchLen := 0
	if len(failedBatches) > 0 {
		gotBatchLen = len(failedBatches[0])
	}
	mu.Unlock()
	if gotDropped != 1 || gotErrs != 1 || gotBatchLen != 2 {
		t.Fatalf("callbacks: dropped=%d errs=%d batchLen=%d, want 1/1/2", gotDropped, gotErrs, gotBatchLen)
	}

	// Bounded shutdown against a hanging server
	arrived := make(chan struct{}, 1)
	unblock := make(chan struct{})
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		select {
		case arrived <- struct{}{}:
		default:
		}
		select {
		case <-unblock:
		case <-r.Context().Done():
		}
	}))
	defer func() {
		close(unblock)
		slowSrv.Close()
	}()

	var slowErrCount atomic.Int32
	slowCli, err := NewClient(ClientConfig{
		BaseURL:            slowSrv.URL,
		Timeout:            15 * time.Second,
		MaxRetries:         3,
		BatchExport:        true,
		BatchSize:          1,
		BatchFlushInterval: 50 * time.Millisecond,
		OnExportError: func(_ []map[string]any, _ error) {
			slowErrCount.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("NewClient(slow): %v", err)
	}
	defer slowCli.Close()

	if !slowCli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "hang"}) {
		t.Fatalf("enqueue hang span failed")
	}
	select {
	case <-arrived:
	case <-time.After(2 * time.Second):
		t.Fatalf("slow server never received batch request")
	}

	t0 := time.Now()
	if err := slowCli.BatchProcessor.Shutdown(200 * time.Millisecond); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	elapsed := time.Since(t0)
	if elapsed > time.Second {
		t.Fatalf("Shutdown took too long against slow server: %v", elapsed)
	}
	if slowCli.FailedSpans() < 1 || slowErrCount.Load() < 1 {
		t.Fatalf("expected failed span count and callback on aborted shutdown, got failed=%d cb=%d",
			slowCli.FailedSpans(), slowErrCount.Load())
	}
	if slowCli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "after_close"}) {
		t.Fatalf("Enqueue after Shutdown must return false")
	}
	if slowCli.DroppedSpans() != 1 {
		t.Fatalf("DroppedSpans after post-close enqueue = %d, want 1", slowCli.DroppedSpans())
	}
}

func TestInt64LosslessDecodeAndReFilter(t *testing.T) {
	var storedStartNs string
	var lastQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/spans" {
			var m map[string]any
			if err := unmarshalJSONLossless(body, &m); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			storedStartNs = m["start_ns"].(json.Number).String()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(fmt.Sprintf(`{"accepted":1,"start_ns":%s}`, storedStartNs)))
			return
		}
		if r.URL.Path == "/api/v1/query" {
			var q struct {
				Query string `json:"query"`
			}
			_ = json.Unmarshal(body, &q)
			lastQuery = q.Query
			if strings.Contains(q.Query, "WHERE") {
				if strings.Contains(q.Query, "start_ns = "+storedStartNs) {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(fmt.Sprintf(
						`{"columns":["start_ns","u64_max"],"rows":[{"start_ns":%s,"u64_max":18446744073709551615}],"row_count":1}`,
						storedStartNs,
					)))
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"columns":["start_ns","u64_max"],"rows":[],"row_count":0}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(fmt.Sprintf(
				`{"columns":["start_ns","above","i64_min","i64_max","u64_max"],`+
					`"rows":[{"start_ns":%s,"above":9007199254740993,"i64_min":-9223372036854775808,"i64_max":9223372036854775807,"u64_max":18446744073709551615}],`+
					`"row_count":1}`,
				storedStartNs,
			)))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	cli, err := NewClient(ClientConfig{BaseURL: srv.URL, DisableRetries: true})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	const exactNs int64 = 1766000000123456789
	ctx := context.Background()
	ingestResp, err := cli.IngestSpan(ctx, map[string]any{
		"trace_id": NewTraceID(),
		"span_id":  NewSpanID(),
		"name":     "go_ns",
		"start_ns": exactNs,
		"end_ns":   exactNs + 10,
	})
	if err != nil {
		t.Fatalf("IngestSpan: %v", err)
	}
	if storedStartNs != "1766000000123456789" {
		t.Fatalf("wire start_ns = %q, want 1766000000123456789", storedStartNs)
	}
	if got, err := ingestResp["start_ns"].(json.Number).Int64(); err != nil || got != exactNs {
		t.Fatalf("ingest response start_ns = %v (err=%v), want %d", ingestResp["start_ns"], err, exactNs)
	}

	qr, err := cli.Query(ctx, "SELECT start_ns, above, i64_min, i64_max, u64_max FROM t")
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	row := qr.Rows[0]
	if got, err := row["start_ns"].(json.Number).Int64(); err != nil || got != exactNs {
		t.Fatalf("start_ns = %v (err=%v), want %d", row["start_ns"], err, exactNs)
	}
	if got, err := row["above"].(json.Number).Int64(); err != nil || got != 9007199254740993 {
		t.Fatalf("above = %v (err=%v), want 9007199254740993", row["above"], err)
	}
	if got, err := row["i64_min"].(json.Number).Int64(); err != nil || got != -9223372036854775808 {
		t.Fatalf("i64_min = %v (err=%v), want -9223372036854775808", row["i64_min"], err)
	}
	if got, err := row["i64_max"].(json.Number).Int64(); err != nil || got != 9223372036854775807 {
		t.Fatalf("i64_max = %v (err=%v), want 9223372036854775807", row["i64_max"], err)
	}
	if got, err := strconv.ParseUint(row["u64_max"].(json.Number).String(), 10, 64); err != nil || got != 18446744073709551615 {
		t.Fatalf("u64_max = %v (err=%v), want 18446744073709551615", row["u64_max"], err)
	}

	rf, err := cli.Query(ctx, fmt.Sprintf("SELECT start_ns, u64_max FROM t WHERE start_ns = %v", row["start_ns"]))
	if err != nil {
		t.Fatalf("re-filter Query: %v", err)
	}
	if rf.RowCount != 1 || rf.Rows[0]["start_ns"] != json.Number("1766000000123456789") {
		t.Fatalf("re-filter failed (sql=%q): %+v", lastQuery, rf)
	}
}

func TestBatchSpanProcessorMultiBatchBoundedShutdownAgainstSlowServer(t *testing.T) {
	t.Run("ShutdownDuringActiveFlushCancelsRemainingBatches", func(t *testing.T) {
		// Deterministic barrier: Flush() starts batch 1 inside drainAll(). Once
		// batch 1 reaches the server (which blocks until r.Context().Done(), with
		// a 2s safety cap), Shutdown(120ms) fires. A one-shot cancel only aborts
		// batch 1, after which stopCh's final drain would run batches 2..4
		// uncanceled (>= 6s, started == 4). With a persistent rootCtx +
		// shutdownDeadline, batches 2..4 never start.
		var started atomic.Int32
		var firstOnce sync.Once
		batch1Started := make(chan struct{})
		slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadAll(r.Body)
			started.Add(1)
			firstOnce.Do(func() { close(batch1Started) })
			timer := time.NewTimer(2 * time.Second)
			defer timer.Stop()
			select {
			case <-timer.C:
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"accepted":2}`))
			case <-r.Context().Done():
			}
		}))
		defer slowSrv.Close()

		var cbSpans atomic.Int64
		cli, err := NewClient(ClientConfig{
			BaseURL:            slowSrv.URL,
			Timeout:            10 * time.Second,
			MaxRetries:         3,
			BatchExport:        true,
			BatchSize:          2,
			BatchFlushInterval: time.Hour,
			MaxQueueSize:       32,
			OnExportError: func(batch []map[string]any, _ error) {
				cbSpans.Add(int64(len(batch)))
			},
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer cli.Close()

		const totalSpans = 8
		for i := range totalSpans {
			if !cli.EnqueueSpan(map[string]any{
				"trace_id": NewTraceID(),
				"span_id":  NewSpanID(),
				"name":     fmt.Sprintf("active_flush_batch_%d", i),
			}) {
				t.Fatalf("EnqueueSpan %d failed", i)
			}
		}

		flushDone := make(chan struct{})
		go func() {
			_ = cli.BatchProcessor.Flush(context.Background())
			close(flushDone)
		}()
		select {
		case <-batch1Started:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for batch 1 to reach mock server")
		}

		t0 := time.Now()
		if err := cli.BatchProcessor.Shutdown(120 * time.Millisecond); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		elapsed := time.Since(t0)
		<-flushDone

		if elapsed > 400*time.Millisecond {
			t.Fatalf("Shutdown during active Flush exceeded bound: %v (started=%d)", elapsed, started.Load())
		}
		if got := started.Load(); got != 1 {
			t.Fatalf("expected only batch 1 to start before abort, got started=%d", got)
		}
		exported := cli.BatchProcessor.ExportedSpans()
		failed := cli.FailedSpans()
		if exported != 0 || failed != totalSpans || cbSpans.Load() != totalSpans {
			t.Fatalf("unexpected accounting: exported=%d failed=%d cb=%d want exported=0 failed=%d", exported, failed, cbSpans.Load(), totalSpans)
		}
	})

	t.Run("ShutdownZeroTimeoutNeverExportsQueuedBatches", func(t *testing.T) {
		var started atomic.Int32
		slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadAll(r.Body)
			started.Add(1)
			timer := time.NewTimer(300 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"accepted":2}`))
			case <-r.Context().Done():
			}
		}))
		defer slowSrv.Close()

		var cbSpans atomic.Int64
		cli, err := NewClient(ClientConfig{
			BaseURL:            slowSrv.URL,
			Timeout:            10 * time.Second,
			MaxRetries:         3,
			BatchExport:        true,
			BatchSize:          16, // Keep > totalSpans so spans remain queued until Shutdown(0)
			BatchFlushInterval: time.Hour,
			MaxQueueSize:       32,
			OnExportError: func(batch []map[string]any, _ error) {
				cbSpans.Add(int64(len(batch)))
			},
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer cli.Close()

		const totalSpans = 8
		for i := range totalSpans {
			if !cli.EnqueueSpan(map[string]any{
				"trace_id": NewTraceID(),
				"span_id":  NewSpanID(),
				"name":     fmt.Sprintf("zero_timeout_batch_%d", i),
			}) {
				t.Fatalf("EnqueueSpan %d failed", i)
			}
		}

		t0 := time.Now()
		if err := cli.BatchProcessor.Shutdown(0); err != nil {
			t.Fatalf("Shutdown(0): %v", err)
		}
		elapsed := time.Since(t0)
		if elapsed > 200*time.Millisecond {
			t.Fatalf("Shutdown(0) exceeded bound: %v (started=%d)", elapsed, started.Load())
		}
		if got := started.Load(); got != 0 {
			t.Fatalf("Shutdown(0) must not start queued batches, got started=%d", got)
		}
		exported := cli.BatchProcessor.ExportedSpans()
		failed := cli.FailedSpans()
		if exported != 0 || failed != totalSpans || cbSpans.Load() != totalSpans {
			t.Fatalf("unexpected accounting: exported=%d failed=%d cb=%d want exported=0 failed=%d", exported, failed, cbSpans.Load(), totalSpans)
		}
	})
}
