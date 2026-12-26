package trajectdb

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRedirectNotFollowedAndExportParquetPreservesExistingFile(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html>login page</html>"))
	}))
	defer target.Close()

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Location", target.URL+"/login")
		w.WriteHeader(http.StatusFound)
	}))
	defer proxy.Close()

	dir := t.TempDir()
	outPath := filepath.Join(dir, "export.parquet")
	if err := os.WriteFile(outPath, []byte("PAR1_EXISTING"), 0o644); err != nil {
		t.Fatalf("seed parquet: %v", err)
	}

	cli, err := NewClient(ClientConfig{BaseURL: proxy.URL, DisableRetries: true})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	_, err = cli.ExportParquet(context.Background(), "SELECT trace_id FROM spans", outPath)
	var he *HTTPError
	if !errors.As(err, &he) || he.Status != http.StatusFound {
		t.Fatalf("expected HTTPError 302, got %v", err)
	}
	if !strings.Contains(he.Body, target.URL+"/login") {
		t.Fatalf("expected Location in HTTPError body, got %q", he.Body)
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read parquet: %v", err)
	}
	if string(got) != "PAR1_EXISTING" {
		t.Fatalf("existing parquet was overwritten: %q", string(got))
	}
	if err := cli.Flush(context.Background()); !errors.As(err, &he) || he.Status != http.StatusFound {
		t.Fatalf("Flush must reject 302 redirect, got %v", err)
	}
}

func TestBatchProcessorWakesAtMaxBatchSize(t *testing.T) {
	var received atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body struct {
			Spans []map[string]any `json:"spans"`
		}
		_ = json.Unmarshal(raw, &body)
		received.Add(int64(len(body.Spans)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ingested":1}`))
	}))
	defer srv.Close()

	cli, err := NewClient(ClientConfig{
		BaseURL:            srv.URL,
		DisableRetries:     true,
		BatchExport:        true,
		BatchSize:          8,
		BatchFlushInterval: time.Minute,
		MaxQueueSize:       64,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	for i := 0; i < 16; i++ {
		if !cli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "burst"}) {
			t.Fatalf("unexpected drop at %d", i)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && received.Load() < 16 {
		time.Sleep(15 * time.Millisecond)
	}
	if received.Load() != 16 {
		t.Fatalf("expected 16 exported spans before flush tick, got %d", received.Load())
	}
}

func TestBatchProcessorFlushCompletesUnderSteadyTraffic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		time.Sleep(15 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ingested":1}`))
	}))
	defer srv.Close()

	cli, err := NewClient(ClientConfig{
		BaseURL:            srv.URL,
		DisableRetries:     true,
		BatchExport:        true,
		BatchSize:          32,
		BatchFlushInterval: 100 * time.Millisecond,
		MaxQueueSize:       10_000,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	stopProd := make(chan struct{})
	var prodWg sync.WaitGroup
	prodWg.Add(1)
	go func() {
		defer prodWg.Done()
		for {
			select {
			case <-stopProd:
				return
			default:
				cli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "steady"})
				time.Sleep(2 * time.Millisecond)
			}
		}
	}()
	time.Sleep(120 * time.Millisecond)

	flushCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err = cli.BatchProcessor.Flush(flushCtx)
	close(stopProd)
	prodWg.Wait()
	if err != nil {
		t.Fatalf("Flush under steady traffic failed: %v", err)
	}
}

func TestOnExportErrorCallingCloseDoesNotDeadlock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"revoked"}`))
	}))
	defer srv.Close()

	var cli *Client
	closedInCb := make(chan struct{})
	var once sync.Once
	var err error
	cli, err = NewClient(ClientConfig{
		BaseURL:            srv.URL,
		DisableRetries:     true,
		BatchExport:        true,
		BatchSize:          1,
		BatchFlushInterval: 50 * time.Millisecond,
		OnExportError: func(_ []map[string]any, _ error) {
			once.Do(func() {
				cli.Close()
				close(closedInCb)
			})
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	cli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "auth_fail"})
	select {
	case <-closedInCb:
	case <-time.After(3 * time.Second):
		t.Fatalf("Close() called from OnExportError deadlocked")
	}
}

func TestEnqueueSpanSnapshotsMapSafelyUnderMutationAndRace(t *testing.T) {
	var mu sync.Mutex
	var gotIDs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body struct {
			Spans []map[string]any `json:"spans"`
		}
		_ = json.Unmarshal(raw, &body)
		mu.Lock()
		for _, s := range body.Spans {
			if id, ok := s["span_id"].(string); ok {
				gotIDs = append(gotIDs, id)
			}
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ingested":1}`))
	}))
	defer srv.Close()

	cli, err := NewClient(ClientConfig{
		BaseURL:            srv.URL,
		DisableRetries:     true,
		BatchExport:        true,
		BatchSize:          10,
		BatchFlushInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	shared := map[string]any{"trace_id": NewTraceID(), "name": "reused"}
	want := []string{"s1", "s2", "s3"}
	for _, id := range want {
		shared["span_id"] = id
		if !cli.EnqueueSpan(shared) {
			t.Fatalf("enqueue failed for %s", id)
		}
	}
	shared["span_id"] = "mutated_after"
	if err := cli.BatchProcessor.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(gotIDs) != 3 || gotIDs[0] != "s1" || gotIDs[1] != "s2" || gotIDs[2] != "s3" {
		t.Fatalf("reused map mutated queued spans: got %v, want %v", gotIDs, want)
	}
}

func TestBatchProcessorRetainsPendingBatchDuringOutageWithStableKey(t *testing.T) {
	var outage atomic.Bool
	outage.Store(true)
	var mu sync.Mutex
	var keys []string
	var received atomic.Int64

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if k := r.Header.Get("Idempotency-Key"); k != "" {
			mu.Lock()
			keys = append(keys, k)
			mu.Unlock()
		}
		if outage.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"outage"}`))
			return
		}
		var body struct {
			Spans []map[string]any `json:"spans"`
		}
		_ = json.Unmarshal(raw, &body)
		received.Add(int64(len(body.Spans)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ingested":1}`))
	}))
	defer srv.Close()

	cli, err := NewClient(ClientConfig{
		BaseURL:            srv.URL,
		MaxRetries:         1,
		BackoffBase:        25 * time.Millisecond,
		BackoffMax:         60 * time.Millisecond,
		BatchExport:        true,
		BatchSize:          4,
		BatchFlushInterval: 60 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	cli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "outage_span"})
	time.Sleep(200 * time.Millisecond)
	if cli.FailedSpans() != 0 {
		t.Fatalf("expected pending batch retained during outage, got FailedSpans=%d", cli.FailedSpans())
	}
	outage.Store(false)
	if err := cli.BatchProcessor.Flush(context.Background()); err != nil {
		t.Fatalf("Flush after recovery: %v", err)
	}
	if received.Load() != 1 {
		t.Fatalf("expected 1 span delivered after recovery, got %d", received.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(keys) < 2 {
		t.Fatalf("expected >= 2 attempts, got %d", len(keys))
	}
	for _, k := range keys[1:] {
		if k != keys[0] {
			t.Fatalf("expected stable Idempotency-Key across outage retries, got %v", keys)
		}
	}
}
