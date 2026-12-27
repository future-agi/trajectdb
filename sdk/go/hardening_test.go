package trajectdb

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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

func TestExportParquetPreservesFileModeAndFollowsSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits and symlinks vary on Windows")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("PAR1_NEW_DATA_PAR1"))
	}))
	defer srv.Close()

	cli, err := NewClient(ClientConfig{BaseURL: srv.URL, DisableRetries: true})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	dir := t.TempDir()

	// 1. Existing regular file preserves restrictive permissions (0600).
	restrictedPath := filepath.Join(dir, "restricted.parquet")
	if err := os.WriteFile(restrictedPath, []byte("PAR1_OLD"), 0o600); err != nil {
		t.Fatalf("seed restricted file: %v", err)
	}
	if err := os.Chmod(restrictedPath, 0o600); err != nil {
		t.Fatalf("chmod 0600: %v", err)
	}
	if _, err := cli.ExportParquet(context.Background(), "SELECT 1", restrictedPath); err != nil {
		t.Fatalf("ExportParquet restricted: %v", err)
	}
	fi, err := os.Stat(restrictedPath)
	if err != nil {
		t.Fatalf("stat restricted: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode changed: got %#o, want 0600", fi.Mode().Perm())
	}
	got, err := os.ReadFile(restrictedPath)
	if err != nil || string(got) != "PAR1_NEW_DATA_PAR1" {
		t.Fatalf("restricted file content = %q (err=%v)", string(got), err)
	}

	// 2. Existing symlink is followed (not replaced) and target keeps its mode (0640).
	targetDir := filepath.Join(dir, "targets")
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		t.Fatalf("mkdir targetDir: %v", err)
	}
	targetFile := filepath.Join(targetDir, "real.parquet")
	if err := os.WriteFile(targetFile, []byte("PAR1_OLD_TARGET"), 0o640); err != nil {
		t.Fatalf("seed targetFile: %v", err)
	}
	if err := os.Chmod(targetFile, 0o640); err != nil {
		t.Fatalf("chmod 0640: %v", err)
	}
	linkPath := filepath.Join(dir, "latest.parquet")
	if err := os.Symlink(filepath.Join("targets", "real.parquet"), linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := cli.ExportParquet(context.Background(), "SELECT 1", linkPath); err != nil {
		t.Fatalf("ExportParquet symlink: %v", err)
	}
	lfi, err := os.Lstat(linkPath)
	if err != nil {
		t.Fatalf("lstat symlink: %v", err)
	}
	if lfi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink %s was replaced with a regular file", linkPath)
	}
	tfi, err := os.Stat(targetFile)
	if err != nil {
		t.Fatalf("stat targetFile: %v", err)
	}
	if tfi.Mode().Perm() != 0o640 {
		t.Fatalf("symlink target mode changed: got %#o, want 0640", tfi.Mode().Perm())
	}
	gotTarget, err := os.ReadFile(targetFile)
	if err != nil || string(gotTarget) != "PAR1_NEW_DATA_PAR1" {
		t.Fatalf("symlink target content = %q (err=%v)", string(gotTarget), err)
	}

	// 3. Dangling symlink creates target file while keeping the symlink intact.
	danglingTarget := filepath.Join(targetDir, "dangling_target.parquet")
	danglingLink := filepath.Join(dir, "dangling.parquet")
	if err := os.Symlink(danglingTarget, danglingLink); err != nil {
		t.Fatalf("dangling symlink: %v", err)
	}
	if _, err := cli.ExportParquet(context.Background(), "SELECT 1", danglingLink); err != nil {
		t.Fatalf("ExportParquet dangling symlink: %v", err)
	}
	dlfi, err := os.Lstat(danglingLink)
	if err != nil || dlfi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("dangling symlink was replaced (err=%v, mode=%v)", err, dlfi)
	}
	gotDangling, err := os.ReadFile(danglingTarget)
	if err != nil || string(gotDangling) != "PAR1_NEW_DATA_PAR1" {
		t.Fatalf("dangling symlink target content = %q (err=%v)", string(gotDangling), err)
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

func TestOnExportErrorSerializedAndDrainedOnShutdown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"boom"}`))
	}))
	defer srv.Close()

	var active atomic.Int32
	var maxConcurrent atomic.Int32
	var mu sync.Mutex
	var seenNames []string

	cli, err := NewClient(ClientConfig{
		BaseURL:            srv.URL,
		DisableRetries:     true,
		BatchExport:        true,
		BatchSize:          1,
		BatchFlushInterval: time.Minute,
		MaxQueueSize:       16,
		OnExportError: func(batch []map[string]any, _ error) {
			cur := active.Add(1)
			for {
				prev := maxConcurrent.Load()
				if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(25 * time.Millisecond)
			mu.Lock()
			for _, sp := range batch {
				if name, ok := sp["name"].(string); ok {
					seenNames = append(seenNames, name)
				}
			}
			mu.Unlock()
			active.Add(-1)
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	for i := 0; i < 4; i++ {
		if !cli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": fmt.Sprintf("err-%d", i)}) {
			t.Fatalf("enqueue %d failed", i)
		}
	}
	// Call Shutdown directly (without calling Flush first) so Shutdown itself must
	// drain the export worker and wait for all serialized OnExportError callbacks.
	if err := cli.BatchProcessor.Shutdown(5 * time.Second); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if got := maxConcurrent.Load(); got != 1 {
		t.Fatalf("OnExportError ran concurrently: maxConcurrent=%d, want 1", got)
	}
	mu.Lock()
	gotNames := append([]string(nil), seenNames...)
	mu.Unlock()
	wantNames := []string{"err-0", "err-1", "err-2", "err-3"}
	if len(gotNames) != len(wantNames) {
		t.Fatalf("Shutdown returned before draining all OnExportError callbacks: got %v, want %v", gotNames, wantNames)
	}
	for i := range wantNames {
		if gotNames[i] != wantNames[i] {
			t.Fatalf("callback order mismatch at %d: got %v, want %v", i, gotNames, wantNames)
		}
	}
}

func TestOnExportErrorCallingFlushDoesNotDeadlock(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"bad key"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ingested":1}`))
	}))
	defer srv.Close()

	var cli *Client
	flushedInCb := make(chan error, 1)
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
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				flushedInCb <- cli.BatchProcessor.Flush(ctx)
			})
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	cli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "flush_in_cb"})
	select {
	case ferr := <-flushedInCb:
		if ferr != nil {
			t.Fatalf("Flush inside OnExportError failed: %v", ferr)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("Flush() called from OnExportError deadlocked")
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

func TestBatchProcessorRetainsPendingBatchDuringOutageWithStableKeyAndIDs(t *testing.T) {
	var outage atomic.Bool
	outage.Store(true)
	var mu sync.Mutex
	var keys []string
	var seenTraceIDs []string
	var seenSpanIDs []string
	var received atomic.Int64

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body struct {
			Spans []map[string]any `json:"spans"`
		}
		_ = json.Unmarshal(raw, &body)
		mu.Lock()
		if k := r.Header.Get("Idempotency-Key"); k != "" {
			keys = append(keys, k)
		}
		if len(body.Spans) > 0 {
			if tid, ok := body.Spans[0]["trace_id"].(string); ok {
				seenTraceIDs = append(seenTraceIDs, tid)
			}
			if sid, ok := body.Spans[0]["span_id"].(string); ok {
				seenSpanIDs = append(seenSpanIDs, sid)
			}
		}
		mu.Unlock()
		if outage.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"outage"}`))
			return
		}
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

	// Enqueue span without trace_id or span_id; verify caller map is not mutated.
	callerSpan := map[string]any{"name": "outage_span"}
	if !cli.EnqueueSpan(callerSpan) {
		t.Fatalf("EnqueueSpan failed")
	}
	if _, hasTrace := callerSpan["trace_id"]; hasTrace {
		t.Fatalf("EnqueueSpan must not mutate caller map trace_id")
	}
	if _, hasSpan := callerSpan["span_id"]; hasSpan {
		t.Fatalf("EnqueueSpan must not mutate caller map span_id")
	}

	// Flush while outage is active must report an error because the batch is still pending.
	if err := cli.BatchProcessor.Flush(context.Background()); err == nil {
		t.Fatalf("Flush must return error while a batch is still pending")
	}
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
	if len(seenTraceIDs) < 2 || len(seenTraceIDs[0]) != 32 {
		t.Fatalf("expected populated 32-hex trace_id on every attempt, got %v", seenTraceIDs)
	}
	if len(seenSpanIDs) < 2 || len(seenSpanIDs[0]) != 16 {
		t.Fatalf("expected populated 16-hex span_id on every attempt, got %v", seenSpanIDs)
	}
	for i := 1; i < len(seenTraceIDs); i++ {
		if seenTraceIDs[i] != seenTraceIDs[0] || seenSpanIDs[i] != seenSpanIDs[0] {
			t.Fatalf("trace_id/span_id must stay stable across retries: traces=%v spans=%v", seenTraceIDs, seenSpanIDs)
		}
	}
}

func TestOutageClassificationRejectsCertHeaderAndUnreadableResponses(t *testing.T) {
	// Unit checks on isRetryableOutageErr classification.
	if !isRetryableOutageErr(syscall.ECONNREFUSED) {
		t.Fatalf("ECONNREFUSED must be retryable outage")
	}
	if !isRetryableOutageErr(syscall.ECONNRESET) {
		t.Fatalf("ECONNRESET must be retryable outage")
	}
	if !isRetryableOutageErr(io.EOF) {
		t.Fatalf("io.EOF must be retryable outage")
	}
	if !isRetryableOutageErr(context.DeadlineExceeded) {
		t.Fatalf("DeadlineExceeded must be retryable outage")
	}
	for _, status := range []int{429, 502, 503, 504} {
		if !isRetryableOutageErr(&HTTPError{Status: status, Path: "/api/v1/spans/batch"}) {
			t.Fatalf("HTTP %d must be retryable outage", status)
		}
	}
	if !isRetryableOutageErr(&AmbiguousWriteError{Status: 409, IdempotencyKey: "k1", Path: "/api/v1/spans/batch"}) {
		t.Fatalf("in-flight 409 AmbiguousWriteError must be retryable outage")
	}
	if isRetryableOutageErr(&HTTPError{Status: 409, Path: "/api/v1/spans/batch"}) {
		t.Fatalf("plain 409 HTTPError without Retry-After must NOT be retryable outage")
	}
	if isRetryableOutageErr(x509.UnknownAuthorityError{}) {
		t.Fatalf("x509.UnknownAuthorityError must NOT be retryable outage")
	}
	if isRetryableOutageErr(&http.ProtocolError{ErrorString: "bad proto"}) {
		t.Fatalf("http.ProtocolError must NOT be retryable outage")
	}
	if isRetryableOutageErr(&responseDecodeError{err: io.EOF}) {
		t.Fatalf("responseDecodeError must NOT be retryable outage")
	}
	if isRetryableOutageErr(context.Canceled) {
		t.Fatalf("context.Canceled must NOT be retryable outage")
	}

	// 1. Self-signed TLS certificate error must NOT be retained as an outage.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ingested":1}`))
	}))
	defer tlsSrv.Close()

	var tlsErrCount atomic.Int32
	tlsCli, err := NewClient(ClientConfig{
		BaseURL:            tlsSrv.URL,
		MaxRetries:         2,
		BackoffBase:        20 * time.Millisecond,
		BatchExport:        true,
		BatchSize:          10,
		BatchFlushInterval: time.Minute,
		OnExportError: func(_ []map[string]any, _ error) {
			tlsErrCount.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("NewClient(tls): %v", err)
	}
	tlsCli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "tls_cert_err"})
	if err := tlsCli.BatchProcessor.Flush(context.Background()); err != nil {
		t.Fatalf("TLS cert failure must not stay pending on Flush, got: %v", err)
	}
	if err := tlsCli.BatchProcessor.Shutdown(2 * time.Second); err != nil {
		t.Fatalf("Shutdown(tls): %v", err)
	}
	if tlsCli.FailedSpans() != 1 || tlsErrCount.Load() != 1 {
		t.Fatalf("TLS cert error must fail immediately and report: failed=%d cb=%d", tlsCli.FailedSpans(), tlsErrCount.Load())
	}

	// 2. Invalid header value must NOT be retained as an outage.
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ingested":1}`))
	}))
	defer okSrv.Close()

	var hdrErrCount atomic.Int32
	hdrCli, err := NewClient(ClientConfig{
		BaseURL:            okSrv.URL,
		APIKey:             "bad\r\nkey",
		MaxRetries:         2,
		BackoffBase:        20 * time.Millisecond,
		BatchExport:        true,
		BatchSize:          10,
		BatchFlushInterval: time.Minute,
		OnExportError: func(_ []map[string]any, _ error) {
			hdrErrCount.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("NewClient(hdr): %v", err)
	}
	hdrCli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "bad_header"})
	if err := hdrCli.BatchProcessor.Flush(context.Background()); err != nil {
		t.Fatalf("invalid header failure must not stay pending on Flush, got: %v", err)
	}
	if err := hdrCli.BatchProcessor.Shutdown(2 * time.Second); err != nil {
		t.Fatalf("Shutdown(hdr): %v", err)
	}
	if hdrCli.FailedSpans() != 1 || hdrErrCount.Load() != 1 {
		t.Fatalf("invalid header must fail immediately and report: failed=%d cb=%d", hdrCli.FailedSpans(), hdrErrCount.Load())
	}

	// 3. Unreadable 200 response must fail immediately without blocking later spans.
	var reqNum atomic.Int32
	unreadableSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		if reqNum.Add(1) == 1 {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>proxy portal</html>"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ingested":1}`))
	}))
	defer unreadableSrv.Close()

	var unreadableErrs atomic.Int32
	unreadableCli, err := NewClient(ClientConfig{
		BaseURL:            unreadableSrv.URL,
		MaxRetries:         2,
		BackoffBase:        20 * time.Millisecond,
		BatchExport:        true,
		BatchSize:          1,
		BatchFlushInterval: time.Minute,
		OnExportError: func(_ []map[string]any, _ error) {
			unreadableErrs.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("NewClient(unreadable): %v", err)
	}
	unreadableCli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "bad_resp_1"})
	if err := unreadableCli.BatchProcessor.Flush(context.Background()); err != nil {
		t.Fatalf("unreadable response must not remain pending, got: %v", err)
	}
	unreadableCli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "good_resp_2"})
	if err := unreadableCli.BatchProcessor.Flush(context.Background()); err != nil {
		t.Fatalf("subsequent batch must not be blocked: %v", err)
	}
	if err := unreadableCli.BatchProcessor.Shutdown(2 * time.Second); err != nil {
		t.Fatalf("Shutdown(unreadable): %v", err)
	}
	if unreadableCli.FailedSpans() != 1 || unreadableErrs.Load() != 1 || unreadableCli.BatchProcessor.ExportedSpans() != 1 {
		t.Fatalf("unreadable accounting: failed=%d cb=%d exported=%d, want 1/1/1",
			unreadableCli.FailedSpans(), unreadableErrs.Load(), unreadableCli.BatchProcessor.ExportedSpans())
	}

	// 4. In-flight 409 WITH Retry-After IS retained as an outage and succeeds upon recovery.
	var conflict409 atomic.Bool
	conflict409.Store(true)
	srv409 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		if conflict409.Load() {
			w.Header().Set("Retry-After", "0.01")
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"in flight"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ingested":1}`))
	}))
	defer srv409.Close()

	cli409, err := NewClient(ClientConfig{
		BaseURL:            srv409.URL,
		MaxRetries:         1,
		BackoffBase:        15 * time.Millisecond,
		BackoffMax:         30 * time.Millisecond,
		BatchExport:        true,
		BatchSize:          4,
		BatchFlushInterval: time.Minute,
	})
	if err != nil {
		t.Fatalf("NewClient(409): %v", err)
	}
	defer cli409.Close()

	cli409.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "inflight_409"})
	if err := cli409.BatchProcessor.Flush(context.Background()); err == nil {
		t.Fatalf("in-flight 409 must retain batch and return error from Flush")
	}
	if cli409.FailedSpans() != 0 {
		t.Fatalf("in-flight 409 must keep batch pending, got failed=%d", cli409.FailedSpans())
	}
	conflict409.Store(false)
	if err := cli409.BatchProcessor.Flush(context.Background()); err != nil {
		t.Fatalf("Flush after 409 clears must succeed: %v", err)
	}
	if cli409.BatchProcessor.ExportedSpans() != 1 {
		t.Fatalf("expected 1 exported span after 409 clears, got %d", cli409.BatchProcessor.ExportedSpans())
	}
}

func TestPendingBatchExpiresAtMaxBatchAgeAndUnblocksLaterSpans(t *testing.T) {
	var outage atomic.Bool
	outage.Store(true)
	var received atomic.Int64

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if outage.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"down"}`))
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

	var reportedErrs atomic.Int32
	cli, err := NewClient(ClientConfig{
		BaseURL:            srv.URL,
		MaxRetries:         1,
		BackoffBase:        20 * time.Millisecond,
		BackoffMax:         40 * time.Millisecond,
		BatchExport:        true,
		BatchSize:          4,
		BatchFlushInterval: 50 * time.Millisecond,
		MaxBatchAge:        140 * time.Millisecond,
		OnExportError: func(_ []map[string]any, _ error) {
			reportedErrs.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	cli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "expires_1"})
	if err := cli.BatchProcessor.Flush(context.Background()); err == nil {
		t.Fatalf("Flush must fail while retained batch is still within MaxBatchAge")
	}
	if cli.FailedSpans() != 0 {
		t.Fatalf("batch must still be retained before MaxBatchAge, got failed=%d", cli.FailedSpans())
	}

	// Wait past MaxBatchAge so the retained batch expires and is reported.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && (cli.FailedSpans() < 1 || reportedErrs.Load() < 1) {
		time.Sleep(20 * time.Millisecond)
	}
	if cli.FailedSpans() != 1 || reportedErrs.Load() != 1 {
		t.Fatalf("expired batch must be dropped and reported: failed=%d cb=%d", cli.FailedSpans(), reportedErrs.Load())
	}

	// Recovery delivers newly enqueued spans cleanly.
	outage.Store(false)
	cli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "after_expiry"})
	if err := cli.BatchProcessor.Flush(context.Background()); err != nil {
		t.Fatalf("Flush after expiry and recovery failed: %v", err)
	}
	if received.Load() != 1 {
		t.Fatalf("expected 1 recovered span delivered, got %d", received.Load())
	}
}
