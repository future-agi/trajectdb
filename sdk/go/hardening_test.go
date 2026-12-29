package trajectdb

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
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

type customJSONTraceID [16]byte

func (id customJSONTraceID) MarshalJSON() ([]byte, error) {
	return json.Marshal(fmt.Sprintf("%x", [16]byte(id)))
}

type customJSONSpanID [8]byte

func (id customJSONSpanID) MarshalJSON() ([]byte, error) {
	return json.Marshal(fmt.Sprintf("%x", [8]byte(id)))
}

type namedTraceID string
type namedSpanID string

func TestEnqueuePreservesNonStringIDsAndIdField(t *testing.T) {
	var mu sync.Mutex
	var got []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body struct {
			Spans []map[string]any `json:"spans"`
		}
		_ = unmarshalJSONLossless(raw, &body)
		mu.Lock()
		got = append(got, body.Spans...)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ingested":1}`))
	}))
	defer srv.Close()

	cli, err := NewClient(ClientConfig{
		BaseURL:            srv.URL,
		DisableRetries:     true,
		BatchExport:        true,
		BatchSize:          16,
		BatchFlushInterval: time.Minute,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	// 1. Custom MarshalJSON types (e.g. OpenTelemetry TraceID/SpanID or uuid.UUID)
	var ctid customJSONTraceID
	for i := range ctid {
		ctid[i] = byte(i + 1)
	}
	var csid customJSONSpanID
	for i := range csid {
		csid[i] = byte(0xa0 + i)
	}
	wantCTID := fmt.Sprintf("%x", [16]byte(ctid))
	wantCSID := fmt.Sprintf("%x", [8]byte(csid))

	// 2. Named string types
	ntid := namedTraceID("11223344556677889900aabbccddeeff")
	nsid := namedSpanID("1122334455667788")

	// 3. String pointers (non-nil preserved, nil replaced)
	ptrTrace := "ffeeddccbbaa00998877665544332211"
	ptrSpan := "8877665544332211"
	var nilTrace *string

	// 4. Span with `id` only copies the same non-blank string to `span_id`
	idOnlyTrace := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	spans := []map[string]any{
		{"name": "marshal_json", "trace_id": ctid, "span_id": csid},
		{"name": "named_string", "trace_id": ntid, "span_id": nsid},
		{"name": "pointer_set", "trace_id": &ptrTrace, "span_id": &ptrSpan},
		{"name": "pointer_nil", "trace_id": nilTrace, "span_id": "   "},
		{"name": "id_only", "trace_id": idOnlyTrace, "id": "custom-span-id-42"},
		{"name": "numeric_ids", "trace_id": 123456, "span_id": 789012},
		{"name": "numeric_id_only", "trace_id": idOnlyTrace, "id": 42},
		{"name": "numeric_span_id_with_string_id", "trace_id": idOnlyTrace, "span_id": 77, "id": "fallback-id-99"},
	}
	for _, sp := range spans {
		if !cli.EnqueueSpan(sp) {
			t.Fatalf("EnqueueSpan(%v) returned false", sp["name"])
		}
	}
	if err := cli.BatchProcessor.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(got) != len(spans) {
		t.Fatalf("got %d spans, want %d", len(got), len(spans))
	}
	if got[0]["trace_id"] != wantCTID || got[0]["span_id"] != wantCSID {
		t.Fatalf("MarshalJSON IDs replaced: got (%v, %v), want (%s, %s)", got[0]["trace_id"], got[0]["span_id"], wantCTID, wantCSID)
	}
	if got[1]["trace_id"] != string(ntid) || got[1]["span_id"] != string(nsid) {
		t.Fatalf("named string IDs replaced: got (%v, %v), want (%s, %s)", got[1]["trace_id"], got[1]["span_id"], ntid, nsid)
	}
	if got[2]["trace_id"] != ptrTrace || got[2]["span_id"] != ptrSpan {
		t.Fatalf("pointer IDs replaced: got (%v, %v), want (%s, %s)", got[2]["trace_id"], got[2]["span_id"], ptrTrace, ptrSpan)
	}
	if tid, ok := got[3]["trace_id"].(string); !ok || len(tid) != 32 {
		t.Fatalf("nil trace_id pointer should be populated with 32-hex trace_id, got %#v", got[3]["trace_id"])
	}
	if sid, ok := got[3]["span_id"].(string); !ok || len(sid) != 16 {
		t.Fatalf("blank span_id should be populated with 16-hex span_id, got %#v", got[3]["span_id"])
	}
	if got[4]["trace_id"] != idOnlyTrace || got[4]["id"] != "custom-span-id-42" || got[4]["span_id"] != "custom-span-id-42" {
		t.Fatalf("id_only span must copy id to span_id: %#v", got[4])
	}
	if tid, ok := got[5]["trace_id"].(string); !ok || len(tid) != 32 {
		t.Fatalf("numeric trace_id must be replaced with 32-hex string, got %#v", got[5]["trace_id"])
	}
	if sid, ok := got[5]["span_id"].(string); !ok || len(sid) != 16 {
		t.Fatalf("numeric span_id must be replaced with 16-hex string, got %#v", got[5]["span_id"])
	}
	if sid, ok := got[6]["span_id"].(string); !ok || len(sid) != 16 {
		t.Fatalf("numeric id must not prevent assigning 16-hex span_id, got %#v", got[6]["span_id"])
	}
	if got[7]["span_id"] != "fallback-id-99" {
		t.Fatalf("numeric span_id with string id must copy id to span_id, got %#v", got[7])
	}
}

type funcRoundTripper func(*http.Request) (*http.Response, error)

func (f funcRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestDNSLookupRetriesAndWindowsPortableOutageClassification(t *testing.T) {
	// 1. Unit checks for DNS, OpError (Windows-portable), TLS alert OpError, and idle conn error.
	permDNS := &net.OpError{
		Op:  "dial",
		Net: "tcp",
		Err: &net.DNSError{Err: "no such host", Name: "bad.invalid", IsNotFound: true},
	}
	tempDNS := &net.OpError{
		Op:  "dial",
		Net: "tcp",
		Err: &net.DNSError{Err: "temporary failure", Name: "flaky.invalid", IsTemporary: true},
	}
	timeoutDNS := &net.OpError{
		Op:  "dial",
		Net: "tcp",
		Err: &net.DNSError{Err: "i/o timeout", Name: "slow.invalid", IsTimeout: true},
	}
	if !isRetryableRequestTransportErr(permDNS) {
		t.Fatalf("permanent DNSError must still be retried inside a request")
	}
	if isRetryableOutageErr(permDNS) {
		t.Fatalf("permanent DNSError (no such host) must NOT be retained as an outage")
	}
	if !isRetryableOutageErr(tempDNS) {
		t.Fatalf("temporary DNSError must be retained as an outage")
	}
	if !isRetryableOutageErr(timeoutDNS) {
		t.Fatalf("timeout DNSError must be retained as an outage")
	}

	// Windows-portable *net.OpError with Op dial/read/write and non-POSIX inner error
	for _, op := range []string{"dial", "read", "write"} {
		opErr := &net.OpError{Op: op, Net: "tcp", Err: errors.New("wsaeconnreset")}
		if !isRetryableOutageErr(opErr) {
			t.Fatalf("*net.OpError{Op:%q} must be classified as retryable outage", op)
		}
	}
	// TLS alerts wrapped in OpError have a different Op ("remote error") and tls.AlertError
	tlsOpErr := &net.OpError{Op: "remote error", Net: "tcp", Err: tls.AlertError(40)}
	if isRetryableOutageErr(tlsOpErr) {
		t.Fatalf("TLS alert OpError must NOT be classified as retryable outage")
	}
	// Idle keep-alive close string
	if !isRetryableOutageErr(errors.New("Post \"http://127.0.0.1\": http: server closed idle connection")) {
		t.Fatalf("http: server closed idle connection must be classified as retryable outage")
	}

	// 2. Permanent DNS lookup error retries 4 times inside request, then fails immediately without retaining batch.
	var permTries atomic.Int32
	permCli, err := NewClient(ClientConfig{
		BaseURL:            "http://nonexistent.invalid:4318",
		MaxRetries:         3,
		BackoffBase:        5 * time.Millisecond,
		BackoffMax:         10 * time.Millisecond,
		BatchExport:        true,
		BatchSize:          4,
		BatchFlushInterval: time.Minute,
	})
	if err != nil {
		t.Fatalf("NewClient(permDNS): %v", err)
	}
	permCli.httpClient.Transport = funcRoundTripper(func(r *http.Request) (*http.Response, error) {
		permTries.Add(1)
		return nil, &url.Error{Op: "Post", URL: r.URL.String(), Err: permDNS}
	})
	defer permCli.Close()

	permCli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "perm_dns"})
	if err := permCli.BatchProcessor.Flush(context.Background()); err != nil {
		t.Fatalf("permanent DNS error must not stay pending on Flush, got: %v", err)
	}
	if permTries.Load() != 4 {
		t.Fatalf("permanent DNS error must try 4 times (1+3 retries), got %d", permTries.Load())
	}
	if permCli.FailedSpans() != 1 {
		t.Fatalf("permanent DNS error must increment FailedSpans to 1, got %d", permCli.FailedSpans())
	}

	// 3. Temporary DNS lookup error retries inside request AND retains batch until DNS recovers.
	var tempTries atomic.Int32
	var dnsDown atomic.Bool
	dnsDown.Store(true)
	tempCli, err := NewClient(ClientConfig{
		BaseURL:            "http://flaky.invalid:4318",
		MaxRetries:         1,
		BackoffBase:        5 * time.Millisecond,
		BackoffMax:         10 * time.Millisecond,
		BatchExport:        true,
		BatchSize:          4,
		BatchFlushInterval: time.Minute,
	})
	if err != nil {
		t.Fatalf("NewClient(tempDNS): %v", err)
	}
	tempCli.httpClient.Transport = funcRoundTripper(func(r *http.Request) (*http.Response, error) {
		tempTries.Add(1)
		if dnsDown.Load() {
			return nil, &url.Error{Op: "Post", URL: r.URL.String(), Err: tempDNS}
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"ingested":1}`)),
			Request:    r,
		}, nil
	})
	defer tempCli.Close()

	tempCli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "temp_dns"})
	if err := tempCli.BatchProcessor.Flush(context.Background()); err == nil {
		t.Fatalf("temporary DNS error must retain batch and return error from Flush")
	}
	if tempTries.Load() != 2 || tempCli.FailedSpans() != 0 {
		t.Fatalf("temporary DNS error: tries=%d failed=%d, want 2/0", tempTries.Load(), tempCli.FailedSpans())
	}
	dnsDown.Store(false)
	if err := tempCli.BatchProcessor.Flush(context.Background()); err != nil {
		t.Fatalf("Flush after DNS recovery failed: %v", err)
	}
	if tempCli.BatchProcessor.ExportedSpans() != 1 {
		t.Fatalf("expected 1 exported span after DNS recovery, got %d", tempCli.BatchProcessor.ExportedSpans())
	}
}

func TestRedirect307And308SameHostPolicy(t *testing.T) {
	var mu sync.Mutex
	var gotAuth string
	var gotIdemp string
	var gotBody string
	var gotMethod string

	tlsTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		gotIdemp = r.Header.Get("Idempotency-Key")
		gotBody = string(b)
		gotMethod = r.Method
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"accepted":1}`))
	}))
	defer tlsTarget.Close()

	// 1a. Cross-port 307 and 308 redirects (even on same host) MUST be refused by default
	// so bearer credentials and receipt keys cannot cross service port boundaries.
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		mu.Lock()
		gotAuth = ""
		mu.Unlock()
		redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadAll(r.Body)
			w.Header().Set("Location", tlsTarget.URL+r.URL.RequestURI())
			w.WriteHeader(status)
		}))
		cli, err := NewClient(ClientConfig{
			BaseURL:        redirector.URL,
			APIKey:         "secret-key",
			InsecureSkip:   true,
			DisableRetries: true,
		})
		if err != nil {
			redirector.Close()
			t.Fatalf("NewClient(default %d): %v", status, err)
		}
		_, err = cli.IngestSpan(context.Background(), map[string]any{"trace_id": NewTraceID(), "name": "redir_blocked"})
		cli.Close()
		redirector.Close()
		var he *HTTPError
		if !errors.As(err, &he) || he.Status != status {
			t.Fatalf("HTTP %d cross-port redirect must be refused by default, got %v", status, err)
		}
		mu.Lock()
		if gotAuth != "" {
			t.Fatalf("HTTP %d cross-port redirect forwarded Authorization %q", status, gotAuth)
		}
		mu.Unlock()
	}

	// 1b. With explicit TrustedRedirectOrigins, HTTP -> HTTPS 307 and 308 ARE followed, preserving POST body & headers.
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadAll(r.Body)
			w.Header().Set("Location", tlsTarget.URL+r.URL.RequestURI())
			w.WriteHeader(status)
		}))
		cli, err := NewClient(ClientConfig{
			BaseURL:                redirector.URL,
			APIKey:                 "secret-key",
			InsecureSkip:           true,
			DisableRetries:         true,
			TrustedRedirectOrigins: []string{tlsTarget.URL},
		})
		if err != nil {
			redirector.Close()
			t.Fatalf("NewClient(%d): %v", status, err)
		}
		res, err := cli.IngestSpan(context.Background(), map[string]any{"trace_id": NewTraceID(), "name": "redir_ok"})
		cli.Close()
		redirector.Close()
		if err != nil || res["accepted"] != json.Number("1") {
			t.Fatalf("HTTP %d trusted http->https redirect failed: res=%v err=%v", status, res, err)
		}
		mu.Lock()
		if gotMethod != http.MethodPost || gotAuth != "Bearer secret-key" || gotIdemp == "" || !strings.Contains(gotBody, "redir_ok") {
			t.Fatalf("HTTP %d redirect dropped request metadata: method=%q auth=%q idemp=%q body=%q", status, gotMethod, gotAuth, gotIdemp, gotBody)
		}
		mu.Unlock()
	}

	// 2. HTTPS -> HTTP 307 and 308 downgrade on same host MUST be refused.
	plainTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"accepted":1}`))
	}))
	defer plainTarget.Close()

	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		httpsDowngrade := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadAll(r.Body)
			w.Header().Set("Location", plainTarget.URL+r.URL.RequestURI())
			w.WriteHeader(status)
		}))
		cli, err := NewClient(ClientConfig{
			BaseURL:        httpsDowngrade.URL,
			InsecureSkip:   true,
			DisableRetries: true,
		})
		if err != nil {
			httpsDowngrade.Close()
			t.Fatalf("NewClient(downgrade %d): %v", status, err)
		}
		_, err = cli.IngestSpan(context.Background(), map[string]any{"trace_id": NewTraceID(), "name": "downgrade"})
		cli.Close()
		httpsDowngrade.Close()
		var he *HTTPError
		if !errors.As(err, &he) || he.Status != status {
			t.Fatalf("HTTPS->HTTP %d downgrade must be refused, got %v", status, err)
		}
	}

	// 3. 307/308 to a different host name MUST be refused; 301/302 on same host MUST be refused.
	for _, tc := range []struct {
		name   string
		status int
		loc    string
	}{
		{"diff_host_307", http.StatusTemporaryRedirect, "https://other.example.test/api/v1/spans"},
		{"diff_host_308", http.StatusPermanentRedirect, "https://other.example.test/api/v1/spans"},
		{"same_host_301", http.StatusMovedPermanently, tlsTarget.URL + "/api/v1/spans"},
		{"same_host_302", http.StatusFound, tlsTarget.URL + "/api/v1/spans"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadAll(r.Body)
			w.Header().Set("Location", tc.loc)
			w.WriteHeader(tc.status)
		}))
		cli, err := NewClient(ClientConfig{BaseURL: srv.URL, InsecureSkip: true, DisableRetries: true})
		if err != nil {
			srv.Close()
			t.Fatalf("NewClient(%s): %v", tc.name, err)
		}
		_, err = cli.IngestSpan(context.Background(), map[string]any{"trace_id": NewTraceID(), "name": tc.name})
		cli.Close()
		srv.Close()
		var he *HTTPError
		if !errors.As(err, &he) || he.Status != tc.status {
			t.Fatalf("%s must be refused with HTTP %d, got %v", tc.name, tc.status, err)
		}
	}
}

func TestGoSmallHardeningFixes(t *testing.T) {
	// 1. EnqueueSpan(nil) returns false and does not store an empty span.
	t.Run("EnqueueNilReturnsFalse", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ingested":1}`))
		}))
		defer srv.Close()

		cli, err := NewClient(ClientConfig{
			BaseURL:            srv.URL,
			DisableRetries:     true,
			BatchExport:        true,
			BatchFlushInterval: time.Minute,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer cli.Close()

		if cli.EnqueueSpan(nil) {
			t.Fatalf("EnqueueSpan(nil) must return false")
		}
		if err := cli.BatchProcessor.Flush(context.Background()); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		if calls.Load() != 0 || cli.BatchProcessor.ExportedSpans() != 0 {
			t.Fatalf("EnqueueSpan(nil) must not export anything: calls=%d exported=%d", calls.Load(), cli.BatchProcessor.ExportedSpans())
		}
	})

	// 2. Unmarshalable span passes a field-by-field copy to OnExportError (race-safe under mutation).
	t.Run("UnmarshalableSpanCopiesMapFieldByField", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ingested":1}`))
		}))
		defer srv.Close()

		cbDone := make(chan map[string]any, 1)
		cli, err := NewClient(ClientConfig{
			BaseURL:            srv.URL,
			DisableRetries:     true,
			BatchExport:        true,
			BatchFlushInterval: time.Minute,
			OnExportError: func(batch []map[string]any, _ error) {
				time.Sleep(20 * time.Millisecond)
				if len(batch) == 1 {
					cbDone <- batch[0]
				}
			},
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer cli.Close()

		nested := map[string]any{"k": "orig"}
		bad := map[string]any{"name": "bad", "nested": nested, "ch": make(chan int)}
		if cli.EnqueueSpan(bad) {
			t.Fatalf("unmarshalable span must return false")
		}
		// Mutate caller's map immediately to detect aliasing under -race.
		bad["name"] = "mutated"
		nested["k"] = "mutated_nested"

		select {
		case got := <-cbDone:
			if got["name"] != "bad" {
				t.Fatalf("callback saw mutated top-level map: %v", got["name"])
			}
			if nm, ok := got["nested"].(map[string]any); !ok || nm["k"] != "orig" {
				t.Fatalf("callback saw mutated nested map: %#v", got["nested"])
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for OnExportError")
		}
	})

	// 3. OnExportError queue backpressure pauses normal drains until callback drains, so OnDrop fires; Flush/Close continue.
	t.Run("OnExportErrorQueueBoundedTriggersOnDrop", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"fail"}`))
		}))
		defer srv.Close()

		blockCb := make(chan struct{})
		cbEntered := make(chan struct{}, 1)
		var dropped atomic.Int32
		cli, err := NewClient(ClientConfig{
			BaseURL:            srv.URL,
			DisableRetries:     true,
			BatchExport:        true,
			BatchSize:          1,
			MaxQueueSize:       2,
			BatchFlushInterval: 50 * time.Millisecond,
			OnDrop: func(_ map[string]any) {
				dropped.Add(1)
			},
			OnExportError: func(_ []map[string]any, _ error) {
				select {
				case cbEntered <- struct{}{}:
				default:
				}
				<-blockCb
			},
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer func() {
			select {
			case <-blockCb:
			default:
				close(blockCb)
			}
			cli.Close()
		}()

		// Trigger first 2 failing exports so errQueuedSpans reaches MaxQueueSize (2).
		cli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "f1"})
		select {
		case <-cbEntered:
		case <-time.After(2 * time.Second):
			t.Fatalf("OnExportError never entered")
		}
		cli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "f2"})
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && cli.FailedSpans() < 2 {
			time.Sleep(10 * time.Millisecond)
		}
		if cli.FailedSpans() < 2 {
			t.Fatalf("expected 2 failed spans queued in callback, got %d", cli.FailedSpans())
		}

		// Now errQueue has MaxQueueSize (2) spans waiting: normal drains are skipped, so filling queue triggers OnDrop.
		sawDrop := false
		for i := 0; i < 6; i++ {
			if !cli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": fmt.Sprintf("fill-%d", i)}) {
				sawDrop = true
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if !sawDrop || dropped.Load() == 0 {
			t.Fatalf("expected OnDrop when OnExportError queue reached MaxQueueSize: sawDrop=%v dropped=%d", sawDrop, dropped.Load())
		}

		// Flush still proceeds (does not hang because of backpressure) once callback is unblocked.
		close(blockCb)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := cli.BatchProcessor.Flush(ctx); err != nil {
			t.Fatalf("Flush after unblocking OnExportError failed: %v", err)
		}
	})

	// 4. Kept batch that times out twice splits into halves with new idempotency keys.
	t.Run("KeptBatchSplitsAfterTwoTimeoutsWithNewKeys", func(t *testing.T) {
		var mu sync.Mutex
		type reqRecord struct {
			count int
			key   string
		}
		var records []reqRecord
		var exported atomic.Int32
		unblock := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			var body struct {
				Spans []map[string]any `json:"spans"`
			}
			_ = json.Unmarshal(raw, &body)
			mu.Lock()
			records = append(records, reqRecord{count: len(body.Spans), key: r.Header.Get("Idempotency-Key")})
			mu.Unlock()
			if len(body.Spans) > 2 {
				select {
				case <-unblock:
				case <-r.Context().Done():
				}
				return
			}
			exported.Add(int32(len(body.Spans)))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ingested":2}`))
		}))
		defer func() {
			close(unblock)
			srv.Close()
		}()

		cli, err := NewClient(ClientConfig{
			BaseURL:            srv.URL,
			Timeout:            60 * time.Millisecond,
			MaxRetries:         1,
			BackoffBase:        10 * time.Millisecond,
			BackoffMax:         20 * time.Millisecond,
			BatchExport:        true,
			BatchSize:          4,
			BatchFlushInterval: time.Hour,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer cli.Close()

		for i := 0; i < 4; i++ {
			if !cli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": fmt.Sprintf("split-%d", i)}) {
				t.Fatalf("enqueue %d failed", i)
			}
		}
		// Wait briefly for batchReady to trigger first attempt, or drive deterministically via Flush.
		// Flush #1 (or #2 if batchReady already fired timeout #1): keep flushing up to 4 times until success.
		var flushErr error
		for i := 0; i < 4; i++ {
			flushErr = cli.BatchProcessor.Flush(context.Background())
			if flushErr == nil {
				break
			}
		}
		if flushErr != nil {
			t.Fatalf("expected split halves to succeed, last Flush err: %v", flushErr)
		}
		if exported.Load() != 4 || cli.BatchProcessor.ExportedSpans() != 4 {
			t.Fatalf("expected all 4 spans exported after split: server=%d sdk=%d", exported.Load(), cli.BatchProcessor.ExportedSpans())
		}
		mu.Lock()
		defer mu.Unlock()
		origKeys := map[string]bool{}
		splitKeys := map[string]bool{}
		for _, rec := range records {
			if rec.count == 4 {
				origKeys[rec.key] = true
			} else if rec.count == 2 {
				splitKeys[rec.key] = true
			}
		}
		if len(origKeys) != 1 {
			t.Fatalf("expected 1 key for 4-span attempts before split, got %v", origKeys)
		}
		if len(splitKeys) != 2 {
			t.Fatalf("expected 2 distinct keys for split 2-span halves, got %v", splitKeys)
		}
		for sk := range splitKeys {
			if origKeys[sk] {
				t.Fatalf("split half reused original idempotency key %q", sk)
			}
		}
	})

	// 5. Concurrent EnqueueSpan + Close never loses an accepted span.
	t.Run("EnqueueBesideCloseNeverLosesAcceptedSpan", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ingested":1}`))
		}))
		defer srv.Close()

		for iter := 0; iter < 5; iter++ {
			cli, err := NewClient(ClientConfig{
				BaseURL:            srv.URL,
				DisableRetries:     true,
				BatchExport:        true,
				BatchSize:          8,
				MaxQueueSize:       1000,
				BatchFlushInterval: 50 * time.Millisecond,
			})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			var accepted atomic.Int64
			var wg sync.WaitGroup
			for g := 0; g < 4; g++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := 0; i < 40; i++ {
						if cli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "race"}) {
							accepted.Add(1)
						}
					}
				}()
			}
			time.Sleep(time.Millisecond)
			_ = cli.BatchProcessor.Shutdown(2 * time.Second)
			wg.Wait()
			cli.Close()
			done := cli.BatchProcessor.ExportedSpans() + cli.FailedSpans()
			if done != accepted.Load() {
				t.Fatalf("iter %d lost spans beside Close: accepted=%d exported=%d failed=%d",
					iter, accepted.Load(), cli.BatchProcessor.ExportedSpans(), cli.FailedSpans())
			}
		}
	})

	// 6. Flush when queue is empty at flush start must return promptly under steady traffic (0 != unlimited).
	t.Run("FlushWithEmptyQueueSnapshotReturnsPromptlyUnderSteadyTraffic", func(t *testing.T) {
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
			BatchSize:          1,
			BatchFlushInterval: time.Hour,
			MaxQueueSize:       1000,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer cli.Close()

		// Queue is empty at the exact moment Flush runs, while a producer immediately streams spans.
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					cli.EnqueueSpan(map[string]any{"trace_id": NewTraceID(), "name": "stream"})
					time.Sleep(2 * time.Millisecond)
				}
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		err = cli.BatchProcessor.Flush(ctx)
		close(stop)
		wg.Wait()
		if err != nil {
			t.Fatalf("Flush with 0-snapshot under steady traffic timed out / failed: %v", err)
		}
	})

	// 7. Parquet export: non-regular file (/dev/null), read-only dir fallback, and returning bytes on error.
	t.Run("ParquetDirectFallbackAndBytesOnError", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX permissions and /dev/null vary on Windows")
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("PAR1_FALLBACK_PAR1"))
		}))
		defer srv.Close()

		cli, err := NewClient(ClientConfig{BaseURL: srv.URL, DisableRetries: true})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer cli.Close()

		// Non-regular file (/dev/null) writes directly.
		if b, err := cli.ExportParquet(context.Background(), "SELECT 1", "/dev/null"); err != nil || string(b) != "PAR1_FALLBACK_PAR1" {
			t.Fatalf("ExportParquet(/dev/null) = (%q, %v)", string(b), err)
		}

		// Read-only parent directory with existing writable file falls back to direct write.
		roDir := filepath.Join(t.TempDir(), "ro")
		if err := os.MkdirAll(roDir, 0o755); err != nil {
			t.Fatalf("mkdir roDir: %v", err)
		}
		target := filepath.Join(roDir, "existing.parquet")
		if err := os.WriteFile(target, []byte("OLD"), 0o644); err != nil {
			t.Fatalf("seed target: %v", err)
		}
		if err := os.Chmod(roDir, 0o555); err != nil {
			t.Fatalf("chmod roDir: %v", err)
		}
		defer func() { _ = os.Chmod(roDir, 0o755) }()
		if os.Geteuid() != 0 {
			if _, err := cli.ExportParquet(context.Background(), "SELECT 1", target); err != nil {
				t.Fatalf("ExportParquet in read-only dir with writable file must fall back: %v", err)
			}
			got, err := os.ReadFile(target)
			if err != nil || string(got) != "PAR1_FALLBACK_PAR1" {
				t.Fatalf("fallback content = %q (err=%v)", string(got), err)
			}
		}

		// Error writing to directory still returns fetched Parquet bytes.
		dirPath := t.TempDir()
		raw, err := cli.ExportParquet(context.Background(), "SELECT 1", dirPath)
		if err == nil {
			t.Fatalf("ExportParquet to directory must fail")
		}
		if string(raw) != "PAR1_FALLBACK_PAR1" {
			t.Fatalf("ExportParquet must return fetched bytes on write error, got %q", string(raw))
		}

		// Writing to /dev/stdout when stdout is a pipe writes directly without symlink resolution failure.
		cmd := exec.Command(os.Args[0], "-test.run=^TestExportParquetStdoutPipeHelper$")
		cmd.Env = append(os.Environ(), "TRAJECTDB_PARQUET_PIPE_HELPER_URL="+srv.URL)
		pipedOut, pipeErr := cmd.Output()
		if pipeErr != nil {
			t.Fatalf("ExportParquet(/dev/stdout pipe) failed: %v", pipeErr)
		}
		if !strings.HasPrefix(string(pipedOut), "PAR1_FALLBACK_PAR1") {
			t.Fatalf("ExportParquet(/dev/stdout pipe) stdout = %q, want prefix %q", string(pipedOut), "PAR1_FALLBACK_PAR1")
		}
	})
}

func TestExportParquetStdoutPipeHelper(t *testing.T) {
	urlStr := os.Getenv("TRAJECTDB_PARQUET_PIPE_HELPER_URL")
	if urlStr == "" {
		return
	}
	cli, err := NewClient(ClientConfig{BaseURL: urlStr, DisableRetries: true})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()
	if _, err := cli.ExportParquet(context.Background(), "SELECT 1", "/dev/stdout"); err != nil {
		t.Fatalf("ExportParquet(/dev/stdout): %v", err)
	}
}

func TestReadTimeoutAndBudgetResponses(t *testing.T) {
	for _, mode := range []string{"headers", "body", "timeout", "resource_exhausted", "unavailable"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				if calls.Add(1) == 1 {
					switch mode {
					case "headers", "body":
						if mode == "body" {
							w.WriteHeader(http.StatusOK)
							w.(http.Flusher).Flush()
						}
						<-r.Context().Done()
					case "timeout":
						w.Header().Set("X-TrajectDB-Error-Class", mode)
						w.WriteHeader(http.StatusGatewayTimeout)
					case "resource_exhausted":
						w.Header().Set("X-TrajectDB-Error-Class", mode)
						w.WriteHeader(http.StatusTooManyRequests)
					case "unavailable":
						w.WriteHeader(http.StatusServiceUnavailable)
					}
					return
				}
				_, _ = io.WriteString(w, "{}")
			}))
			defer srv.Close()
			c, err := NewClient(ClientConfig{BaseURL: srv.URL, Timeout: 150 * time.Millisecond, MaxRetries: 2, BackoffBase: time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_, err = c.Query(context.Background(), "SELECT 1")
			if mode == "unavailable" {
				if err != nil || calls.Load() != 2 {
					t.Fatalf("expected one successful retry, calls=%d err=%v", calls.Load(), err)
				}
			} else if err == nil || calls.Load() != 1 {
				t.Fatalf("expected one failed request, calls=%d err=%v", calls.Load(), err)
			}
		})
	}
}

func TestBatchSizeAndServerLimits(t *testing.T) {
	var mu sync.Mutex
	var names []string
	keys := make(map[string]bool)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		if string(raw) == `{"spans":null}` {
			t.Error("nil spans must be an empty array")
		}
		var body struct {
			Spans []map[string]any
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Error(err)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		key := r.Header.Get("Idempotency-Key")
		if key == "" || keys[key] {
			t.Errorf("missing or repeated key on a distinct payload")
		}
		keys[key] = true
		if len(body.Spans) > 2 {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		for _, span := range body.Spans {
			names = append(names, span["name"].(string))
		}
		_, _ = io.WriteString(w, "{}")
	}))
	defer srv.Close()
	c, err := NewClient(ClientConfig{BaseURL: srv.URL, BatchExport: true, BatchSize: 20000, BatchFlushInterval: time.Minute, DisableRetries: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.IngestSpans(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	p := c.BatchProcessor
	if p.maxBatchSize != 10000 {
		t.Errorf("batch size = %d", p.maxBatchSize)
	}
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		if !p.Enqueue(map[string]any{"name": name}) {
			t.Fatal("unexpected drop")
		}
	}
	if err := p.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(names, "") != "abcde" || p.ExportedSpans() != 5 || p.FailedSpans() != 0 {
		t.Fatalf("got %v, exported %d, failed %d", names, p.ExportedSpans(), p.FailedSpans())
	}
}

func TestSpanBatchEncodedLimit(t *testing.T) {
	items := []json.RawMessage{json.RawMessage(`{"name":"α"}`), json.RawMessage(`{"name":"b"}`)}
	size := len(buildRawSpansBatchPayload(items))
	if !spanBatchFits(items, size) || spanBatchFits(items, size-1) {
		t.Fatal("batch size must include the envelope, separator and UTF-8 bytes")
	}
}

func TestQueryResponsePreservesAdditionalOutput(t *testing.T) {
	var q QueryResponse
	if err := json.Unmarshal([]byte(`{"text":"tree","detail":{"id":9007199254740993}}`), &q); err != nil {
		t.Fatal(err)
	}
	if q.Text != "tree" || q.Detail.(map[string]any)["id"] != json.Number("9007199254740993") {
		t.Fatalf("query output: %+v", q)
	}
	if err := json.Unmarshal([]byte("{}"), &q); err != nil || q.Detail != nil || q.Text != "" {
		t.Fatalf("stale query output: %+v, err=%v", q, err)
	}
}

// scriptedServer answers each request with reply(call, rows); status 0 drops the reply.
func scriptedServer(t *testing.T, reply func(call int, rows int) (int, string)) (string, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body struct {
			Spans []map[string]any
		}
		_ = json.Unmarshal(raw, &body)
		status, text := reply(int(calls.Add(1)), len(body.Spans))
		if status == 0 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Errorf("hijack: %v", err)
				return
			}
			_ = conn.Close()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, text)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &calls
}

func TestCommittedBodyAndLostReplyThen500AreAmbiguous(t *testing.T) {
	newClient := func(t *testing.T, url string, batch bool) *Client {
		t.Helper()
		cli, err := NewClient(ClientConfig{
			BaseURL: url, MaxRetries: 1, BackoffBase: time.Millisecond, BackoffMax: 2 * time.Millisecond,
			BatchExport: batch, BatchSize: 16, BatchFlushInterval: time.Minute,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(cli.Close)
		return cli
	}
	wantAmbiguous := func(t *testing.T, err error, status int) *AmbiguousWriteError {
		t.Helper()
		var amb *AmbiguousWriteError
		if !errors.As(err, &amb) || amb.Status != status {
			t.Fatalf("expected AmbiguousWriteError(%d), got %T: %v", status, err, err)
		}
		return amb
	}
	export := func(t *testing.T, url string, spans int) *BatchSpanProcessor {
		t.Helper()
		p := newClient(t, url, true).BatchProcessor
		for i := 0; i < spans; i++ {
			if !p.Enqueue(map[string]any{"name": fmt.Sprintf("span-%d", i)}) {
				t.Fatal("unexpected drop")
			}
		}
		if err := p.Flush(context.Background()); err != nil {
			t.Fatalf("batch stayed pending: %v", err)
		}
		return p
	}
	ctx := context.Background()

	t.Run("committed_body", func(t *testing.T) {
		url, calls := scriptedServer(t, func(int, int) (int, string) {
			return 500, `{"error":"write committed at raft_index=7","committed":true,"retryable":false}`
		})
		_, err := newClient(t, url, false).Query(ctx, "UPDATE t SET x = 1")
		wantAmbiguous(t, err, 500)
		if calls.Load() != 1 {
			t.Fatalf("sent %d requests, want 1", calls.Load())
		}
	})
	t.Run("lost_reply_then_500", func(t *testing.T) {
		url, calls := scriptedServer(t, func(call, _ int) (int, string) {
			if call == 1 {
				return 0, ""
			}
			return 500, `{"error":"storage error"}`
		})
		_, err := newClient(t, url, false).IngestSpan(ctx, map[string]any{"name": "lost"})
		if amb := wantAmbiguous(t, err, 500); amb.IdempotencyKey == "" {
			t.Fatal("the error must carry the idempotency key")
		}
		if calls.Load() != 2 {
			t.Fatalf("sent %d requests, want 2", calls.Load())
		}
	})
	t.Run("definite_errors_stay_definite", func(t *testing.T) {
		for status, text := range map[int]string{
			400: `{"error":"bad value {\"committed\": true}"}`,
			500: `{"error":"storage error"}`,
		} {
			url, _ := scriptedServer(t, func(int, int) (int, string) { return status, text })
			_, err := newClient(t, url, false).Query(ctx, "UPDATE t SET x = 1")
			var he *HTTPError
			if !errors.As(err, &he) || he.Status != status {
				t.Fatalf("expected HTTPError(%d), got %T: %v", status, err, err)
			}
		}
	})
	t.Run("unkeyed_delete_reported_by_the_server", func(t *testing.T) {
		url, _ := scriptedServer(t, func(int, int) (int, string) {
			return 500, `{"error":"wal fsync failed","ambiguous":true}`
		})
		_, err := newClient(t, url, false).doRaw(ctx, http.MethodDelete, "/api/v1/streaming/sources/s", nil)
		wantAmbiguous(t, err, 500)
	})
	for _, status := range []int{400, 403, 413, 422} {
		t.Run(fmt.Sprintf("batch_%d_after_lost_reply_is_split", status), func(t *testing.T) {
			text := `{"error":"batch rejected"}`
			if status == 403 {
				text = crossTenantRefusal
			}
			url, _ := scriptedServer(t, func(call, rows int) (int, string) {
				switch {
				case call == 1:
					return 0, ""
				case rows > 2:
					return status, text
				}
				return 200, `{}`
			})
			if p := export(t, url, 4); p.ExportedSpans() != 4 || p.FailedSpans() != 0 {
				t.Fatalf("HTTP %d exported %d, failed %d, want 4 and 0", status, p.ExportedSpans(), p.FailedSpans())
			}
		})
	}
	t.Run("batch_plain_409_after_lost_reply_fails_at_once", func(t *testing.T) {
		url, calls := scriptedServer(t, func(call, _ int) (int, string) {
			if call == 1 {
				return 0, ""
			}
			return 409, `{"error":"conflict"}`
		})
		p := export(t, url, 2)
		if p.FailedSpans() != 2 || calls.Load() != 2 {
			t.Fatalf("failed %d after %d requests, want 2 and 2", p.FailedSpans(), calls.Load())
		}
	})
	for _, status := range []int{400, 403, 413, 422} {
		t.Run(fmt.Sprintf("batch_%d_reported_ambiguous_is_not_split", status), func(t *testing.T) {
			url, calls := scriptedServer(t, func(int, int) (int, string) {
				return status, `{"error":"unknown","ambiguous":true}`
			})
			p := export(t, url, 4)
			if p.ExportedSpans() != 0 || p.FailedSpans() != 4 || calls.Load() != 1 {
				t.Fatalf("HTTP %d exported %d, failed %d after %d requests, want 0, 4 and 1",
					status, p.ExportedSpans(), p.FailedSpans(), calls.Load())
			}
		})
	}
}

const (
	crossTenantRefusal = `{"error":"forbidden: cross-tenant span write rejected (tenant_id='b' not permitted for role 'writer')"}`
	readOnlyRefusal    = `{"error":"forbidden: role 'reader' lacks write privileges"}`
	partialRefusal     = `{"ingested":2,"rejected":2,"shards_written":1,"error":"shard 1 HTTP 400: bad"}`
)

type batchExportResult struct {
	requests         [][]string // span names of each request
	failures         [][]string // span names of each OnExportError call
	exported, failed int64
}

// exportOneBatch sends spans s0..s<n-1> as one batch and answers every request with reply.
// Status 0 drops the reply.
func exportOneBatch(t *testing.T, spans int, reply func(call int, names []string) (int, string)) batchExportResult {
	t.Helper()
	var mu sync.Mutex
	var res batchExportResult
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Spans []struct{ Name string } }
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
		}
		names := make([]string, 0, len(body.Spans))
		for _, sp := range body.Spans {
			names = append(names, sp.Name)
		}
		mu.Lock()
		res.requests = append(res.requests, names)
		call := len(res.requests)
		mu.Unlock()
		status, text := reply(call, names)
		if status == 0 {
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, text)
	}))
	defer srv.Close()
	cli, err := NewClient(ClientConfig{
		BaseURL: srv.URL, MaxRetries: 1, BackoffBase: time.Millisecond, BackoffMax: 2 * time.Millisecond,
		BatchExport: true, BatchSize: spans + 1, MaxQueueSize: spans + 1, BatchFlushInterval: time.Minute,
		OnExportError: func(batch []map[string]any, _ error) {
			names := make([]string, 0, len(batch))
			for _, sp := range batch {
				names = append(names, fmt.Sprint(sp["name"]))
			}
			mu.Lock()
			res.failures = append(res.failures, names)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	p := cli.BatchProcessor
	for i := 0; i < spans; i++ {
		if !p.Enqueue(map[string]any{"name": fmt.Sprintf("s%d", i)}) {
			t.Fatal("unexpected drop")
		}
	}
	if err := p.Flush(context.Background()); err != nil {
		t.Fatalf("batch stayed pending: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	res.exported, res.failed = p.ExportedSpans(), p.FailedSpans()
	return res
}

func (r batchExportResult) check(t *testing.T, requests, failures int, exported, failed int64) {
	t.Helper()
	reported := map[string]bool{}
	total := 0
	for _, names := range r.failures {
		for _, name := range names {
			reported[name] = true
			total++
		}
	}
	if len(r.requests) != requests || len(r.failures) != failures || r.exported != exported || r.failed != failed {
		t.Fatalf("%d requests, %d callbacks, %d exported, %d failed; want %d, %d, %d, %d",
			len(r.requests), len(r.failures), r.exported, r.failed, requests, failures, exported, failed)
	}
	if int64(total) != failed || int64(len(reported)) != failed {
		t.Fatalf("callbacks reported %d spans, %d distinct, want %d", total, len(reported), failed)
	}
}

func TestPartiallyAcceptedBatchIsNotResent(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"400":                 {400, partialRefusal},
		"413":                 {413, partialRefusal},
		"422":                 {422, partialRefusal},
		"403_per_span_policy": {403, `{"ingested":2,"shards_written":1,"error":"forbidden: cross-tenant span write rejected"}`},
		"only_ingested":       {400, `{"ingested":2,"error":"bad"}`},
		"only_shards_written": {400, `{"shards_written":1,"error":"bad"}`},
	} {
		t.Run(name, func(t *testing.T) {
			exportOneBatch(t, 4, func(int, []string) (int, string) { return tc.status, tc.body }).check(t, 1, 1, 0, 4)
		})
	}
	t.Run("after_lost_reply", func(t *testing.T) {
		// The second request is the client's own retry under the same key.
		exportOneBatch(t, 4, func(call int, _ []string) (int, string) {
			if call == 1 {
				return 0, ""
			}
			return 400, partialRefusal
		}).check(t, 2, 1, 0, 4)
	})
	t.Run("half_of_a_split_batch", func(t *testing.T) {
		res := exportOneBatch(t, 8, func(call int, _ []string) (int, string) {
			switch call {
			case 1:
				return 400, `{"error":"invalid span payload"}`
			case 2:
				return 400, partialRefusal
			}
			return 200, `{}`
		})
		res.check(t, 3, 1, 4, 4)
		if got := strings.Join(res.failures[0], ","); got != "s0,s1,s2,s3" {
			t.Fatalf("failed %s, want the partially stored half only", got)
		}
	})
}

func TestMissingWritePrivilegeFailsBatchAfterOneRequest(t *testing.T) {
	exportOneBatch(t, 64, func(int, []string) (int, string) { return 403, readOnlyRefusal }).check(t, 1, 1, 0, 64)

	t.Run("half_of_a_split_batch", func(t *testing.T) {
		exportOneBatch(t, 64, func(call int, _ []string) (int, string) {
			if call == 1 {
				return 413, `{"error":"payload too large"}`
			}
			return 403, readOnlyRefusal
		}).check(t, 2, 1, 0, 64)
	})
}

func TestCrossTenantSpanIsIsolatedFromBatch(t *testing.T) {
	res := exportOneBatch(t, 8, func(_ int, names []string) (int, string) {
		for _, name := range names {
			if name == "s5" {
				return 403, crossTenantRefusal
			}
		}
		return 200, `{}`
	})
	// 8; 0-3; 4-7; 4-5; 4; 5; 6-7
	res.check(t, 7, 1, 7, 1)
	if res.failures[0][0] != "s5" {
		t.Fatalf("failed %v, want s5", res.failures[0])
	}
}

func TestMalformedHostFailsBatchAfterOneRequest(t *testing.T) {
	for _, body := range []string{`{"error":"malformed Host header"}`, "malformed Host header"} {
		exportOneBatch(t, 64, func(int, []string) (int, string) { return 400, body }).check(t, 1, 1, 0, 64)
	}
}

func TestSplittingFullyRejectedBatchIsCapped(t *testing.T) {
	refuse := func(int, []string) (int, string) { return 400, `{"error":"invalid span payload"}` }
	// 4 requests reach the first 8 spans, and 14 more refuse each of them. The eighth refusal
	// reports its span together with the 56 spans that were not tried.
	res := exportOneBatch(t, 64, refuse)
	res.check(t, 18, 8, 0, 64)
	if got := len(res.failures[7]); got != 57 {
		t.Fatalf("last callback reported %d spans, want 57", got)
	}

	t.Run("not_after_an_accepted_span", func(t *testing.T) {
		res := exportOneBatch(t, 32, func(_ int, names []string) (int, string) {
			if len(names) == 1 && (names[0] == "s0" || names[0] == "s31") {
				return 200, `{}`
			}
			return refuse(0, nil)
		})
		res.check(t, 63, 30, 2, 30)
	})
	t.Run("request_limit", func(t *testing.T) {
		for rootSize, limit := range map[int]int{2: 64, 32: 64, 33: 66, 1000: 2000} {
			split := newSplitTracker(rootSize)
			split.accepted(1)
			for i := 1; i < limit; i++ {
				if split.refused(2) {
					t.Fatalf("batch of %d stopped after %d requests, want %d", rootSize, i, limit)
				}
			}
			if !split.refused(2) {
				t.Fatalf("batch of %d did not stop after %d requests", rootSize, limit)
			}
		}
	})
}

func TestClassifyBatch4xx(t *testing.T) {
	for _, tc := range []struct {
		status       int
		body         string
		ingested     int64
		shards       int64
		requestLevel bool
	}{
		{400, partialRefusal, 2, 1, false},
		{400, `{"ingested":-1,"shards_written":"1","error":"bad"}`, 0, 0, false},
		{400, `{"ingested":true,"shards_written":null,"error":"bad"}`, 0, 0, false},
		{400, "", 0, 0, false},
		{400, `["malformed host"]`, 0, 0, true},
		{400, `{"message":"Unsupported Media Type"}`, 0, 0, true},
		{400, `{"error":"invalid span payload","hint":"unauthorized"}`, 0, 0, false},
		{422, `{"error":"Method not allowed"}`, 0, 0, true},
		{413, `{"error":"forbidden"}`, 0, 0, false},
		{403, readOnlyRefusal, 0, 0, true},
		{403, "", 0, 0, true},
		{403, crossTenantRefusal, 0, 0, false},
		{403, `{"error":"forbidden: cross-tenant span write rejected (unknown role 'x')"}`, 0, 0, true},
		{403, `{"error":"forbidden: cross-tenant span write rejected: invalid trace_id policy"}`, 0, 0, true},
		{403, `{"error":"forbidden: multi-tenant role 'writer' must specify 'tenant_id' on span write"}`, 0, 0, false},
		{403, `{"error":"geo_residency_violation: tenant 'b' forbids write to region 'eu'"}`, 0, 0, false},
	} {
		ingested, shards, requestLevel := classifyBatch4xx(tc.body, tc.status)
		if ingested != tc.ingested || shards != tc.shards || requestLevel != tc.requestLevel {
			t.Errorf("HTTP %d %s: got %d, %d, %v", tc.status, tc.body, ingested, shards, requestLevel)
		}
	}
}

func TestSplittableRejectionStatuses(t *testing.T) {
	for _, status := range []int{400, 403, 413, 422} {
		if !isSplittableRejection(&HTTPError{Status: status}) {
			t.Fatalf("HTTP %d should be splittable", status)
		}
		if isSplittableRejection(&AmbiguousWriteError{Status: status, serverReported: true}) {
			t.Fatalf("HTTP %d server-reported ambiguity must not split", status)
		}
	}
	if isSplittableRejection(&HTTPError{Status: 409}) {
		t.Fatal("plain 409 must not split")
	}
}

func TestServerReportedAmbiguousWriteReturnsAmbiguousWriteError(t *testing.T) {
	// 1. HTTP 500 with SQLSTATE 40003 / outcome_unknown=true returns AmbiguousWriteError.
	t.Run("sqlstate_40003_500", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":"SQLSTATE 40003: propose outcome unknown","outcome_unknown":true,"retryable":false}`)
		}))
		defer srv.Close()
		cli, err := NewClient(ClientConfig{BaseURL: srv.URL, MaxRetries: 2, BackoffBase: time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()
		_, err = cli.Query(context.Background(), "UPDATE t SET x = 1")
		var amb *AmbiguousWriteError
		if !errors.As(err, &amb) || amb.Status != http.StatusInternalServerError {
			t.Fatalf("expected AmbiguousWriteError(500), got %T: %v", err, err)
		}
	})

	// 2. Nested shard error containing SQLSTATE 40003 returns AmbiguousWriteError.
	t.Run("nested_shard_40003", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":"shard_insert_failure","shards":[{"shard":1,"error":"SQLSTATE 40003: leader lost"}]}`)
		}))
		defer srv.Close()
		cli, err := NewClient(ClientConfig{BaseURL: srv.URL, DisableRetries: true})
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()
		_, err = cli.Query(context.Background(), "INSERT INTO t VALUES (1)")
		var amb *AmbiguousWriteError
		if !errors.As(err, &amb) || amb.Status != http.StatusInternalServerError {
			t.Fatalf("expected AmbiguousWriteError(500) for nested shard error, got %T: %v", err, err)
		}
	})

	// 3. First 503 with ambiguous=true followed by 503 with ambiguous=false retains AmbiguousWriteError.
	t.Run("503_ambiguous_retained_across_retries", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadAll(r.Body)
			n := calls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusServiceUnavailable)
			if n == 1 {
				_, _ = io.WriteString(w, `{"error":"wal fsync failed","ambiguous":true}`)
				return
			}
			_, _ = io.WriteString(w, `{"error":"wal latched","ambiguous":false}`)
		}))
		defer srv.Close()
		cli, err := NewClient(ClientConfig{BaseURL: srv.URL, MaxRetries: 2, BackoffBase: time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()
		_, err = cli.IngestSpans(context.Background(), []map[string]any{{"name": "s1"}})
		var amb *AmbiguousWriteError
		if !errors.As(err, &amb) || amb.Status != http.StatusServiceUnavailable {
			t.Fatalf("expected AmbiguousWriteError(503) after ambiguous first reply, got %T: %v", err, err)
		}
		if calls.Load() != 3 {
			t.Fatalf("expected 3 attempts, got %d", calls.Load())
		}
	})
}

func TestRetriedDeleteReturning404AfterLostReplyIsAmbiguous(t *testing.T) {
	// Attempt 1 drops connection after receiving DELETE; attempt 2 returns 404 -> AmbiguousWriteError.
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			if hj, ok := w.(http.Hijacker); ok {
				conn, _, err := hj.Hijack()
				if err == nil {
					_ = conn.Close()
					return
				}
			}
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"not found"}`)
	}))
	defer srv.Close()

	cli, err := NewClient(ClientConfig{BaseURL: srv.URL, MaxRetries: 2, BackoffBase: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	_, err = cli.doRaw(context.Background(), http.MethodDelete, "/api/v1/streaming/sources/src1", nil)
	var amb *AmbiguousWriteError
	if !errors.As(err, &amb) || amb.Status != http.StatusNotFound {
		t.Fatalf("expected AmbiguousWriteError(404) on retried DELETE after lost reply, got %T: %v", err, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 attempts, got %d", calls.Load())
	}

	// Direct 404 on attempt 1 remains a definite HTTPError(404).
	srv404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"not found"}`)
	}))
	defer srv404.Close()
	cli404, err := NewClient(ClientConfig{BaseURL: srv404.URL, MaxRetries: 2, BackoffBase: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer cli404.Close()
	_, err = cli404.doRaw(context.Background(), http.MethodDelete, "/api/v1/streaming/sources/missing", nil)
	var he *HTTPError
	if !errors.As(err, &he) || he.Status != http.StatusNotFound {
		t.Fatalf("expected definite HTTPError(404), got %T: %v", err, err)
	}
}

func TestQuerySQLReadOnlyClassificationAndAmbiguity(t *testing.T) {
	readOnlyCases := []string{
		"SELECT 1",
		"/* c */ -- line\n WITH x AS (SELECT 1 AS n) SELECT n FROM x",
		"WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM r WHERE n < 5) SELECT * FROM r",
		"WITH x AS (SELECT 'INSERT' AS op) SELECT op FROM x",
		"(SELECT 1) UNION ALL (SELECT 2) ORDER BY 1 LIMIT 5",
		"MINE GRPO GROUPS FROM spans",
		"RECALL MEMORY 'preferences'",
		"HYBRID SEARCH 'agent loop'",
		"STATS",
		"EXPLAIN INSERT INTO t VALUES (1)",
		"EXPLAIN ANALYZE SELECT 1",
		"EXPLAIN (ANALYZE, FORMAT JSON) SELECT 1",
		"EXPLAIN ANALYZE WITH x AS (SELECT 1) SELECT * FROM x",
		"SELECT 1; ",
	}
	for _, sql := range readOnlyCases {
		payload, _ := json.Marshal(map[string]string{"query": sql})
		if !isReadOnlySQLPayload(payload) {
			t.Fatalf("expected read-only SQL classification for %q", sql)
		}
	}

	mutatingCases := []string{
		"INSERT INTO t VALUES (1)",
		"EXPLAIN ANALYZE INSERT INTO t VALUES (1)",
		"EXPLAIN (FORMAT JSON, ANALYZE) DELETE FROM t",
		"EXPLAIN ANALYZE WITH x AS (SELECT 1) INSERT INTO t SELECT * FROM x",
		"WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d",
		"WITH x AS (SELECT 1) UPDATE t SET a = 1",
		"SELECT 1; INSERT INTO t VALUES (1)",
		"ANALYZE TABLE spans",
		"/* unterminated comment SELECT 1",
	}
	for _, sql := range mutatingCases {
		payload, _ := json.Marshal(map[string]string{"query": sql})
		if isReadOnlySQLPayload(payload) {
			t.Fatalf("expected mutating SQL classification for %q", sql)
		}
	}

	// End-to-end transport drop check: EXPLAIN ANALYZE INSERT -> AmbiguousWriteError;
	// WITH ... SELECT and MINE GRPO GROUPS -> plain transport error (not AmbiguousWriteError).
	dropSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		if hj, ok := w.(http.Hijacker); ok {
			conn, _, err := hj.Hijack()
			if err == nil {
				_ = conn.Close()
				return
			}
		}
	}))
	defer dropSrv.Close()

	cli, err := NewClient(ClientConfig{BaseURL: dropSrv.URL, MaxRetries: 0, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	_, err = cli.Query(context.Background(), "EXPLAIN ANALYZE INSERT INTO t VALUES (1)")
	var amb *AmbiguousWriteError
	if !errors.As(err, &amb) {
		t.Fatalf("expected AmbiguousWriteError for EXPLAIN ANALYZE INSERT on lost reply, got %T: %v", err, err)
	}

	for _, roSQL := range []string{
		"WITH x AS (SELECT 1 AS n) SELECT n FROM x",
		"(SELECT 1)",
		"MINE GRPO GROUPS FROM spans",
		"EXPLAIN ANALYZE SELECT 1",
	} {
		_, err = cli.Query(context.Background(), roSQL)
		if err == nil {
			t.Fatalf("expected transport error for %q, got nil", roSQL)
		}
		var roAmb *AmbiguousWriteError
		if errors.As(err, &roAmb) {
			t.Fatalf("read-only query %q must not return AmbiguousWriteError: %v", roSQL, err)
		}
	}
}

func TestSdkHardening(t *testing.T) {
	t.Run("B1_IngestSpanNilRejectedLocally", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"accepted":1}`))
		}))
		defer srv.Close()
		cli, err := NewClient(ClientConfig{BaseURL: srv.URL, DisableRetries: true})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer cli.Close()
		if _, err := cli.IngestSpan(context.Background(), nil); err == nil {
			t.Fatalf("expected error for IngestSpan(ctx, nil), got nil")
		}
		if calls.Load() != 0 {
			t.Fatalf("IngestSpan(ctx, nil) must not send HTTP request, got %d calls", calls.Load())
		}
	})

	t.Run("MutationGatedAmbiguity409AndFlattenedShard", func(t *testing.T) {
		var postAttempt atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if r.Method == http.MethodGet || (r.URL.Path == "/api/v1/query" && strings.Contains(string(body), "SELECT")) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"SQLSTATE 40003 quoted in read","ambiguous":true}`))
				return
			}
			n := postAttempt.Add(1)
			if n == 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"outcome_unknown":true,"error":"in-flight"}`))
				return
			}
			if n == 2 {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"storage failure"}`))
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"shard 0 HTTP 500: {\"ambiguous\":true,\"detail\":\"raft timeout\"}"}`))
		}))
		defer srv.Close()
		cli, err := NewClient(ClientConfig{
			BaseURL:     srv.URL,
			MaxRetries:  2,
			BackoffBase: 5 * time.Millisecond,
			BackoffMax:  10 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer cli.Close()

		// Read errors quoting SQLSTATE 40003 / ambiguous=true must stay *HTTPError, NOT *AmbiguousWriteError.
		_, err = cli.doRaw(context.Background(), http.MethodGet, "/health", nil)
		var amb *AmbiguousWriteError
		var he *HTTPError
		if errors.As(err, &amb) || !errors.As(err, &he) {
			t.Fatalf("GET health error must be *HTTPError, got %T: %v", err, err)
		}
		_, err = cli.Query(context.Background(), "SELECT 1")
		if errors.As(err, &amb) || !errors.As(err, &he) {
			t.Fatalf("SELECT query error must be *HTTPError, got %T: %v", err, err)
		}

		// Flagged 409 + Retry-After followed by plain 500 must preserve *AmbiguousWriteError.
		_, err = cli.IngestSpan(context.Background(), map[string]any{"name": "flagged409"})
		if !errors.As(err, &amb) {
			t.Fatalf("flagged 409 followed by 500 must return *AmbiguousWriteError, got %T: %v", err, err)
		}

		// Flattened coordinator shard string with embedded JSON "ambiguous":true returns *AmbiguousWriteError.
		_, err = cli.IngestSpan(context.Background(), map[string]any{"name": "flattened"})
		if !errors.As(err, &amb) {
			t.Fatalf("flattened shard ambiguous flag must return *AmbiguousWriteError, got %T: %v", err, err)
		}
	})

	t.Run("SanitizedRedirectAndReceiptErrors", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadAll(r.Body)
			if r.Method == http.MethodGet {
				w.Header().Set("Location", "https://alice:topsecret@other.test/next?token=secret_tok#frag")
				w.WriteHeader(http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"ambiguous":true,"detail":"secret"}`))
		}))
		defer srv.Close()
		cli, err := NewClient(ClientConfig{BaseURL: srv.URL, DisableRetries: true})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer cli.Close()

		_, err = cli.doRaw(context.Background(), http.MethodGet, "/health", nil)
		if err == nil {
			t.Fatalf("expected redirect error")
		}
		if strings.Contains(err.Error(), "topsecret") || strings.Contains(err.Error(), "secret_tok") {
			t.Fatalf("redirect error exposed credentials/query: %q", err.Error())
		}
		if !strings.Contains(err.Error(), "https://other.test/next") {
			t.Fatalf("redirect error missing sanitized URL: %q", err.Error())
		}

		fullKey := "receipt-secret-abcdef1234567890"
		_, err = cli.doRawWithIdempotencyKey(context.Background(), http.MethodPost, "/api/v1/spans", []byte(`{"name":"x"}`), fullKey)
		var amb *AmbiguousWriteError
		if !errors.As(err, &amb) {
			t.Fatalf("expected *AmbiguousWriteError, got %T: %v", err, err)
		}
		if amb.IdempotencyKey != fullKey {
			t.Fatalf("struct IdempotencyKey mismatch: %q", amb.IdempotencyKey)
		}
		if strings.Contains(amb.Error(), fullKey) {
			t.Fatalf("AmbiguousWriteError.Error() must redact full receipt key: %q", amb.Error())
		}
	})

	t.Run("SQLEscapeStringsAndTransportRetry", func(t *testing.T) {
		if !isReadOnlySQLPayload([]byte(`{"query":"SELECT E'it\\'s; DROP TABLE spans'"}`)) {
			t.Fatalf("PostgreSQL E'...' with escaped quote should be read-only")
		}
		if !isReadOnlySQLPayload([]byte(`{"query":"SELECT e'can\\'t; INSERT INTO x VALUES (1)'"}`)) {
			t.Fatalf("lowercase e'...' with escaped quote should be read-only")
		}
		if isReadOnlySQLPayload([]byte(`{"query":"SELECT E'ends\\\\'; DROP TABLE spans"}`)) {
			t.Fatalf("escaped backslash before closing quote must classify subsequent DROP as mutating")
		}
		if isReadOnlySQLPayload([]byte(`{"query":"SELECT 'ends\\'; DROP TABLE spans"}`)) {
			t.Fatalf("standard string backslash is literal; subsequent DROP must be mutating")
		}
		if isReadOnlySQLPayload([]byte(`{"query":"SELECT E'unterminated\\'"}`)) {
			t.Fatalf("unterminated escape string must be classified conservatively as mutating")
		}

		// Transport drop on E'...' read query retries cleanly and returns rows.
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadAll(r.Body)
			if attempts.Add(1) == 1 {
				hj, ok := w.(http.Hijacker)
				if ok {
					conn, _, err := hj.Hijack()
					if err == nil {
						_ = conn.Close()
						return
					}
				}
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"columns":["v"],"rows":[{"v":"ok"}],"row_count":1}`))
		}))
		defer srv.Close()
		cli, err := NewClient(ClientConfig{
			BaseURL:     srv.URL,
			MaxRetries:  1,
			BackoffBase: 5 * time.Millisecond,
			BackoffMax:  10 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer cli.Close()
		qRes, err := cli.Query(context.Background(), "SELECT E'it\\'s; DROP TABLE spans' AS v")
		if err != nil {
			t.Fatalf("E'...' SELECT should retry cleanly on dropped reply, got %v", err)
		}
		if qRes.RowCount != 1 || attempts.Load() != 2 {
			t.Fatalf("expected 1 row after 2 attempts, got rowCount=%d attempts=%d", qRes.RowCount, attempts.Load())
		}
	})

	t.Run("SameOriginAllowedDifferentPortBlockedAndParquetPreserved", func(t *testing.T) {
		var otherPortHits atomic.Int32
		otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			otherPortHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("PAR1-WRONG-PORT"))
		}))
		defer otherSrv.Close()

		var sameOriginHits atomic.Int32
		mainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadAll(r.Body)
			switch r.URL.Path {
			case "/api/v1/spans":
				w.Header().Set("Location", "/api/v1/spans/v2")
				w.WriteHeader(http.StatusTemporaryRedirect)
			case "/api/v1/spans/v2":
				sameOriginHits.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"accepted":1}`))
			case "/api/v1/export/parquet":
				w.Header().Set("Location", otherSrv.URL+"/api/v1/export/parquet")
				w.WriteHeader(http.StatusTemporaryRedirect)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer mainSrv.Close()

		cli, err := NewClient(ClientConfig{
			BaseURL:        mainSrv.URL,
			APIKey:         "parquet-secret",
			DisableRetries: true,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer cli.Close()

		// Same-origin 307 redirect IS followed by default.
		res, err := cli.IngestSpan(context.Background(), map[string]any{"name": "same-origin"})
		if err != nil || res["accepted"] != json.Number("1") || sameOriginHits.Load() != 1 {
			t.Fatalf("same-origin 307 failed: res=%v err=%v hits=%d", res, err, sameOriginHits.Load())
		}

		// Different-port 307 redirect on Parquet export MUST fail and preserve existing target file atomically.
		tmpDir := t.TempDir()
		outPath := filepath.Join(tmpDir, "existing.parquet")
		original := []byte("ORIGINAL_PARQUET_SENTINEL")
		if err := os.WriteFile(outPath, original, 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		_, err = cli.ExportParquet(context.Background(), "SELECT 1", outPath)
		var he *HTTPError
		if !errors.As(err, &he) || he.Status != http.StatusTemporaryRedirect {
			t.Fatalf("expected 307 HTTPError on cross-port Parquet redirect, got %T: %v", err, err)
		}
		if otherPortHits.Load() != 0 {
			t.Fatalf("cross-port target must never receive request, got %d hits", otherPortHits.Load())
		}
		got, err := os.ReadFile(outPath)
		if err != nil || string(got) != string(original) {
			t.Fatalf("existing Parquet file must be preserved atomically, got %q err=%v", string(got), err)
		}
	})
}

func TestExportParquetDownloadLongerThanTimeout(t *testing.T) {
	var requests atomic.Int32
	body := []byte("first-" + strings.Repeat("chunk-", 9))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "first-")
		if flusher != nil {
			flusher.Flush()
		}
		for i := 0; i < 9; i++ {
			time.Sleep(60 * time.Millisecond)
			_, _ = io.WriteString(w, "chunk-")
			if flusher != nil {
				flusher.Flush()
			}
		}
	}))
	cli, err := NewClient(ClientConfig{BaseURL: server.URL, Timeout: 200 * time.Millisecond, BackoffBase: time.Millisecond})
	if err != nil {
		server.Close()
		t.Fatalf("NewClient: %v", err)
	}
	outPath := filepath.Join(t.TempDir(), "long.parquet")
	got, err := cli.ExportParquet(context.Background(), "SELECT 1", outPath)
	cli.Close()
	server.Close()
	if err != nil {
		t.Fatalf("steady download should succeed: %v", err)
	}
	if requests.Load() != 1 {
		t.Fatalf("steady download sent %d requests, want 1", requests.Load())
	}
	if string(got) != string(body) {
		t.Fatalf("download body = %q, want %q", got, body)
	}
	written, err := os.ReadFile(outPath)
	if err != nil || string(written) != string(body) {
		t.Fatalf("written body = %q, err=%v, want %q", written, err, body)
	}

	var stalledRequests atomic.Int32
	stalled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stalledRequests.Add(1)
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "first-")
		if flusher != nil {
			flusher.Flush()
		}
		<-r.Context().Done()
	}))
	cli, err = NewClient(ClientConfig{BaseURL: stalled.URL, Timeout: 200 * time.Millisecond, BackoffBase: time.Millisecond})
	if err != nil {
		stalled.Close()
		t.Fatalf("NewClient stalled: %v", err)
	}
	started := time.Now()
	_, err = cli.ExportParquet(context.Background(), "SELECT 1", "")
	elapsed := time.Since(started)
	cli.Close()
	stalled.Close()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("stalled download error = %v, want DeadlineExceeded", err)
	}
	if stalledRequests.Load() != 1 {
		t.Fatalf("stalled download sent %d requests, want 1", stalledRequests.Load())
	}
	if elapsed < 150*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("stalled download elapsed %s, want about 200ms", elapsed)
	}

	var canceledRequests atomic.Int32
	cancelled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		canceledRequests.Add(1)
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "first-")
		if flusher != nil {
			flusher.Flush()
		}
		<-r.Context().Done()
	}))
	cli, err = NewClient(ClientConfig{BaseURL: cancelled.URL, Timeout: 2 * time.Second, BackoffBase: time.Millisecond})
	if err != nil {
		cancelled.Close()
		t.Fatalf("NewClient canceled: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, callErr := cli.ExportParquet(ctx, "SELECT 1", "")
		done <- callErr
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err = <-done:
	case <-time.After(2 * time.Second):
		err = fmt.Errorf("canceled download did not return")
	}
	cli.Close()
	cancelled.Close()
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled download error = %v, want context.Canceled", err)
	}
	if canceledRequests.Load() != 1 {
		t.Fatalf("canceled download sent %d requests, want 1", canceledRequests.Load())
	}
}
