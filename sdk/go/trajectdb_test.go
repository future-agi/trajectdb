package trajectdb

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// TRA-212: /api/v1/query sends positional array rows when a column label repeats.
func TestQueryResponseDecodesObjectAndPositionalRows(t *testing.T) {
	var distinct QueryResponse
	if err := json.Unmarshal([]byte(`{"columns":["x","y"],"rows":[{"x":100,"y":200},{"x":300,"y":400}],"row_count":2,"elapsed_ms":1.5}`), &distinct); err != nil {
		t.Fatalf("decode object rows: %v", err)
	}
	if distinct.HasDuplicateColumns() || len(distinct.Rows) != 2 || distinct.Rows[1]["y"] != json.Number("400") || distinct.RowCount != 2 {
		t.Fatalf("object rows decoded wrongly: %+v", distinct)
	}
	if want := [][]any{{json.Number("100"), json.Number("200")}, {json.Number("300"), json.Number("400")}}; !reflect.DeepEqual(distinct.Values, want) {
		t.Fatalf("object rows Values = %v, want %v", distinct.Values, want)
	}

	var dup QueryResponse
	if err := json.Unmarshal([]byte(`{"columns":["id","id","label"],"rows":[[1,100,"match10"],[2,100,"match10"]],"row_count":2,"elapsed_ms":0.4}`), &dup); err != nil {
		t.Fatalf("decode positional rows with a repeated label: %v", err)
	}
	if !dup.HasDuplicateColumns() || dup.Rows != nil || dup.RowCount != 2 {
		t.Fatalf("repeated labels must leave Rows nil: %+v", dup)
	}
	if want := [][]any{{json.Number("1"), json.Number("100"), "match10"}, {json.Number("2"), json.Number("100"), "match10"}}; !reflect.DeepEqual(dup.Values, want) {
		t.Fatalf("positional Values = %v, want %v", dup.Values, want)
	}

	var positional QueryResponse
	if err := json.Unmarshal([]byte(`{"columns":["n"],"rows":[[7]],"row_count":1}`), &positional); err != nil {
		t.Fatalf("decode positional rows with distinct labels: %v", err)
	}
	if len(positional.Rows) != 1 || positional.Rows[0]["n"] != json.Number("7") || !reflect.DeepEqual(positional.Values, [][]any{{json.Number("7")}}) {
		t.Fatalf("positional rows with distinct labels: %+v", positional)
	}

	var lossy QueryResponse
	if err := json.Unmarshal([]byte(`{"columns":["dup","dup"],"rows":[{"dup":200}],"row_count":1}`), &lossy); err == nil {
		t.Fatalf("object rows under a repeated label must fail loudly, got %+v", lossy)
	}

	var short QueryResponse
	if err := json.Unmarshal([]byte(`{"columns":["a","b"],"rows":[[1]],"row_count":1}`), &short); err == nil {
		t.Fatalf("a positional row with the wrong arity must fail, got %+v", short)
	}
}

func getFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestGoSDKEndToEnd(t *testing.T) {
	binPath, err := filepath.Abs(filepath.Join("..", "..", "target", "release", "trajectdb"))
	if err != nil {
		t.Fatalf("resolve binary: %v", err)
	}
	if _, err := os.Stat(binPath); err != nil {
		t.Fatalf("release binary missing at %s: %v", binPath, err)
	}

	tmpDir := t.TempDir()
	port := getFreePort(t)
	cmd := exec.Command(binPath, "serve", "--data", tmpDir, "--bind", fmt.Sprintf("127.0.0.1:%d", port))
	if err := cmd.Start(); err != nil {
		t.Fatalf("start trajectdb: %v", err)
	}
	defer func() {
		_ = cmd.Process.Signal(os.Interrupt)
		_, _ = cmd.Process.Wait()
	}()

	cli, err := NewClient(ClientConfig{
		BaseURL:    fmt.Sprintf("http://127.0.0.1:%d", port),
		MaxRetries: 2,
		Timeout:    10 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	ctx := context.Background()
	ready := false
	for range 60 {
		if _, err := cli.doRaw(ctx, "GET", "/health", nil); err == nil {
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("trajectdb did not become ready on port %d", port)
	}

	tid := NewTraceID()
	nowNs := time.Now().UnixNano()
	if _, err := cli.IngestSpan(ctx, map[string]any{
		"trace_id":      tid,
		"span_id":       NewSpanID(),
		"name":          "go_robotics_step",
		"kind":          "AGENT",
		"model":         "gpt-5",
		"user_id":       "go_user_1",
		"start_ns":      nowNs,
		"end_ns":        nowNs + 25_000_000,
		"input_tokens":  300,
		"output_tokens": 90,
		"cost_usd":      0.012,
		"attributes":    map[string]any{"sdk.lang": "go", "botx.torque_nm": 14.2},
	}); err != nil {
		t.Fatalf("IngestSpan: %v", err)
	}

	if err := cli.Flush(ctx); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	qr, err := cli.Query(ctx, "SELECT model, COUNT(*) AS cnt FROM spans WHERE model = 'gpt-5' GROUP BY model")
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(qr.Rows) != 1 || qr.Rows[0]["model"] != "gpt-5" {
		t.Fatalf("unexpected query result: %+v", qr)
	}

	// TRA-212: repeated labels round-trip through the server as positional rows.
	for _, stmt := range []string{
		"CREATE TABLE p01 (id Int64, x Int64, y Int64) ENGINE = MergeTree ORDER BY id",
		"INSERT INTO p01 VALUES (1,100,200),(2,300,400)",
	} {
		if _, err := cli.Query(ctx, stmt); err != nil {
			t.Fatalf("Query(%q): %v", stmt, err)
		}
	}
	dup, err := cli.Query(ctx, "SELECT x AS dup, y AS dup FROM p01 ORDER BY id")
	if err != nil {
		t.Fatalf("Query with repeated labels: %v", err)
	}
	if want := [][]any{{json.Number("100"), json.Number("200")}, {json.Number("300"), json.Number("400")}}; !reflect.DeepEqual(dup.Columns, []string{"dup", "dup"}) || dup.Rows != nil || !reflect.DeepEqual(dup.Values, want) {
		t.Fatalf("repeated-label query: columns=%v rows=%v values=%v, want values %v", dup.Columns, dup.Rows, dup.Values, want)
	}

	// Exact 64-bit integer write, read, and re-filter round-trip (ns timestamps + Int64/UInt64 extremes).
	const exactNs int64 = 1766000000123456789
	nsTrace := NewTraceID()
	if _, err := cli.IngestSpan(ctx, map[string]any{
		"trace_id": nsTrace,
		"span_id":  NewSpanID(),
		"name":     "go_exact_ns",
		"kind":     "TOOL",
		"start_ns": exactNs,
		"end_ns":   exactNs + 50,
	}); err != nil {
		t.Fatalf("IngestSpan(exactNs): %v", err)
	}
	nsRes, err := cli.Query(ctx, fmt.Sprintf("SELECT start_ns, end_ns FROM spans WHERE trace_id = '%s'", nsTrace))
	if err != nil || len(nsRes.Rows) != 1 {
		t.Fatalf("Query exactNs span: res=%+v err=%v", nsRes, err)
	}
	if nsRes.Rows[0]["start_ns"] != json.Number("1766000000123456789") || nsRes.Rows[0]["end_ns"] != json.Number("1766000000123456839") {
		t.Fatalf("exactNs span rounded: %+v", nsRes.Rows[0])
	}
	nsRefilter, err := cli.Query(ctx, fmt.Sprintf("SELECT start_ns FROM spans WHERE trace_id = '%s' AND start_ns = %v", nsTrace, nsRes.Rows[0]["start_ns"]))
	if err != nil || len(nsRefilter.Rows) != 1 || nsRefilter.Rows[0]["start_ns"] != json.Number("1766000000123456789") {
		t.Fatalf("re-filter exactNs failed: res=%+v err=%v", nsRefilter, err)
	}

	for _, stmt := range []string{
		"CREATE TABLE go_int64_exact (id UInt64, s Int64, u UInt64) ENGINE = MergeTree ORDER BY id",
		"INSERT INTO go_int64_exact VALUES (1, 1766000000123456789, 9007199254740993), (2, -9223372036854775808, 9223372036854775807), (3, 9223372036854775807, 1766000000123456789)",
	} {
		if _, err := cli.Query(ctx, stmt); err != nil {
			t.Fatalf("Query(%q): %v", stmt, err)
		}
	}
	exactRows, err := cli.Query(ctx, "SELECT id, s, u FROM go_int64_exact ORDER BY id")
	if err != nil || len(exactRows.Rows) != 3 {
		t.Fatalf("Query go_int64_exact: res=%+v err=%v", exactRows, err)
	}
	wantExact := []map[string]any{
		{"id": json.Number("1"), "s": json.Number("1766000000123456789"), "u": json.Number("9007199254740993")},
		{"id": json.Number("2"), "s": json.Number("-9223372036854775808"), "u": json.Number("9223372036854775807")},
		{"id": json.Number("3"), "s": json.Number("9223372036854775807"), "u": json.Number("1766000000123456789")},
	}
	if !reflect.DeepEqual(exactRows.Rows, wantExact) {
		t.Fatalf("go_int64_exact rows = %#v, want %#v", exactRows.Rows, wantExact)
	}
	for _, row := range exactRows.Rows {
		rf, err := cli.Query(ctx, fmt.Sprintf("SELECT id, s, u FROM go_int64_exact WHERE s = %v AND u = %v", row["s"], row["u"]))
		if err != nil || len(rf.Rows) != 1 || !reflect.DeepEqual(rf.Rows[0], row) {
			t.Fatalf("re-filter go_int64_exact row %#v failed: res=%+v err=%v", row, rf, err)
		}
	}

	arrowBytes, err := cli.QueryArrowIPC(ctx, "SELECT trace_id, model FROM spans")
	if err != nil || len(arrowBytes) < 64 {
		t.Fatalf("QueryArrowIPC failed (len=%d): %v", len(arrowBytes), err)
	}

	pqBytes, err := cli.ExportParquet(ctx, "SELECT trace_id, model FROM spans", "")
	if err != nil || !bytes.HasPrefix(pqBytes, []byte("PAR1")) || !bytes.HasSuffix(pqBytes, []byte("PAR1")) {
		t.Fatalf("ExportParquet invalid PAR1 envelope (len=%d): %v", len(pqBytes), err)
	}

	mcpResp, err := cli.MCPCall(ctx, "trajectdb_store_memory", map[string]any{
		"user_id":    "go_user_1",
		"agent_name": "botx",
		"tier":       "PROCEDURAL",
		"content":    "Calibrate wrist torque sensor before picking fragile objects",
	})
	if err != nil || !strings.Contains(fmt.Sprintf("%v", mcpResp), "Calibrate wrist torque") {
		t.Fatalf("MCPCall failed: %+v, err=%v", mcpResp, err)
	}
}

// TRA-302: after a lost reply the SDK retries with the same Idempotency-Key, and the
// server replays the first result instead of inserting again.
func TestQueryRetryAfterLostReplyIsReplayed(t *testing.T) {
	binPath, err := filepath.Abs(filepath.Join("..", "..", "target", "release", "trajectdb"))
	if err != nil {
		t.Fatalf("resolve binary: %v", err)
	}
	if _, err := os.Stat(binPath); err != nil {
		t.Fatalf("release binary missing at %s: %v", binPath, err)
	}
	port := getFreePort(t)
	cmd := exec.Command(binPath, "serve", "--data", t.TempDir(), "--bind", fmt.Sprintf("127.0.0.1:%d", port))
	if err := cmd.Start(); err != nil {
		t.Fatalf("start trajectdb: %v", err)
	}
	defer func() {
		_ = cmd.Process.Signal(os.Interrupt)
		_, _ = cmd.Process.Wait()
	}()
	upstream := fmt.Sprintf("http://127.0.0.1:%d", port)
	direct, err := NewClient(ClientConfig{BaseURL: upstream, MaxRetries: 2, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer direct.Close()
	ctx := context.Background()
	ready := false
	for range 60 {
		if _, err := direct.doRaw(ctx, "GET", "/health", nil); err == nil {
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("trajectdb did not become ready on port %d", port)
	}
	if _, err := direct.Query(ctx, "CREATE TABLE delivery_log (id UInt64) ENGINE = MergeTree ORDER BY id"); err != nil {
		t.Fatalf("CREATE TABLE: %v", err)
	}

	type attempt struct {
		key      string
		status   int
		replayed string
	}
	var mu sync.Mutex
	var seen []attempt
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			panic(http.ErrAbortHandler)
		}
		key := r.Header.Get("Idempotency-Key")
		up, err := http.NewRequest(r.Method, upstream+r.URL.RequestURI(), bytes.NewReader(body))
		if err != nil {
			panic(http.ErrAbortHandler)
		}
		up.Header.Set("Content-Type", r.Header.Get("Content-Type"))
		if key != "" {
			up.Header.Set("Idempotency-Key", key)
		}
		resp, err := http.DefaultClient.Do(up)
		if err != nil {
			panic(http.ErrAbortHandler)
		}
		data, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			panic(http.ErrAbortHandler)
		}
		mu.Lock()
		seen = append(seen, attempt{key: key, status: resp.StatusCode, replayed: resp.Header.Get("X-Idempotency-Replayed")})
		first := len(seen) == 1
		mu.Unlock()
		if first {
			// The write committed upstream; drop the reply so the SDK retries.
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(data)
	}))
	defer proxy.Close()

	retrying, err := NewClient(ClientConfig{BaseURL: proxy.URL, MaxRetries: 1, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer retrying.Close()
	if _, err := retrying.Query(ctx, "INSERT INTO delivery_log VALUES (7)"); err != nil {
		t.Fatalf("Query through the lost-reply proxy: %v", err)
	}
	mu.Lock()
	got := append([]attempt(nil), seen...)
	mu.Unlock()
	if len(got) != 2 || got[0].key == "" || got[0].key != got[1].key {
		t.Fatalf("want 2 attempts with one Idempotency-Key, got %+v", got)
	}
	if got[0].status != 200 || got[0].replayed != "" || got[1].status != 200 || got[1].replayed != "true" {
		t.Fatalf("want the first write applied and the retry replayed, got %+v", got)
	}
	qr, err := direct.Query(ctx, "SELECT count(*) AS n FROM delivery_log WHERE id = 7")
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if len(qr.Rows) != 1 || qr.Rows[0]["n"] != json.Number("1") {
		t.Fatalf("a lost-reply retry must insert once, got %+v", qr)
	}
}
