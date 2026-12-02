package trajectdb

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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
