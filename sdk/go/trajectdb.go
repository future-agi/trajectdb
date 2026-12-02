// Package trajectdb provides a zero-dependency Go client for TrajectDB v0.3.
//
// Features:
//   - Persistent HTTP/1.1 Keep-Alive connection pooling (`net/http.Transport`)
//   - Custom root CA & mTLS client-certificate configuration (`tls.Config`)
//   - Consistent `Authorization: Bearer <APIKey>` auth across every endpoint
//   - Exponential backoff + jitter retries honoring `Retry-After` and `Idempotency-Key`
//   - Wide-attribute spans, OTLP/JSON, Voice, BotX/Robotics, SQL/ATQL, Arrow IPC, and Zstd Parquet v2
package trajectdb

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// ClientConfig configures a production TrajectDB client.
type ClientConfig struct {
	BaseURL        string
	APIKey         string
	Timeout        time.Duration
	MaxRetries     int
	BackoffBase    time.Duration
	CACertPath     string
	ClientCertPath string
	ClientKeyPath  string
	InsecureSkip   bool
}

// Client is a goroutine-safe, pooled HTTP/HTTPS client for TrajectDB.
type Client struct {
	baseURL     string
	apiKey      string
	maxRetries  int
	backoffBase time.Duration
	httpClient  *http.Client
}

// QueryResponse represents the JSON result of `/api/v1/query`.
type QueryResponse struct {
	Columns  []string         `json:"columns"`
	Rows     []map[string]any `json:"rows"`
	RowCount int              `json:"row_count"`
	Elapsed  float64          `json:"elapsed_ms"`
}

// NewClient constructs a pooled HTTP/1.1 + TLS 1.3/mTLS TrajectDB client.
func NewClient(cfg ClientConfig) (*Client, error) {
	if cfg.BaseURL == "" {
		cfg.BaseURL = "http://127.0.0.1:4318"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.BackoffBase <= 0 {
		cfg.BackoffBase = 200 * time.Millisecond
	}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: cfg.InsecureSkip,
	}
	if cfg.CACertPath != "" {
		pemBytes, err := os.ReadFile(cfg.CACertPath)
		if err != nil {
			return nil, fmt.Errorf("read CA cert: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("invalid CA PEM at %s", cfg.CACertPath)
		}
		tlsCfg.RootCAs = pool
	}
	if cfg.ClientCertPath != "" && cfg.ClientKeyPath != "" {
		cert, err := tls.LoadX509KeyPair(cfg.ClientCertPath, cfg.ClientKeyPath)
		if err != nil {
			return nil, fmt.Errorf("load mTLS client keypair: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	tr := &http.Transport{
		TLSClientConfig:     tlsCfg,
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     25 * time.Second,
	}
	return &Client{
		baseURL:     strings.TrimRight(cfg.BaseURL, "/"),
		apiKey:      cfg.APIKey,
		maxRetries:  cfg.MaxRetries,
		backoffBase: cfg.BackoffBase,
		httpClient:  &http.Client{Transport: tr, Timeout: cfg.Timeout},
	}, nil
}

// Close closes idle keep-alive connections.
func (c *Client) Close() {
	c.httpClient.CloseIdleConnections()
}

// NewTraceID returns a 32-char lowercase hex 128-bit trace ID.
func NewTraceID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// NewSpanID returns a 16-char lowercase hex 64-bit span ID.
func NewSpanID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (c *Client) doRaw(ctx context.Context, method, path string, payload []byte) ([]byte, error) {
	url := c.baseURL + path
	idempKey := ""
	if method == http.MethodPost {
		idempKey = NewTraceID()
	}
	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		var bodyReader io.Reader
		if payload != nil {
			bodyReader = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
		if err != nil {
			return nil, err
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if c.apiKey != "" {
			req.Header.Set("Authorization", "Bearer "+c.apiKey)
		}
		if idempKey != "" {
			req.Header.Set("Idempotency-Key", idempKey)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = err
			if attempt < c.maxRetries {
				c.sleepBackoff(ctx, attempt, "")
				continue
			}
			return nil, err
		}
		data, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			if attempt < c.maxRetries {
				c.sleepBackoff(ctx, attempt, "")
				continue
			}
			return nil, readErr
		}
		if (resp.StatusCode == 429 || resp.StatusCode == 502 || resp.StatusCode == 503 || resp.StatusCode == 504) && attempt < c.maxRetries {
			c.sleepBackoff(ctx, attempt, resp.Header.Get("Retry-After"))
			continue
		}
		if resp.StatusCode >= 400 {
			return nil, fmt.Errorf("trajectdb HTTP %d on %s: %s", resp.StatusCode, path, string(data))
		}
		return data, nil
	}
	return nil, lastErr
}

func (c *Client) sleepBackoff(ctx context.Context, attempt int, retryAfter string) {
	delay := c.backoffBase * time.Duration(1<<attempt)
	if delay > 10*time.Second {
		delay = 10 * time.Second
	}
	if secs, err := strconv.ParseFloat(retryAfter, 64); err == nil && secs > 0 {
		delay = time.Duration(secs * float64(time.Second))
	} else {
		jitter := 0.5 + mrand.Float64()*0.5
		delay = time.Duration(float64(delay) * jitter)
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func (c *Client) IngestSpan(ctx context.Context, span map[string]any) (map[string]any, error) {
	b, err := json.Marshal(span)
	if err != nil {
		return nil, err
	}
	raw, err := c.doRaw(ctx, http.MethodPost, "/api/v1/spans", b)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, json.Unmarshal(raw, &out)
}

func (c *Client) IngestSpans(ctx context.Context, spans []map[string]any) (map[string]any, error) {
	b, err := json.Marshal(map[string]any{"spans": spans})
	if err != nil {
		return nil, err
	}
	raw, err := c.doRaw(ctx, http.MethodPost, "/api/v1/spans/batch", b)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, json.Unmarshal(raw, &out)
}

func (c *Client) LogVoiceTurn(ctx context.Context, turn map[string]any) (map[string]any, error) {
	b, err := json.Marshal(turn)
	if err != nil {
		return nil, err
	}
	raw, err := c.doRaw(ctx, http.MethodPost, "/api/v1/voice/turns", b)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, json.Unmarshal(raw, &out)
}

func (c *Client) LogSensorFrame(ctx context.Context, frame map[string]any) (map[string]any, error) {
	b, err := json.Marshal(frame)
	if err != nil {
		return nil, err
	}
	raw, err := c.doRaw(ctx, http.MethodPost, "/api/v1/robotics/frames", b)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, json.Unmarshal(raw, &out)
}

func (c *Client) Query(ctx context.Context, sql string) (*QueryResponse, error) {
	b, err := json.Marshal(map[string]string{"query": sql})
	if err != nil {
		return nil, err
	}
	raw, err := c.doRaw(ctx, http.MethodPost, "/api/v1/query", b)
	if err != nil {
		return nil, err
	}
	var qr QueryResponse
	return &qr, json.Unmarshal(raw, &qr)
}

// QueryArrowIPC streams Apache Arrow IPC RecordBatches from `/api/v1/flight/query`.
func (c *Client) QueryArrowIPC(ctx context.Context, sql string) ([]byte, error) {
	b, err := json.Marshal(map[string]string{"query": sql})
	if err != nil {
		return nil, err
	}
	return c.doRaw(ctx, http.MethodPost, "/api/v1/flight/query", b)
}

// ExportParquet exports a SQL/ATQL query result directly as Zstd-compressed Apache Parquet v2.
func (c *Client) ExportParquet(ctx context.Context, sql string, outPath string) ([]byte, error) {
	b, err := json.Marshal(map[string]string{"sql": sql})
	if err != nil {
		return nil, err
	}
	raw, err := c.doRaw(ctx, http.MethodPost, "/api/v1/export/parquet", b)
	if err != nil {
		return nil, err
	}
	if outPath != "" {
		if err := os.WriteFile(outPath, raw, 0o644); err != nil {
			return nil, err
		}
	}
	return raw, nil
}

func (c *Client) Flush(ctx context.Context) error {
	_, err := c.doRaw(ctx, http.MethodPost, "/api/v1/admin/flush", []byte("{}"))
	return err
}

// MCPCall invokes a built-in JSON-RPC 2.0 tool on TrajectDB's native `/mcp` endpoint.
func (c *Client) MCPCall(ctx context.Context, toolName string, args map[string]any) (map[string]any, error) {
	if args == nil {
		args = map[string]any{}
	}
	b, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      NewTraceID(),
		"method":  "tools/call",
		"params":  map[string]any{"name": toolName, "arguments": args},
	})
	if err != nil {
		return nil, err
	}
	raw, err := c.doRaw(ctx, http.MethodPost, "/mcp", b)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, json.Unmarshal(raw, &out)
}
