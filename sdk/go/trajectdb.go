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
	"errors"
	"fmt"
	"io"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Default retry and backoff limits aligned with the Python and TypeScript SDKs.
const (
	DefaultMaxRetries  = 3
	DefaultBackoffBase = 200 * time.Millisecond
	DefaultBackoffMax  = 10 * time.Second
	DefaultMaxBatchAge = 15 * time.Minute
)

// HTTPError represents a definite HTTP 4xx/5xx error response from TrajectDB.
type HTTPError struct {
	Status int
	Body   string
	Path   string
}

var flattenedAmbiguousRe = regexp.MustCompile(`"(?:ambiguous|outcome_unknown)"\s*:\s*true\b`)
var committedTrueRe = regexp.MustCompile(`"committed"\s*:\s*true\b`)

func sanitizeErrorText(text string, maxLen int) string {
	if text == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(text))
	prevSpace := false
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c < 0x20 || c == 0x7f {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		b.WriteByte(c)
		prevSpace = false
	}
	cleaned := strings.TrimSpace(b.String())
	if maxLen > 0 && len(cleaned) > maxLen {
		return cleaned[:maxLen] + "... [truncated]"
	}
	return cleaned
}

func sanitizeURLForError(raw string) string {
	cleaned := sanitizeErrorText(raw, 512)
	if cleaned == "" {
		return ""
	}
	u, err := url.Parse(cleaned)
	if err != nil {
		idx := strings.IndexAny(cleaned, "?#")
		if idx >= 0 {
			cleaned = cleaned[:idx]
		}
		return sanitizeErrorText(cleaned, 256)
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return sanitizeErrorText(u.String(), 256)
}

func redactIdempotencyKeyForError(key string) string {
	clean := sanitizeErrorText(key, 256)
	if clean == "" {
		return ""
	}
	if len(clean) <= 8 {
		return fmt.Sprintf("<%d chars>", len(clean))
	}
	return clean[:4] + "..." + clean[len(clean)-4:]
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("trajectdb HTTP %d on %s: %s", e.Status, sanitizeURLForError(e.Path), sanitizeErrorText(e.Body, 256))
}

// AmbiguousWriteError indicates that a keyed mutating request may have
// committed on the server, so its outcome is unknown (for example after
// exhausting retries on HTTP 409 in-flight conflicts or a post-send transport
// timeout/disconnect). Callers should reconcile state or retry using the same
// IdempotencyKey.
type AmbiguousWriteError struct {
	IdempotencyKey string
	Path           string
	Status         int
	Body           string
	Err            error

	// serverReported is set when a reply itself said that the write may be stored.
	serverReported bool
	// definiteConflict marks a 409 without Retry-After, which is not worth retrying.
	definiteConflict bool
}

func (e *AmbiguousWriteError) Error() string {
	safePath := sanitizeURLForError(e.Path)
	redactedKey := redactIdempotencyKeyForError(e.IdempotencyKey)
	if e.Status != 0 {
		return fmt.Sprintf(
			"trajectdb write outcome unknown on %s (HTTP %d, Idempotency-Key=%s): %s",
			safePath, e.Status, redactedKey, sanitizeErrorText(e.Body, 256),
		)
	}
	return fmt.Sprintf(
		"trajectdb write outcome unknown on %s (Idempotency-Key=%s): %s",
		safePath, redactedKey, sanitizeErrorText(fmt.Sprint(e.Err), 256),
	)
}

func (e *AmbiguousWriteError) Unwrap() error {
	return e.Err
}

// BatchSpanProcessorConfig configures asynchronous background span batching.
type BatchSpanProcessorConfig struct {
	MaxBatchSize  int
	FlushInterval time.Duration
	MaxQueueSize  int
	// MaxBatchAge bounds how long a failed retryable batch may be retained
	// before it is dropped and reported via OnExportError. Zero defaults to
	// DefaultMaxBatchAge (15m).
	MaxBatchAge time.Duration
	// OnDrop is invoked when a span is dropped because the queue is full or
	// closed. Spans that were encoded before dropping arrive in their JSON form
	// (numbers as json.Number).
	OnDrop func(span map[string]any)
	// OnExportError is invoked sequentially on a background goroutine when a
	// batch fails to export or expires. Spans arrive in their JSON form
	// (numbers as json.Number), except when JSON marshaling itself fails, in
	// which case a field-by-field copy of the caller's map is passed.
	OnExportError func(batch []map[string]any, err error)
}

// ClientConfig configures a production TrajectDB client.
type ClientConfig struct {
	// BaseURL is the TrajectDB server URL (default "http://127.0.0.1:4318").
	// HTTP 307 and 308 redirects are followed only to the same host name and
	// never from https to http; all other redirects are refused.
	BaseURL string
	APIKey  string
	Timeout time.Duration
	// MaxRetries is the maximum number of retry attempts after the initial try.
	// Zero defaults to DefaultMaxRetries (3), matching the Python and TypeScript
	// SDKs. Set DisableRetries: true (or MaxRetries < 0) to disable retries.
	MaxRetries     int
	DisableRetries bool
	BackoffBase    time.Duration
	// BackoffMax caps both exponential backoff and server Retry-After delays.
	// Zero defaults to DefaultBackoffMax (10s).
	BackoffMax     time.Duration
	CACertPath     string
	ClientCertPath string
	ClientKeyPath  string
	InsecureSkip   bool
	// TrustedRedirectOrigins lists additional normalized origins (scheme://host[:port])
	// allowed for 307/308 credentialed redirects beyond the exact request origin.
	// HTTPS-to-HTTP downgrades and userinfo are always refused.
	TrustedRedirectOrigins []string
	BatchExport            bool
	BatchSize              int
	BatchFlushInterval     time.Duration
	MaxQueueSize           int
	MaxBatchAge            time.Duration
	// OnDrop is invoked when a span is dropped because the queue is full or
	// closed. Spans that were encoded before dropping arrive in their JSON form
	// (numbers as json.Number).
	OnDrop func(span map[string]any)
	// OnExportError is invoked sequentially on a background goroutine when a
	// batch fails to export or expires. Spans arrive in their JSON form
	// (numbers as json.Number), except when JSON marshaling itself fails, in
	// which case a field-by-field copy of the caller's map is passed.
	OnExportError func(batch []map[string]any, err error)
}

// Client is a goroutine-safe, pooled HTTP/HTTPS client for TrajectDB.
type Client struct {
	baseURL                string
	apiKey                 string
	maxRetries             int
	backoffBase            time.Duration
	backoffMax             time.Duration
	trustedRedirectOrigins map[string]struct{}
	timeout                time.Duration
	httpClient             *http.Client
	downloadClient         *http.Client
	BatchProcessor         *BatchSpanProcessor
}

// QueryResponse represents the JSON result of `/api/v1/query`.
//
// The server sends each row as a JSON object keyed by column label while every label in
// Columns is distinct. When a label repeats (for example `SELECT a.id, b.id` from a JOIN, or
// two columns with the same alias) it sends every row as a positional array with one value
// per Columns entry, because an object keyed by label cannot hold two same-named values.
//
// Values always holds every row in column order, whichever shape the server sent. Rows holds
// the rows keyed by label and is filled only while the labels are distinct. When a label
// repeats, Rows is nil, so a lookup by name can never return one column's value for another;
// read Values instead. JSON numbers decode as json.Number in both fields so 64-bit timestamps,
// Int64, and UInt64 values round-trip without float64 precision loss.
// Text and Detail carry optional rendered and structured command output.
// Numbers nested in Detail are also decoded as json.Number.
type QueryResponse struct {
	Text     string           `json:"text,omitempty"`
	Detail   any              `json:"detail,omitempty"`
	Columns  []string         `json:"columns"`
	Rows     []map[string]any `json:"rows"`
	Values   [][]any          `json:"-"`
	RowCount int              `json:"row_count"`
	Elapsed  float64          `json:"elapsed_ms"`
}

// HasDuplicateColumns reports whether a column label repeats in Columns.
func (q *QueryResponse) HasDuplicateColumns() bool {
	return hasDuplicateLabel(q.Columns)
}

func hasDuplicateLabel(columns []string) bool {
	seen := make(map[string]struct{}, len(columns))
	for _, c := range columns {
		if _, dup := seen[c]; dup {
			return true
		}
		seen[c] = struct{}{}
	}
	return false
}

func unmarshalJSONLossless(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return dec.Decode(dst)
}

// UnmarshalJSON decodes both row shapes that `/api/v1/query` sends (see QueryResponse).
func (q *QueryResponse) UnmarshalJSON(data []byte) error {
	var wire struct {
		Text     string            `json:"text"`
		Detail   any               `json:"detail"`
		Columns  []string          `json:"columns"`
		Rows     []json.RawMessage `json:"rows"`
		RowCount int               `json:"row_count"`
		Elapsed  float64           `json:"elapsed_ms"`
	}
	if err := unmarshalJSONLossless(data, &wire); err != nil {
		return err
	}
	out := QueryResponse{
		Columns: wire.Columns, RowCount: wire.RowCount, Elapsed: wire.Elapsed,
		Text: wire.Text, Detail: wire.Detail,
	}
	dup := hasDuplicateLabel(wire.Columns)
	if wire.Rows != nil {
		out.Values = make([][]any, 0, len(wire.Rows))
		if !dup {
			out.Rows = make([]map[string]any, 0, len(wire.Rows))
		}
	}
	for i, raw := range wire.Rows {
		trimmed := bytes.TrimLeft(raw, " \t\r\n")
		if len(trimmed) > 0 && trimmed[0] == '[' {
			var vals []any
			if err := unmarshalJSONLossless(raw, &vals); err != nil {
				return fmt.Errorf("trajectdb: decode query row %d: %w", i, err)
			}
			if len(vals) != len(wire.Columns) {
				return fmt.Errorf("trajectdb: query row %d has %d values for %d columns", i, len(vals), len(wire.Columns))
			}
			out.Values = append(out.Values, vals)
			if !dup {
				obj := make(map[string]any, len(vals))
				for j, c := range wire.Columns {
					obj[c] = vals[j]
				}
				out.Rows = append(out.Rows, obj)
			}
			continue
		}
		var obj map[string]any
		if err := unmarshalJSONLossless(raw, &obj); err != nil {
			return fmt.Errorf("trajectdb: decode query row %d: %w", i, err)
		}
		if dup {
			// One value per repeated label is already lost; refuse rather than guess.
			return fmt.Errorf("trajectdb: query row %d is keyed by label but columns %q repeat a label; same-named values cannot be told apart", i, wire.Columns)
		}
		vals := make([]any, len(wire.Columns))
		for j, c := range wire.Columns {
			vals[j] = obj[c]
		}
		out.Values = append(out.Values, vals)
		out.Rows = append(out.Rows, obj)
	}
	*q = out
	return nil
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
		cfg.BackoffBase = DefaultBackoffBase
	}
	if cfg.BackoffMax <= 0 {
		cfg.BackoffMax = DefaultBackoffMax
	}
	if cfg.BackoffMax < cfg.BackoffBase {
		cfg.BackoffMax = cfg.BackoffBase
	}
	maxRetries := cfg.MaxRetries
	if cfg.DisableRetries || maxRetries < 0 {
		maxRetries = 0
	} else if maxRetries == 0 {
		maxRetries = DefaultMaxRetries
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
	trustedOrigins := make(map[string]struct{}, len(cfg.TrustedRedirectOrigins))
	for _, rawOrigin := range cfg.TrustedRedirectOrigins {
		if parsed, err := url.Parse(strings.TrimSpace(rawOrigin)); err == nil {
			if key, ok := normalizedOriginKey(parsed); ok {
				trustedOrigins[key] = struct{}{}
			}
		}
	}
	checkRedirect := func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	cli := &Client{
		baseURL:                strings.TrimRight(cfg.BaseURL, "/"),
		apiKey:                 cfg.APIKey,
		maxRetries:             maxRetries,
		backoffBase:            cfg.BackoffBase,
		backoffMax:             cfg.BackoffMax,
		trustedRedirectOrigins: trustedOrigins,
		timeout:                cfg.Timeout,
		httpClient: &http.Client{
			Transport:     tr,
			Timeout:       cfg.Timeout,
			CheckRedirect: checkRedirect,
		},
		downloadClient: &http.Client{
			Transport:     tr,
			CheckRedirect: checkRedirect,
		},
	}
	if cfg.BatchExport {
		cli.BatchProcessor = NewBatchSpanProcessor(cli, BatchSpanProcessorConfig{
			MaxBatchSize:  cfg.BatchSize,
			FlushInterval: cfg.BatchFlushInterval,
			MaxQueueSize:  cfg.MaxQueueSize,
			MaxBatchAge:   cfg.MaxBatchAge,
			OnDrop:        cfg.OnDrop,
			OnExportError: cfg.OnExportError,
		})
	}
	return cli, nil
}

// Close shuts down any attached BatchSpanProcessor and closes idle keep-alive connections.
func (c *Client) Close() {
	if c.BatchProcessor != nil {
		_ = c.BatchProcessor.Close()
	}
	c.httpClient.CloseIdleConnections()
	if c.downloadClient != nil {
		c.downloadClient.CloseIdleConnections()
	}
}

// EnqueueSpan enqueues a span on the attached BatchSpanProcessor.
// Returns false if no processor is attached, the processor is closed, or the queue is full.
func (c *Client) EnqueueSpan(span map[string]any) bool {
	if c.BatchProcessor == nil {
		return false
	}
	return c.BatchProcessor.Enqueue(span)
}

// FailedSpans returns the count of spans lost to export failures on the attached BatchSpanProcessor.
func (c *Client) FailedSpans() int64 {
	if c.BatchProcessor == nil {
		return 0
	}
	return c.BatchProcessor.FailedSpans()
}

// DroppedSpans returns the count of spans dropped due to a full or closed queue.
func (c *Client) DroppedSpans() int64 {
	if c.BatchProcessor == nil {
		return 0
	}
	return c.BatchProcessor.DroppedSpans()
}

type pendingBatchState struct {
	items       []json.RawMessage
	idempKey    string
	retainedAt  time.Time
	lastErr     error
	timeoutHits int
	split       *splitTracker
}

// maxConsecutiveSingleRejects is how many one-span refusals in a row end a split while the
// server has accepted nothing from the original batch.
const maxConsecutiveSingleRejects = 8

// splitTracker is shared by all parts of one original batch and bounds how long it is split.
type splitTracker struct {
	acceptedSpans            int
	consecutiveSingleRejects int
	splitRequests            int
	maxSplitRequests         int
}

func newSplitTracker(rootSize int) *splitTracker {
	return &splitTracker{maxSplitRequests: max(64, 2*rootSize)}
}

func (s *splitTracker) accepted(spans int) {
	if s == nil {
		return
	}
	s.acceptedSpans += spans
	s.consecutiveSingleRejects = 0
}

// refused counts a refused part and reports whether splitting must stop. A nil tracker means
// that the batch has not been split yet.
func (s *splitTracker) refused(spans int) bool {
	if s == nil {
		return false
	}
	s.splitRequests++
	if spans == 1 {
		s.consecutiveSingleRejects++
	}
	return (s.acceptedSpans == 0 && s.consecutiveSingleRejects >= maxConsecutiveSingleRejects) ||
		s.splitRequests >= s.maxSplitRequests
}

type exportErrorEvent struct {
	rawItems   []json.RawMessage
	preDecoded []map[string]any
	err        error
	done       chan struct{}
}

type responseDecodeError struct {
	err error
}

func (e *responseDecodeError) Error() string {
	return fmt.Sprintf("trajectdb invalid response payload: %v", e.err)
}

func (e *responseDecodeError) Unwrap() error {
	return e.err
}

// BatchSpanProcessor batches spans asynchronously in a background goroutine,
// tracking exported, queue-dropped, and export-failed spans separately.
// Spans are serialized on Enqueue so callers may safely reuse or mutate maps afterwards.
type BatchSpanProcessor struct {
	client        *Client
	maxBatchSize  int
	maxQueueSize  int
	flushInterval time.Duration
	maxBatchAge   time.Duration
	onDrop        func(span map[string]any)
	onExportError func(batch []map[string]any, err error)

	queue      chan json.RawMessage
	batchReady chan struct{}
	flushReq   chan chan error
	stopCh     chan struct{}
	doneCh     chan struct{}

	errMu          sync.Mutex
	errCond        *sync.Cond
	errQueue       []exportErrorEvent
	errQueuedSpans int
	errClosed      bool
	errDoneCh      chan struct{}
	errWorkerGID   atomic.Uint64

	rootCtx    context.Context
	rootCancel context.CancelFunc

	mu               sync.Mutex
	closed           bool
	aborted          bool
	shutdownDeadline time.Time
	activeCancel     context.CancelFunc

	pendingBatches []*pendingBatchState
	outageAttempt  int
	outageUntil    time.Time

	exportedSpans atomic.Int64
	droppedSpans  atomic.Int64
	failedSpans   atomic.Int64
}

// NewBatchSpanProcessor starts a background span batcher for client.
func NewBatchSpanProcessor(client *Client, cfg BatchSpanProcessorConfig) *BatchSpanProcessor {
	maxBatch := cfg.MaxBatchSize
	if maxBatch <= 0 {
		maxBatch = 256
	}
	maxBatch = min(maxBatch, 10_000)
	interval := cfg.FlushInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	maxQueue := cfg.MaxQueueSize
	if maxQueue <= 0 {
		maxQueue = 10_000
	}
	maxBatchAge := cfg.MaxBatchAge
	if maxBatchAge <= 0 {
		maxBatchAge = DefaultMaxBatchAge
	}
	rootCtx, rootCancel := context.WithCancel(context.Background())
	p := &BatchSpanProcessor{
		client:        client,
		maxBatchSize:  maxBatch,
		maxQueueSize:  maxQueue,
		flushInterval: interval,
		maxBatchAge:   maxBatchAge,
		onDrop:        cfg.OnDrop,
		onExportError: cfg.OnExportError,
		queue:         make(chan json.RawMessage, maxQueue),
		batchReady:    make(chan struct{}, 1),
		flushReq:      make(chan chan error, 1),
		stopCh:        make(chan struct{}),
		doneCh:        make(chan struct{}),
		errDoneCh:     make(chan struct{}),
		rootCtx:       rootCtx,
		rootCancel:    rootCancel,
	}
	p.errCond = sync.NewCond(&p.errMu)
	if p.onExportError != nil {
		go p.runErrCallbacks()
	} else {
		close(p.errDoneCh)
	}
	go p.run()
	return p
}

// ExportedSpans returns the total number of spans successfully exported.
func (p *BatchSpanProcessor) ExportedSpans() int64 { return p.exportedSpans.Load() }

// DroppedSpans returns the total number of spans dropped due to a full or closed queue.
func (p *BatchSpanProcessor) DroppedSpans() int64 { return p.droppedSpans.Load() }

// FailedSpans returns the total number of spans whose batch export failed or timed out.
func (p *BatchSpanProcessor) FailedSpans() int64 { return p.failedSpans.Load() }

func (p *BatchSpanProcessor) notifyDrop(span map[string]any) {
	if p.onDrop != nil {
		defer func() { _ = recover() }()
		p.onDrop(span)
	}
}

func currentGoroutineID() uint64 {
	var buf [64]byte
	n := runtime.Stack(buf[:], false)
	s := strings.TrimPrefix(string(buf[:n]), "goroutine ")
	if idx := strings.IndexByte(s, ' '); idx > 0 {
		if id, err := strconv.ParseUint(s[:idx], 10, 64); err == nil {
			return id
		}
	}
	return 0
}

func (p *BatchSpanProcessor) runErrCallbacks() {
	p.errWorkerGID.Store(currentGoroutineID())
	defer close(p.errDoneCh)
	for {
		p.errMu.Lock()
		for len(p.errQueue) == 0 && !p.errClosed {
			p.errCond.Wait()
		}
		if len(p.errQueue) == 0 && p.errClosed {
			p.errMu.Unlock()
			return
		}
		ev := p.errQueue[0]
		p.errQueue[0] = exportErrorEvent{}
		p.errQueue = p.errQueue[1:]
		if len(p.errQueue) == 0 {
			p.errQueue = nil
		}
		p.errMu.Unlock()

		if ev.done != nil {
			close(ev.done)
			continue
		}
		spanCount := len(ev.rawItems) + len(ev.preDecoded)
		batch := ev.preDecoded
		if len(ev.rawItems) > 0 {
			batch = decodeRawSpans(ev.rawItems)
		}
		func() {
			defer func() { _ = recover() }()
			p.onExportError(batch, ev.err)
		}()
		p.errMu.Lock()
		prev := p.errQueuedSpans
		p.errQueuedSpans -= spanCount
		if p.errQueuedSpans < 0 {
			p.errQueuedSpans = 0
		}
		resumed := prev >= p.maxQueueSize && p.errQueuedSpans < p.maxQueueSize
		p.errMu.Unlock()
		if resumed && len(p.queue) >= p.maxBatchSize {
			select {
			case p.batchReady <- struct{}{}:
			default:
			}
		}
	}
}

func (p *BatchSpanProcessor) flushErrCallbacks(ctx context.Context) error {
	if p.onExportError == nil {
		return nil
	}
	if gid := p.errWorkerGID.Load(); gid != 0 && gid == currentGoroutineID() {
		return nil
	}
	done := make(chan struct{})
	p.errMu.Lock()
	if p.errClosed {
		p.errMu.Unlock()
		select {
		case <-p.errDoneCh:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	p.errQueue = append(p.errQueue, exportErrorEvent{done: done})
	p.errCond.Signal()
	p.errMu.Unlock()
	select {
	case <-done:
		return nil
	case <-p.errDoneCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *BatchSpanProcessor) closeErrQueue() {
	p.errMu.Lock()
	if !p.errClosed {
		p.errClosed = true
		p.errCond.Broadcast()
	}
	p.errMu.Unlock()
}

func (p *BatchSpanProcessor) waitErrCallbacks(wait time.Duration) error {
	if p.onExportError == nil {
		return nil
	}
	// If Close/Shutdown is invoked re-entrantly from inside OnExportError,
	// avoid waiting for the callback goroutine on itself; it will drain and
	// exit as soon as the current callback returns.
	if gid := p.errWorkerGID.Load(); gid != 0 && gid == currentGoroutineID() {
		return nil
	}
	if wait <= 0 {
		select {
		case <-p.errDoneCh:
			return nil
		default:
			return context.DeadlineExceeded
		}
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-p.errDoneCh:
		return nil
	case <-timer.C:
		return context.DeadlineExceeded
	}
}

func (p *BatchSpanProcessor) errQueueBackpressured() bool {
	if p.onExportError == nil {
		return false
	}
	p.errMu.Lock()
	full := p.errQueuedSpans >= p.maxQueueSize
	p.errMu.Unlock()
	return full
}

func (p *BatchSpanProcessor) notifyExportErrorRaw(items []json.RawMessage, err error) {
	if p.onExportError == nil || len(items) == 0 {
		return
	}
	cp := make([]json.RawMessage, len(items))
	copy(cp, items)
	p.errMu.Lock()
	if p.errClosed {
		p.errMu.Unlock()
		return
	}
	p.errQueue = append(p.errQueue, exportErrorEvent{rawItems: cp, err: err})
	p.errQueuedSpans += len(cp)
	p.errCond.Signal()
	p.errMu.Unlock()
}

func (p *BatchSpanProcessor) notifyExportErrorMaps(batch []map[string]any, err error) {
	if p.onExportError == nil || len(batch) == 0 {
		return
	}
	cp := make([]map[string]any, len(batch))
	copy(cp, batch)
	p.errMu.Lock()
	if p.errClosed {
		p.errMu.Unlock()
		return
	}
	p.errQueue = append(p.errQueue, exportErrorEvent{preDecoded: cp, err: err})
	p.errQueuedSpans += len(cp)
	p.errCond.Signal()
	p.errMu.Unlock()
}

func decodeRawSpans(items []json.RawMessage) []map[string]any {
	out := make([]map[string]any, 0, len(items))
	for _, raw := range items {
		var m map[string]any
		if err := unmarshalJSONLossless(raw, &m); err == nil && m != nil {
			out = append(out, m)
		} else {
			out = append(out, map[string]any{})
		}
	}
	return out
}

func (p *BatchSpanProcessor) decodeSpanForDrop(raw json.RawMessage, fallback map[string]any) map[string]any {
	if p.onDrop == nil {
		return nil
	}
	var m map[string]any
	if err := unmarshalJSONLossless(raw, &m); err == nil && m != nil {
		return m
	}
	return fallback
}

const maxSpanBatchBytes = 96 * 1024 * 1024

func spanBatchFits(items []json.RawMessage, limit int) bool {
	remaining := limit - len(`{"spans":[]}`)
	for i, item := range items {
		if i != 0 {
			remaining-- // comma
		}
		if len(item) > remaining {
			return false
		}
		remaining -= len(item)
	}
	return true
}

func buildRawSpansBatchPayload(items []json.RawMessage) []byte {
	var buf bytes.Buffer
	buf.WriteString(`{"spans":[`)
	for i, it := range items {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.Write(it)
	}
	buf.WriteString(`]}`)
	return buf.Bytes()
}

func decodedNonBlankString(m map[string]any, key string) (string, bool) {
	if m == nil {
		return "", false
	}
	v, ok := m[key]
	if !ok || v == nil {
		return "", false
	}
	s, ok := v.(string)
	if !ok || strings.TrimSpace(s) == "" {
		return "", false
	}
	return s, true
}

func encodeSpanForQueue(span map[string]any) (json.RawMessage, error) {
	raw, err := json.Marshal(span)
	if err != nil {
		return nil, err
	}
	var decoded map[string]any
	if err := unmarshalJSONLossless(raw, &decoded); err != nil {
		return json.RawMessage(raw), nil
	}
	if decoded == nil {
		decoded = map[string]any{}
	}
	_, hasTraceID := decodedNonBlankString(decoded, "trace_id")
	_, hasSpanID := decodedNonBlankString(decoded, "span_id")
	idText, hasID := decodedNonBlankString(decoded, "id")
	if hasTraceID && hasSpanID {
		return json.RawMessage(raw), nil
	}
	if !hasTraceID {
		decoded["trace_id"] = NewTraceID()
	}
	if !hasSpanID {
		if hasID {
			decoded["span_id"] = idText
		} else {
			decoded["span_id"] = NewSpanID()
		}
	}
	updated, err := json.Marshal(decoded)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(updated), nil
}

func copySpanMapFieldByField(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	seenMaps := make(map[uintptr]map[string]any)
	seenSlices := make(map[uintptr][]any)
	var cloneVal func(any) any
	cloneVal = func(v any) any {
		switch x := v.(type) {
		case map[string]any:
			if x == nil {
				return nil
			}
			ptr := reflect.ValueOf(x).Pointer()
			if existing, ok := seenMaps[ptr]; ok {
				return existing
			}
			cp := make(map[string]any, len(x))
			seenMaps[ptr] = cp
			for k, val := range x {
				cp[k] = cloneVal(val)
			}
			return cp
		case []any:
			if x == nil {
				return nil
			}
			ptr := reflect.ValueOf(x).Pointer()
			if len(x) > 0 {
				if existing, ok := seenSlices[ptr]; ok {
					return existing
				}
			}
			cp := make([]any, len(x))
			if len(x) > 0 {
				seenSlices[ptr] = cp
			}
			for i, val := range x {
				cp[i] = cloneVal(val)
			}
			return cp
		default:
			return v
		}
	}
	return cloneVal(src).(map[string]any)
}

func isConnectionTransportErr(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	if strings.Contains(err.Error(), "http: server closed idle connection") {
		return true
	}
	if errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ETIMEDOUT) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETRESET) ||
		errors.Is(err, syscall.ENETDOWN) ||
		errors.Is(err, syscall.EHOSTDOWN) {
		return true
	}
	return false
}

func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	var amb *AmbiguousWriteError
	if errors.As(err, &amb) {
		if amb.Status == http.StatusGatewayTimeout {
			return true
		}
		if amb.Err != nil && isTimeoutErr(amb.Err) {
			return true
		}
	}
	var he *HTTPError
	if errors.As(err, &he) && he.Status == http.StatusGatewayTimeout {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return errors.Is(err, syscall.ETIMEDOUT)
}

func isRetryableRequestTransportErr(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	return isRetryableOutageErr(err)
}

func isRetryableOutageErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	var decErr *responseDecodeError
	if errors.As(err, &decErr) {
		return false
	}
	var (
		tlsVerifyErr   *tls.CertificateVerificationError
		tlsRecordErr   tls.RecordHeaderError
		tlsAlertErr    tls.AlertError
		x509Unknown    x509.UnknownAuthorityError
		x509Invalid    x509.CertificateInvalidError
		x509Hostname   x509.HostnameError
		x509Constraint x509.ConstraintViolationError
		x509SysRoots   x509.SystemRootsError
		x509Critical   x509.UnhandledCriticalExtension
		httpProtoErr   *http.ProtocolError
	)
	if errors.As(err, &tlsVerifyErr) ||
		errors.As(err, &tlsRecordErr) ||
		errors.As(err, &tlsAlertErr) ||
		errors.As(err, &x509Unknown) ||
		errors.As(err, &x509Invalid) ||
		errors.As(err, &x509Hostname) ||
		errors.As(err, &x509Constraint) ||
		errors.As(err, &x509SysRoots) ||
		errors.As(err, &x509Critical) ||
		errors.As(err, &httpProtoErr) {
		return false
	}
	var amb *AmbiguousWriteError
	if errors.As(err, &amb) {
		if amb.Status != 0 {
			return (amb.Status == http.StatusConflict && !amb.definiteConflict) ||
				amb.Status == http.StatusTooManyRequests ||
				amb.Status == http.StatusBadGateway ||
				amb.Status == http.StatusServiceUnavailable ||
				amb.Status == http.StatusGatewayTimeout
		}
		return isRetryableOutageErr(amb.Err)
	}
	var he *HTTPError
	if errors.As(err, &he) {
		return he.Status == http.StatusTooManyRequests ||
			he.Status == http.StatusBadGateway ||
			he.Status == http.StatusServiceUnavailable ||
			he.Status == http.StatusGatewayTimeout
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.IsTemporary || dnsErr.IsTimeout
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		switch opErr.Op {
		case "dial", "read", "write":
			return true
		}
	}
	return isConnectionTransportErr(err)
}

// Enqueue snapshots and adds a span without blocking. Returns false and invokes OnDrop when full or closed,
// or returns false immediately when span is nil.
// Missing, null, or blank trace_id and span_id (when id is also unset) are populated on enqueue without
// mutating the caller's map so delayed outage retries match the same trace and span IDs in queries.
func (p *BatchSpanProcessor) Enqueue(span map[string]any) bool {
	if span == nil {
		return false
	}
	p.mu.Lock()
	if p.closed || len(p.queue) >= cap(p.queue) {
		p.mu.Unlock()
		p.droppedSpans.Add(1)
		p.notifyDrop(span)
		return false
	}
	p.mu.Unlock()

	raw, err := encodeSpanForQueue(span)
	if err != nil {
		p.failedSpans.Add(1)
		p.notifyExportErrorMaps([]map[string]any{copySpanMapFieldByField(span)}, err)
		return false
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		p.droppedSpans.Add(1)
		p.notifyDrop(p.decodeSpanForDrop(raw, span))
		return false
	}
	select {
	case p.queue <- raw:
		qLen := len(p.queue)
		p.mu.Unlock()
		if qLen >= p.maxBatchSize {
			select {
			case p.batchReady <- struct{}{}:
			default:
			}
		}
		return true
	default:
		p.mu.Unlock()
		p.droppedSpans.Add(1)
		p.notifyDrop(p.decodeSpanForDrop(raw, span))
		return false
	}
}

// Flush triggers an immediate drain of currently queued spans and waits until done or ctx expires.
// Returns an error if a retained batch remains pending after the flush attempt.
func (p *BatchSpanProcessor) Flush(ctx context.Context) error {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		select {
		case <-p.doneCh:
			return p.flushErrCallbacks(ctx)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	ack := make(chan error, 1)
	select {
	case p.flushReq <- ack:
	case <-p.doneCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-ack:
		if err != nil {
			_ = p.flushErrCallbacks(ctx)
			return err
		}
		return p.flushErrCallbacks(ctx)
	case <-p.doneCh:
		select {
		case err := <-ack:
			if err != nil {
				_ = p.flushErrCallbacks(ctx)
				return err
			}
		default:
		}
		return p.flushErrCallbacks(ctx)
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close stops the processor and waits up to 10s for clean termination.
func (p *BatchSpanProcessor) Close() error {
	return p.Shutdown(10 * time.Second)
}

// Shutdown stops accepting spans, attempts a bounded final drain within
// timeout, permanently cancels any remaining exports once the shutdown grace
// window expires, and waits up to the shutdown bound for both the export worker
// and the serialized OnExportError callback goroutine to finish.
func (p *BatchSpanProcessor) Shutdown(timeout time.Duration) error {
	if timeout < 0 {
		timeout = 0
	}
	deadline := time.Now().Add(timeout)
	p.mu.Lock()
	if timeout == 0 {
		p.aborted = true
	}
	if !p.closed {
		p.closed = true
		p.shutdownDeadline = deadline
		close(p.stopCh)
	} else if p.shutdownDeadline.IsZero() || deadline.Before(p.shutdownDeadline) {
		p.shutdownDeadline = deadline
	}
	p.mu.Unlock()

	if timeout == 0 {
		p.abortExports()
		timer := time.NewTimer(250 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-p.doneCh:
		case <-timer.C:
			return context.DeadlineExceeded
		}
		return p.waitErrCallbacks(250 * time.Millisecond)
	}
	grace := time.Duration(float64(timeout) * 0.7)
	if grace < 10*time.Millisecond {
		grace = timeout
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-p.doneCh:
		rem := time.Until(deadline)
		if rem < 100*time.Millisecond {
			rem = 100 * time.Millisecond
		}
		return p.waitErrCallbacks(rem)
	case <-timer.C:
		p.abortExports()
	}
	rem := time.Until(deadline)
	if rem < 100*time.Millisecond {
		rem = 100 * time.Millisecond
	}
	finalTimer := time.NewTimer(rem)
	defer finalTimer.Stop()
	select {
	case <-p.doneCh:
	case <-finalTimer.C:
		return context.DeadlineExceeded
	}
	cbRem := time.Until(deadline)
	if cbRem < 50*time.Millisecond {
		cbRem = 50 * time.Millisecond
	}
	return p.waitErrCallbacks(cbRem)
}

func (p *BatchSpanProcessor) abortExports() {
	p.mu.Lock()
	p.aborted = true
	cancel := p.activeCancel
	p.mu.Unlock()
	p.rootCancel()
	if cancel != nil {
		cancel()
	}
}

func (p *BatchSpanProcessor) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed || p.aborted
}

func (p *BatchSpanProcessor) exportContext() (context.Context, context.CancelFunc, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.aborted || p.rootCtx.Err() != nil {
		return nil, nil, context.Canceled
	}
	if p.closed && !p.shutdownDeadline.IsZero() {
		if !time.Now().Before(p.shutdownDeadline) {
			return nil, nil, context.DeadlineExceeded
		}
		ctx, cancel := context.WithDeadline(p.rootCtx, p.shutdownDeadline)
		p.activeCancel = cancel
		return ctx, cancel, nil
	}
	ctx, cancel := context.WithCancel(p.rootCtx)
	p.activeCancel = cancel
	return ctx, cancel, nil
}

func (p *BatchSpanProcessor) clearActiveCancel(cancel context.CancelFunc) {
	p.mu.Lock()
	if p.activeCancel != nil {
		p.activeCancel = nil
	}
	p.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (p *BatchSpanProcessor) drainBatchUpTo(limit int) []json.RawMessage {
	if limit <= 0 || limit > p.maxBatchSize {
		limit = p.maxBatchSize
	}
	batch := make([]json.RawMessage, 0, limit)
	for len(batch) < limit {
		select {
		case sp := <-p.queue:
			if len(sp) > 0 {
				batch = append(batch, sp)
			}
		default:
			return batch
		}
	}
	return batch
}

func (p *BatchSpanProcessor) drainAllRemaining() []json.RawMessage {
	var rem []json.RawMessage
	for {
		select {
		case sp := <-p.queue:
			if len(sp) > 0 {
				rem = append(rem, sp)
			}
		default:
			return rem
		}
	}
}

// Each half has a different body and needs its own receipt. Keep both
// ahead of newer items, including any siblings of an earlier split.
func (p *BatchSpanProcessor) splitBatch(items []json.RawMessage, retainedAt time.Time, err error, split *splitTracker) {
	if retainedAt.IsZero() {
		retainedAt = time.Now()
	}
	if split == nil {
		split = newSplitTracker(len(items))
	}
	mid := len(items) / 2
	p.pendingBatches = append([]*pendingBatchState{
		{items: items[:mid], idempKey: NewTraceID(), retainedAt: retainedAt, lastErr: err, split: split},
		{items: items[mid:], idempKey: NewTraceID(), retainedAt: retainedAt, lastErr: err, split: split},
	}, p.pendingBatches...)
}

// takeSplitSiblings removes and returns the spans of every pending part that shares split.
func (p *BatchSpanProcessor) takeSplitSiblings(split *splitTracker) []json.RawMessage {
	if split == nil {
		return nil
	}
	var items []json.RawMessage
	var kept []*pendingBatchState
	for _, pb := range p.pendingBatches {
		if pb.split == split {
			items = append(items, pb.items...)
		} else {
			kept = append(kept, pb)
		}
	}
	p.pendingBatches = kept
	return items
}

// isSplittableRejection reports whether a smaller batch may avoid this refusal. It also holds
// after a lost reply, but not when the server itself said that the rows may be stored, because
// each half is sent under a new idempotency key.
func isSplittableRejection(err error) bool {
	var amb *AmbiguousWriteError
	if errors.As(err, &amb) {
		return (amb.Status == http.StatusBadRequest || amb.Status == http.StatusForbidden || amb.Status == http.StatusRequestEntityTooLarge || amb.Status == http.StatusUnprocessableEntity) && !amb.serverReported
	}
	var httpErr *HTTPError
	return errors.As(err, &httpErr) && (httpErr.Status == http.StatusBadRequest || httpErr.Status == http.StatusForbidden || httpErr.Status == http.StatusRequestEntityTooLarge || httpErr.Status == http.StatusUnprocessableEntity)
}

// rejectionReply returns the status and body of a refusal, also when an earlier reply was lost.
func rejectionReply(err error) (int, string) {
	var amb *AmbiguousWriteError
	if errors.As(err, &amb) {
		return amb.Status, amb.Body
	}
	var httpErr *HTTPError
	if errors.As(err, &httpErr) {
		return httpErr.Status, httpErr.Body
	}
	return 0, ""
}

// requestLevelMarkers are the 400 and 422 error texts that refuse the request itself.
var requestLevelMarkers = []string{
	"malformed host",
	"host header",
	"invalid host",
	"missing host",
	"malformed request",
	"invalid request line",
	"unsupported media type",
	"invalid content-type",
	"missing content-type",
	"invalid authorization",
	"unauthorized",
	"forbidden",
	"unknown route",
	"method not allowed",
}

// classifyBatch4xx reads a 4xx batch reply. It returns how many spans and shards were written
// despite the refusal, and whether the refusal applies to the whole request, in which case a
// smaller batch would only be refused again.
func classifyBatch4xx(body string, status int) (ingested, shardsWritten int64, requestLevel bool) {
	errText := body
	var reply map[string]any
	if unmarshalJSONLossless([]byte(body), &reply) == nil && reply != nil {
		count := func(key string) int64 {
			num, _ := reply[key].(json.Number)
			n, err := num.Int64()
			if err != nil || n < 0 {
				return 0
			}
			return n
		}
		ingested, shardsWritten = count("ingested"), count("shards_written")
		errText, _ = reply["error"].(string)
		if errText == "" {
			errText, _ = reply["message"].(string)
		}
	}
	if status == http.StatusRequestEntityTooLarge {
		return ingested, shardsWritten, false
	}
	errText = strings.ToLower(errText)
	// A tenant or region rule may refuse single spans of a batch. Every other 403 refuses the
	// whole request, so splitting it would only repeat the refusal.
	if status == http.StatusForbidden {
		perSpanPolicy := (strings.Contains(errText, "cross-tenant span write rejected") &&
			!strings.Contains(errText, "unknown role") &&
			!strings.Contains(errText, "invalid trace_id policy")) ||
			(strings.Contains(errText, "must specify") && strings.Contains(errText, "on span write")) ||
			strings.Contains(errText, "geo_residency_violation:")
		return ingested, shardsWritten, !perSpanPolicy
	}
	for _, marker := range requestLevelMarkers {
		if strings.Contains(errText, marker) {
			return ingested, shardsWritten, true
		}
	}
	return ingested, shardsWritten, false
}

// exportBatch returns (keepDraining, outagePaused).
func (p *BatchSpanProcessor) exportBatch(items []json.RawMessage, idempKey string, retainedAt time.Time, timeoutHits int, allowRequeue bool, split *splitTracker) (bool, bool) {
	if len(items) == 0 {
		return true, false
	}
	if !spanBatchFits(items, maxSpanBatchBytes) {
		err := errors.New("trajectdb span batch exceeds the HTTP request size limit")
		if len(items) > 1 {
			p.splitBatch(items, retainedAt, err, split)
		} else {
			p.failedSpans.Add(1)
			p.notifyExportErrorRaw(items, err)
		}
		return true, false
	}
	if idempKey == "" {
		idempKey = NewTraceID()
	}
	ctx, cancel, preErr := p.exportContext()
	if preErr != nil {
		p.failedSpans.Add(int64(len(items)))
		p.notifyExportErrorRaw(items, preErr)
		return false, false
	}
	defer p.clearActiveCancel(cancel)
	payload := buildRawSpansBatchPayload(items)
	raw, err := p.client.doRawWithIdempotencyKey(ctx, http.MethodPost, "/api/v1/spans/batch", payload, idempKey)
	if err == nil {
		var out map[string]any
		if decErr := unmarshalJSONLossless(raw, &out); decErr != nil {
			err = &responseDecodeError{err: decErr}
		} else if out == nil {
			err = &responseDecodeError{err: errors.New("expected JSON object response")}
		}
	}
	if err != nil {
		if isSplittableRejection(err) {
			status, body := rejectionReply(err)
			ingested, shardsWritten, requestLevel := classifyBatch4xx(body, status)
			switch {
			case ingested > 0 || shardsWritten > 0:
				// Some of these spans are stored, so sending them under new keys could store
				// them twice. Other parts of the original batch are still sent.
			case requestLevel || split.refused(len(items)):
				// The other parts of the original batch would be refused too.
				items = append(items[:len(items):len(items)], p.takeSplitSiblings(split)...)
			case len(items) > 1:
				p.splitBatch(items, retainedAt, err, split)
				return true, false
			}
		}
		if allowRequeue && p.client.maxRetries > 0 && !p.isClosed() && ctx.Err() == nil && p.rootCtx.Err() == nil && isRetryableOutageErr(err) {
			now := time.Now()
			if retainedAt.IsZero() {
				retainedAt = now
			}
			if now.Sub(retainedAt) < p.maxBatchAge {
				if isTimeoutErr(err) {
					timeoutHits++
				}
				if timeoutHits >= 2 && len(items) > 1 {
					p.splitBatch(items, retainedAt, err, split)
				} else {
					pb := &pendingBatchState{
						items:       items,
						idempKey:    idempKey,
						retainedAt:  retainedAt,
						lastErr:     err,
						timeoutHits: timeoutHits,
						split:       split,
					}
					p.pendingBatches = append([]*pendingBatchState{pb}, p.pendingBatches...)
				}
				shift := p.outageAttempt
				if shift > 10 {
					shift = 10
				}
				delay := p.client.backoffBase * time.Duration(1<<shift)
				if delay <= 0 || delay > p.client.backoffMax {
					delay = p.client.backoffMax
				}
				p.outageAttempt++
				p.outageUntil = now.Add(delay)
				return false, true
			}
		}
		if len(p.pendingBatches) == 0 {
			p.outageAttempt = 0
			p.outageUntil = time.Time{}
		}
		p.failedSpans.Add(int64(len(items)))
		p.notifyExportErrorRaw(items, err)
		return ctx.Err() == nil && p.rootCtx.Err() == nil, false
	}
	p.exportedSpans.Add(int64(len(items)))
	split.accepted(len(items))
	p.outageAttempt = 0
	p.outageUntil = time.Time{}
	return p.rootCtx.Err() == nil, false
}

func (p *BatchSpanProcessor) run() {
	defer func() {
		p.rootCancel()
		p.closeErrQueue()
		close(p.doneCh)
	}()
	ticker := time.NewTicker(p.flushInterval)
	defer ticker.Stop()

	expirePendingIfAgedOut := func() {
		if len(p.pendingBatches) == 0 {
			return
		}
		now := time.Now()
		kept := p.pendingBatches[:0]
		for _, pb := range p.pendingBatches {
			if now.Sub(pb.retainedAt) >= p.maxBatchAge {
				expErr := pb.lastErr
				if expErr == nil {
					expErr = errors.New("trajectdb pending batch exceeded maximum retention age")
				}
				p.failedSpans.Add(int64(len(pb.items)))
				p.notifyExportErrorRaw(pb.items, expErr)
				continue
			}
			kept = append(kept, pb)
		}
		if len(kept) == 0 {
			p.pendingBatches = nil
			p.outageAttempt = 0
			p.outageUntil = time.Time{}
		} else {
			p.pendingBatches = kept
		}
	}

	flushPending := func(allowRequeue bool, respectErrBackpressure bool) (bool, bool) {
		for {
			expirePendingIfAgedOut()
			if len(p.pendingBatches) == 0 {
				return true, false
			}
			if respectErrBackpressure && p.errQueueBackpressured() {
				return false, false
			}
			pb := p.pendingBatches[0]
			p.pendingBatches = p.pendingBatches[1:]
			if len(p.pendingBatches) == 0 {
				p.pendingBatches = nil
			}
			ok, paused := p.exportBatch(pb.items, pb.idempKey, pb.retainedAt, pb.timeoutHits, allowRequeue, pb.split)
			if !ok || paused {
				return ok, paused
			}
		}
	}

	// drainSnapshot drains at most maxSpans items (plus pendingBatches) so steady traffic
	// cannot starve Flush() or shrink batches indefinitely. maxSpans < 0 means unlimited.
	drainSnapshot := func(maxSpans int, fullBatchesOnly bool, allowRequeue bool, respectErrBackpressure bool) bool {
		if ok, paused := flushPending(allowRequeue, respectErrBackpressure); !ok || paused {
			return ok && !paused
		}
		drained := 0
		for {
			if respectErrBackpressure && p.errQueueBackpressured() {
				return false
			}
			if fullBatchesOnly && (len(p.queue) < p.maxBatchSize || len(p.flushReq) > 0 || p.isClosed()) {
				return true
			}
			limit := p.maxBatchSize
			if maxSpans >= 0 {
				rem := maxSpans - drained
				if rem <= 0 {
					return true
				}
				if rem < limit {
					limit = rem
				}
			}
			batch := p.drainBatchUpTo(limit)
			if len(batch) == 0 {
				return true
			}
			drained += len(batch)
			ok, paused := p.exportBatch(batch, "", time.Time{}, 0, allowRequeue, nil)
			if !ok || paused {
				return false
			}
			if ok, paused := flushPending(allowRequeue, respectErrBackpressure); !ok || paused {
				return false
			}
		}
	}

	for {
		select {
		case <-p.batchReady:
			expirePendingIfAgedOut()
			if p.errQueueBackpressured() {
				continue
			}
			if len(p.pendingBatches) > 0 && time.Now().Before(p.outageUntil) {
				continue
			}
			// Drain full batches promptly while keeping partial spans buffered until tick/Flush.
			drainSnapshot(-1, true, true, true)
		case <-ticker.C:
			expirePendingIfAgedOut()
			if p.errQueueBackpressured() {
				continue
			}
			if len(p.pendingBatches) > 0 && time.Now().Before(p.outageUntil) {
				continue
			}
			snap := len(p.queue)
			if snap > 0 || len(p.pendingBatches) > 0 {
				drainSnapshot(snap, false, true, true)
			}
		case ack := <-p.flushReq:
			expirePendingIfAgedOut()
			snap := len(p.queue)
			drainSnapshot(snap, false, true, false)
			if len(p.pendingBatches) > 0 {
				if p.pendingBatches[0].lastErr != nil {
					ack <- fmt.Errorf("trajectdb flush incomplete: pending batch retained: %w", p.pendingBatches[0].lastErr)
				} else {
					ack <- errors.New("trajectdb flush incomplete: pending batch retained")
				}
			} else {
				ack <- nil
			}
			close(ack)
		case <-p.stopCh:
			// Final bounded drain; every export inherits shutdownDeadline and rootCtx.
			if ok, _ := flushPending(false, false); ok {
				for {
					batch := p.drainBatchUpTo(p.maxBatchSize)
					if len(batch) == 0 {
						break
					}
					if keepGoing, _ := p.exportBatch(batch, "", time.Time{}, 0, false, nil); !keepGoing {
						break
					}
					if ok, _ := flushPending(false, false); !ok {
						break
					}
				}
			}
			var leftover []json.RawMessage
			for _, pb := range p.pendingBatches {
				leftover = append(leftover, pb.items...)
			}
			p.pendingBatches = nil
			leftover = append(leftover, p.drainAllRemaining()...)
			if len(leftover) > 0 {
				p.failedSpans.Add(int64(len(leftover)))
				p.notifyExportErrorRaw(leftover, errors.New("trajectdb BatchSpanProcessor closed with unsent spans"))
			}
			// Unblock any pending flush waiter.
			select {
			case ack := <-p.flushReq:
				ack <- nil
				close(ack)
			default:
			}
			return
		}
	}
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

var readOnlyPostPaths = map[string]struct{}{
	"/api/v1/export/parquet":             {},
	"/api/v1/flight/query":               {},
	"/api/v1/arrow/query":                {},
	"/api/v1/flight/rl":                  {},
	"/api/v1/arrow/rl":                   {},
	"/api/v1/rl/rollout-forest":          {},
	"/api/v1/vectors/search":             {},
	"/api/v1/experiments/diff":           {},
	"/api/v1/search/hybrid":              {},
	"/api/v1/failures/cluster":           {},
	"/api/v1/memories/recall":            {},
	"/api/v1/contamination/check":        {},
	"/api/v1/merkle/scan-pii":            {},
	"/api/v1/merkle/scan-patterns":       {},
	"/api/v1/merkle/bm25":                {},
	"/api/v1/merkle/causal-forks":        {},
	"/api/v1/merkle/simulate-kv":         {},
	"/api/v1/analytics/cohort-retention": {},
	"/api/v1/analytics/drift":            {},
	"/api/v1/analytics/changepoints":     {},
	"/api/v1/analytics/correlation":      {},
	"/api/v1/compaction/rehydrate":       {},
	"/api/v1/compaction/analyze":         {},
	"/api/v1/security/prove/trace":       {},
	"/api/v1/security/prove/erasure":     {},
	"/api/v1/security/verify-proof":      {},
	"/api/v1/branches/diff":              {},
	"/api/v1/robotics/scenarios/mine":    {},
	"/api/v1/robotics/video/slice":       {},
	"/api/v1/robotics/spatial/query":     {},
	"/api/v1/training/per/sample":        {},
	"/api/v1/training/grpo/stream":       {},
	"/api/v1/lake/query":                 {},
}

var idempotentMutatingPostPaths = map[string]struct{}{
	"/v1/traces":                              {},
	"/api/v1/spans":                           {},
	"/api/v1/spans/batch":                     {},
	"/api/v1/scores":                          {},
	"/api/v1/annotations":                     {},
	"/api/v1/memories":                        {},
	"/api/v1/blobs":                           {},
	"/api/v1/media":                           {},
	"/api/v1/media/image":                     {},
	"/api/v1/computer-use":                    {},
	"/api/v1/voice/sessions":                  {},
	"/api/v1/voice/turns":                     {},
	"/api/v1/robotics/frames":                 {},
	"/api/v1/robotics/plans":                  {},
	"/api/v1/robotics/mcap":                   {},
	"/api/v1/robotics/video/ingest":           {},
	"/api/v1/robotics/spatial/ingest":         {},
	"/api/v1/robotics/flight-recorder/policy": {},
	"/api/v1/training/per/priorities":         {},
	"/api/v1/training/dlpack/export":          {},
	"/api/v1/rl/generations":                  {},
	"/api/v1/rl/signals":                      {},
	"/api/v1/datasets":                        {},
	"/api/v1/datasets/promote":                {},
	"/api/v1/experiments":                     {},
	"/api/v1/edge/sync":                       {},
	"/api/v1/compaction/record":               {},
	"/api/v1/branches":                        {},
	"/api/v1/branches/merge":                  {},
	"/api/v1/branches/drop":                   {},
	"/api/v1/alerts":                          {},
	"/api/v1/alerts/drop":                     {},
	"/api/v1/streaming/rollups":               {},
	"/api/v1/streaming/sources":               {},
	"/api/v1/streaming/cdc-sinks":             {},
	"/api/v1/cluster/geo/policies":            {},
	"/api/v1/lake/external-tables":            {},
	"/api/v1/vectors/build":                   {},
	"/api/v1/admin/flush":                     {},
	"/api/v1/admin/compact":                   {},
	"/api/v1/admin/vacuum":                    {},
	"/api/v1/admin/scrub":                     {},
	"/mcp":                                    {},
}

type sqlTokKind int

const (
	sqlTokWord sqlTokKind = iota
	sqlTokLParen
	sqlTokRParen
	sqlTokSemi
	sqlTokComma
	sqlTokOther
)

type sqlTok struct {
	kind sqlTokKind
	val  string
}

var readOnlySQLStartWords = map[string]struct{}{
	"SELECT":    {},
	"SHOW":      {},
	"DESCRIBE":  {},
	"DESC":      {},
	"STATS":     {},
	"MINE":      {},
	"RECALL":    {},
	"HYBRID":    {},
	"VERIFY":    {},
	"PROVE":     {},
	"DIFF":      {},
	"CLUSTER":   {},
	"DETECT":    {},
	"SCAN":      {},
	"SEARCH":    {},
	"DISCOVER":  {},
	"SIMULATE":  {},
	"SYNC":      {},
	"SLICE":     {},
	"REHYDRATE": {},
	"CHECK":     {},
}

var readOnlyAnalyzeTargets = map[string]struct{}{
	"CACHE":       {},
	"VOICE":       {},
	"KV":          {},
	"COHORT":      {},
	"DRIFT":       {},
	"CORRELATION": {},
	"COMPACTION":  {},
}

func isSQLIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isSQLIdentPart(b byte) bool {
	return isSQLIdentStart(b) || (b >= '0' && b <= '9')
}

func tokenizeSQL(sql string) ([]sqlTok, bool) {
	var tokens []sqlTok
	n := len(sql)
	for i := 0; i < n; {
		ch := sql[i]
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\f' || ch == '\v' {
			i++
			continue
		}
		if ch == '-' && i+1 < n && sql[i+1] == '-' {
			if nl := strings.IndexByte(sql[i+2:], '\n'); nl >= 0 {
				i = i + 2 + nl + 1
			} else {
				i = n
			}
			continue
		}
		if ch == '/' && i+1 < n && sql[i+1] == '*' {
			end := strings.Index(sql[i+2:], "*/")
			if end < 0 {
				return nil, false
			}
			i = i + 2 + end + 2
			continue
		}
		if (ch == 'E' || ch == 'e') && i+1 < n && sql[i+1] == '\'' {
			// PostgreSQL E'...' / e'...' escape string literal (matches src/query/lexer.rs).
			i += 2
			closed := false
			for i < n {
				if sql[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if sql[i] == '\'' {
					if i+1 < n && sql[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, false
			}
			tokens = append(tokens, sqlTok{kind: sqlTokOther, val: "'"})
			continue
		}
		if ch == '\'' || ch == '"' || ch == '`' {
			quote := ch
			i++
			closed := false
			for i < n {
				if sql[i] == quote {
					if i+1 < n && sql[i+1] == quote {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, false
			}
			tokens = append(tokens, sqlTok{kind: sqlTokOther, val: string(quote)})
			continue
		}
		if ch == '$' {
			j := i + 1
			for j < n && isSQLIdentPart(sql[j]) {
				j++
			}
			if j < n && sql[j] == '$' {
				tag := sql[i : j+1]
				end := strings.Index(sql[j+1:], tag)
				if end < 0 {
					return nil, false
				}
				i = j + 1 + end + len(tag)
				tokens = append(tokens, sqlTok{kind: sqlTokOther, val: "$"})
				continue
			}
			i++
			tokens = append(tokens, sqlTok{kind: sqlTokOther, val: "$"})
			continue
		}
		switch ch {
		case '(':
			tokens = append(tokens, sqlTok{kind: sqlTokLParen, val: "("})
			i++
		case ')':
			tokens = append(tokens, sqlTok{kind: sqlTokRParen, val: ")"})
			i++
		case ';':
			tokens = append(tokens, sqlTok{kind: sqlTokSemi, val: ";"})
			i++
		case ',':
			tokens = append(tokens, sqlTok{kind: sqlTokComma, val: ","})
			i++
		default:
			if isSQLIdentStart(ch) {
				j := i + 1
				for j < n && isSQLIdentPart(sql[j]) {
					j++
				}
				tokens = append(tokens, sqlTok{kind: sqlTokWord, val: strings.ToUpper(sql[i:j])})
				i = j
			} else {
				j := i + 1
				for j < n && sql[j] != ' ' && sql[j] != '\t' && sql[j] != '\n' && sql[j] != '\r' &&
					!strings.ContainsRune("();,'\"`$-/", rune(sql[j])) {
					j++
				}
				tokens = append(tokens, sqlTok{kind: sqlTokOther, val: sql[i:j]})
				i = j
			}
		}
	}
	return tokens, true
}

func findMatchingSQLRParen(tokens []sqlTok, openIdx int) int {
	depth := 0
	for idx := openIdx; idx < len(tokens); idx++ {
		if tokens[idx].kind == sqlTokLParen {
			depth++
		} else if tokens[idx].kind == sqlTokRParen {
			depth--
			if depth == 0 {
				return idx
			}
		}
	}
	return -1
}

func isReadOnlySQLStmtTokens(tokens []sqlTok, depth int) bool {
	if len(tokens) == 0 || depth > 16 {
		return false
	}
	first := tokens[0]
	if first.kind == sqlTokLParen {
		closeIdx := findMatchingSQLRParen(tokens, 0)
		if closeIdx < 0 {
			return false
		}
		if !isReadOnlySQLStmtTokens(tokens[1:closeIdx], depth+1) {
			return false
		}
		rest := tokens[closeIdx+1:]
		if len(rest) == 0 {
			return true
		}
		if rest[0].kind == sqlTokWord && (rest[0].val == "UNION" || rest[0].val == "INTERSECT" || rest[0].val == "EXCEPT") {
			j := 1
			if j < len(rest) && rest[j].kind == sqlTokWord && (rest[j].val == "ALL" || rest[j].val == "DISTINCT") {
				j++
			}
			return isReadOnlySQLStmtTokens(rest[j:], depth+1)
		}
		return rest[0].kind == sqlTokWord && (rest[0].val == "ORDER" || rest[0].val == "LIMIT" || rest[0].val == "OFFSET" || rest[0].val == "FETCH")
	}
	if first.kind != sqlTokWord {
		return false
	}
	if _, ok := readOnlySQLStartWords[first.val]; ok {
		return true
	}
	if first.val == "ANALYZE" {
		if len(tokens) < 2 || tokens[1].kind != sqlTokWord {
			return false
		}
		_, ok := readOnlyAnalyzeTargets[tokens[1].val]
		return ok
	}
	if first.val == "EXPLAIN" {
		if len(tokens) < 2 {
			return false
		}
		next := tokens[1]
		if next.kind == sqlTokLParen {
			closeIdx := findMatchingSQLRParen(tokens, 1)
			if closeIdx < 0 {
				return false
			}
			hasAnalyze := false
			for _, t := range tokens[2:closeIdx] {
				if t.kind == sqlTokWord && t.val == "ANALYZE" {
					hasAnalyze = true
					break
				}
			}
			rest := tokens[closeIdx+1:]
			if len(rest) == 0 {
				return false
			}
			if hasAnalyze {
				return isReadOnlySQLStmtTokens(rest, depth+1)
			}
			return true
		}
		if next.kind == sqlTokWord && next.val == "ANALYZE" {
			return isReadOnlySQLStmtTokens(tokens[2:], depth+1)
		}
		return true
	}
	if first.val == "WITH" {
		i := 1
		n := len(tokens)
		if i < n && tokens[i].kind == sqlTokWord && tokens[i].val == "RECURSIVE" {
			i++
		}
		sawCTE := false
		for i < n {
			if tokens[i].kind != sqlTokWord && tokens[i].kind != sqlTokOther {
				return false
			}
			i++
			if i < n && tokens[i].kind == sqlTokLParen {
				colEnd := findMatchingSQLRParen(tokens, i)
				if colEnd < 0 {
					return false
				}
				i = colEnd + 1
			}
			if i >= n || tokens[i].kind != sqlTokWord || tokens[i].val != "AS" {
				return false
			}
			i++
			if i < n && tokens[i].kind == sqlTokWord && tokens[i].val == "NOT" {
				i++
			}
			if i < n && tokens[i].kind == sqlTokWord && tokens[i].val == "MATERIALIZED" {
				i++
			}
			if i >= n || tokens[i].kind != sqlTokLParen {
				return false
			}
			bodyEnd := findMatchingSQLRParen(tokens, i)
			if bodyEnd < 0 {
				return false
			}
			if !isReadOnlySQLStmtTokens(tokens[i+1:bodyEnd], depth+1) {
				return false
			}
			sawCTE = true
			i = bodyEnd + 1
			if i < n && tokens[i].kind == sqlTokComma {
				i++
				continue
			}
			break
		}
		if !sawCTE || i >= n {
			return false
		}
		return isReadOnlySQLStmtTokens(tokens[i:], depth+1)
	}
	return false
}

func isReadOnlySQLPayload(payload []byte) bool {
	if len(payload) == 0 {
		return false
	}
	var obj map[string]any
	sql := ""
	if err := json.Unmarshal(payload, &obj); err == nil {
		if q, ok := obj["query"].(string); ok {
			sql = q
		} else if q, ok := obj["sql"].(string); ok {
			sql = q
		}
	} else {
		sql = string(payload)
	}
	tokens, ok := tokenizeSQL(sql)
	if !ok || len(tokens) == 0 {
		return false
	}
	var stmts [][]sqlTok
	var cur []sqlTok
	parenDepth := 0
	for _, tok := range tokens {
		switch tok.kind {
		case sqlTokLParen:
			parenDepth++
			cur = append(cur, tok)
		case sqlTokRParen:
			if parenDepth > 0 {
				parenDepth--
			}
			cur = append(cur, tok)
		case sqlTokSemi:
			if parenDepth == 0 {
				if len(cur) > 0 {
					stmts = append(stmts, cur)
					cur = nil
				}
			} else {
				cur = append(cur, tok)
			}
		default:
			cur = append(cur, tok)
		}
	}
	if len(cur) > 0 {
		stmts = append(stmts, cur)
	}
	if len(stmts) == 0 {
		return false
	}
	for _, stmt := range stmts {
		if !isReadOnlySQLStmtTokens(stmt, 0) {
			return false
		}
	}
	return true
}

func classifyPostRoute(path string, payload []byte) (mutating, serverDeduped, autoRetryable bool) {
	norm := path
	if idx := strings.IndexByte(norm, '?'); idx >= 0 {
		norm = norm[:idx]
	}
	if len(norm) > 1 {
		norm = strings.TrimRight(norm, "/")
	}
	if _, ok := readOnlyPostPaths[norm]; ok {
		return false, false, true
	}
	if norm == "/api/v1/query" || norm == "/" {
		return !isReadOnlySQLPayload(payload), true, true
	}
	if _, ok := idempotentMutatingPostPaths[norm]; ok ||
		strings.HasPrefix(norm, "/api/v1/media/tracks") ||
		strings.HasPrefix(norm, "/api/v1/replay/") ||
		(strings.HasPrefix(norm, "/api/v1/dictionaries/") && strings.HasSuffix(norm, "/rows")) ||
		(strings.HasPrefix(norm, "/api/v1/iceberg/v1/namespaces/") && strings.HasSuffix(norm, "/refs")) {
		return true, true, true
	}
	return true, false, false
}

// ParseRetryAfter parses an HTTP Retry-After header in either delta-seconds or
// RFC 7231 HTTP-date form, clamping the result to [0, maxDelay].
func ParseRetryAfter(value string, maxDelay time.Duration, now time.Time) (time.Duration, bool) {
	raw := strings.TrimSpace(value)
	if raw == "" {
		return 0, false
	}
	if maxDelay < 0 {
		maxDelay = 0
	}
	if secs, err := strconv.ParseFloat(raw, 64); err == nil {
		if math.IsNaN(secs) || math.IsInf(secs, 0) || secs < 0 {
			return 0, false
		}
		if secs*float64(time.Second) >= float64(maxDelay) {
			return maxDelay, true
		}
		return time.Duration(secs * float64(time.Second)), true
	}
	if t, err := http.ParseTime(raw); err == nil {
		delta := t.Sub(now)
		if delta <= 0 {
			return 0, true
		}
		if delta > maxDelay {
			return maxDelay, true
		}
		return delta, true
	}
	return 0, false
}

func normalizedOriginKey(u *url.URL) (string, bool) {
	if u == nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", false
	}
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return scheme + "://" + host + ":" + port, true
}

func resolveAllowedRedirect(currentRawURL string, status int, location string, trustedOrigins map[string]struct{}) (string, bool) {
	if status != http.StatusTemporaryRedirect && status != http.StatusPermanentRedirect {
		return "", false
	}
	loc := strings.TrimSpace(location)
	if loc == "" {
		return "", false
	}
	curURL, err := url.Parse(currentRawURL)
	if err != nil {
		return "", false
	}
	locURL, err := url.Parse(loc)
	if err != nil {
		return "", false
	}
	nextURL := curURL.ResolveReference(locURL)
	if nextURL.User != nil {
		return "", false
	}
	curOrigin, curOK := normalizedOriginKey(curURL)
	nextOrigin, nextOK := normalizedOriginKey(nextURL)
	if !curOK || !nextOK {
		return "", false
	}
	if strings.EqualFold(curURL.Scheme, "https") && !strings.EqualFold(nextURL.Scheme, "https") {
		return "", false
	}
	if curOrigin == nextOrigin {
		return nextURL.String(), true
	}
	if len(trustedOrigins) > 0 {
		if _, allowed := trustedOrigins[nextOrigin]; allowed {
			return nextURL.String(), true
		}
	}
	return "", false
}

func strIndicatesAmbiguousWrite(s string, status int) bool {
	return (status >= 500 && committedTrueRe.MatchString(s)) || strings.Contains(s, "SQLSTATE 40003") || flattenedAmbiguousRe.MatchString(s)
}

func jsonIndicatesAmbiguousWrite(v any, status int, depth int) bool {
	if depth > 6 || v == nil {
		return false
	}
	switch x := v.(type) {
	case string:
		return strIndicatesAmbiguousWrite(x, status)
	case map[string]any:
		if amb, ok := x["ambiguous"].(bool); ok && amb {
			return true
		}
		if unk, ok := x["outcome_unknown"].(bool); ok && unk {
			return true
		}
		if status >= 500 {
			if committed, ok := x["committed"].(bool); ok && committed {
				return true
			}
		}
		for _, val := range x {
			if jsonIndicatesAmbiguousWrite(val, status, depth+1) {
				return true
			}
		}
	case []any:
		for _, item := range x {
			if jsonIndicatesAmbiguousWrite(item, status, depth+1) {
				return true
			}
		}
	}
	return false
}

func responseIndicatesAmbiguousWrite(body []byte, status int) bool {
	if len(body) == 0 {
		return false
	}
	if strIndicatesAmbiguousWrite(string(body), status) {
		return true
	}
	var parsed any
	if err := json.Unmarshal(body, &parsed); err != nil {
		return false
	}
	return jsonIndicatesAmbiguousWrite(parsed, status, 0)
}

func (c *Client) doRaw(ctx context.Context, method, path string, payload []byte) ([]byte, error) {
	return c.doRawWithIdempotencyKey(ctx, method, path, payload, "")
}

func (c *Client) doRawWithIdempotencyKey(ctx context.Context, method, path string, payload []byte, explicitIdempKey string) ([]byte, error) {
	initialURL := c.baseURL + path
	idempKey := explicitIdempKey
	mutating := method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete
	canRetryAfterSend := true
	if method == http.MethodPost {
		var serverDeduped, autoRetryable bool
		mutating, serverDeduped, autoRetryable = classifyPostRoute(path, payload)
		if idempKey == "" && serverDeduped {
			idempKey = NewTraceID()
		}
		canRetryAfterSend = autoRetryable || idempKey != ""
	}
	var lastErr error
	outcomeAmbiguous := false
	serverReportedAmbiguous := false
	deleteSentAmbiguous := false
	const maxRedirects = 10
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			if outcomeAmbiguous && (idempKey != "" || serverReportedAmbiguous || deleteSentAmbiguous) {
				return nil, &AmbiguousWriteError{IdempotencyKey: idempKey, Path: path, Err: err, serverReported: serverReportedAmbiguous}
			}
			return nil, err
		}
		currentURL := initialURL
		var (
			resp     *http.Response
			data     []byte
			reqErr   error
			readErr  error
			sent     bool
			fatalReq bool
		)
		for redirects := 0; ; redirects++ {
			var bodyReader io.Reader
			if payload != nil {
				bodyReader = bytes.NewReader(payload)
			}
			var wroteRequest atomic.Bool
			trace := &httptrace.ClientTrace{
				WroteHeaders: func() { wroteRequest.Store(true) },
				WroteRequest: func(httptrace.WroteRequestInfo) { wroteRequest.Store(true) },
			}
			progressLimited := path == "/api/v1/export/parquet" || path == "/api/v1/flight/query"
			requestCtx := ctx
			var cancelAttempt context.CancelFunc
			var progressTimer *time.Timer
			var timedOut atomic.Bool
			if progressLimited {
				requestCtx, cancelAttempt = context.WithCancel(ctx)
				progressTimer = time.AfterFunc(c.timeout, func() {
					timedOut.Store(true)
					cancelAttempt()
				})
			}
			req, err := http.NewRequestWithContext(httptrace.WithClientTrace(requestCtx, trace), method, currentURL, bodyReader)
			if err != nil {
				if progressTimer != nil {
					progressTimer.Stop()
					cancelAttempt()
				}
				reqErr = err
				fatalReq = true
				break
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

			client := c.httpClient
			if progressLimited && c.downloadClient != nil {
				client = c.downloadClient
			}
			resp, reqErr = client.Do(req)
			sent = wroteRequest.Load()
			if reqErr != nil {
				if progressTimer != nil {
					progressTimer.Stop()
					cancelAttempt()
				}
				if timedOut.Load() && ctx.Err() == nil {
					reqErr = fmt.Errorf("trajectdb: read timed out after %s: %w", c.timeout, context.DeadlineExceeded)
				}
				break
			}
			if progressLimited {
				progressTimer.Reset(c.timeout)
				var buf bytes.Buffer
				chunk := make([]byte, 32*1024)
				for {
					n, err := resp.Body.Read(chunk)
					if n > 0 {
						_, _ = buf.Write(chunk[:n])
						if !timedOut.Load() {
							progressTimer.Reset(c.timeout)
						}
					}
					if err != nil {
						if errors.Is(err, io.EOF) {
							readErr = nil
						} else {
							readErr = err
						}
						break
					}
				}
				data = buf.Bytes()
				progressTimer.Stop()
				cancelAttempt()
				_ = resp.Body.Close()
				if timedOut.Load() && ctx.Err() == nil {
					readErr = fmt.Errorf("trajectdb: read timed out after %s: %w", c.timeout, context.DeadlineExceeded)
				}
			} else {
				data, readErr = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
			}
			if readErr != nil {
				break
			}
			if (resp.StatusCode == http.StatusTemporaryRedirect || resp.StatusCode == http.StatusPermanentRedirect) && redirects < maxRedirects {
				if nextURL, ok := resolveAllowedRedirect(currentURL, resp.StatusCode, resp.Header.Get("Location"), c.trustedRedirectOrigins); ok {
					currentURL = nextURL
					continue
				}
			}
			break
		}
		if fatalReq {
			return nil, reqErr
		}
		if reqErr != nil {
			lastErr = reqErr
			if sent && !mutating && errors.Is(reqErr, context.DeadlineExceeded) {
				return nil, reqErr
			}
			if sent && mutating {
				if idempKey != "" {
					outcomeAmbiguous = true
				} else if method == http.MethodDelete {
					outcomeAmbiguous = true
					deleteSentAmbiguous = true
				}
			}
			mayRetry := ((!sent) || canRetryAfterSend) && isRetryableRequestTransportErr(reqErr)
			if mayRetry && attempt < c.maxRetries && ctx.Err() == nil {
				if c.sleepBackoff(ctx, attempt, "") {
					continue
				}
			}
			if outcomeAmbiguous && (idempKey != "" || serverReportedAmbiguous || deleteSentAmbiguous) {
				return nil, &AmbiguousWriteError{IdempotencyKey: idempKey, Path: path, Err: reqErr, serverReported: serverReportedAmbiguous}
			}
			return nil, reqErr
		}
		if readErr != nil {
			lastErr = readErr
			if !mutating && errors.Is(readErr, context.DeadlineExceeded) {
				return nil, readErr
			}
			if mutating {
				if idempKey != "" {
					outcomeAmbiguous = true
				} else if method == http.MethodDelete {
					outcomeAmbiguous = true
					deleteSentAmbiguous = true
				}
			}
			if canRetryAfterSend && isRetryableRequestTransportErr(readErr) && attempt < c.maxRetries && ctx.Err() == nil {
				if c.sleepBackoff(ctx, attempt, "") {
					continue
				}
			}
			if outcomeAmbiguous && (idempKey != "" || serverReportedAmbiguous || deleteSentAmbiguous) {
				return nil, &AmbiguousWriteError{IdempotencyKey: idempKey, Path: path, Err: readErr, serverReported: serverReportedAmbiguous}
			}
			return nil, readErr
		}

		retryAfter := strings.TrimSpace(resp.Header.Get("Retry-After"))
		isInflight409 := resp.StatusCode == http.StatusConflict && idempKey != "" && retryAfter != ""
		if isInflight409 {
			outcomeAmbiguous = true
			if mutating && responseIndicatesAmbiguousWrite(data, resp.StatusCode) {
				serverReportedAmbiguous = true
			}
			if attempt < c.maxRetries && ctx.Err() == nil {
				if c.sleepBackoff(ctx, attempt, retryAfter) {
					continue
				}
			}
			return nil, &AmbiguousWriteError{
				IdempotencyKey: idempKey,
				Path:           path,
				Status:         resp.StatusCode,
				Body:           string(data),
				serverReported: serverReportedAmbiguous,
			}
		}

		isRetryableStatus := resp.StatusCode == 429 || resp.StatusCode == 502 || resp.StatusCode == 503 || resp.StatusCode == 504
		if !mutating && (resp.StatusCode == http.StatusGatewayTimeout || resp.StatusCode == http.StatusTooManyRequests) {
			switch strings.ToLower(strings.TrimSpace(resp.Header.Get("X-TrajectDB-Error-Class"))) {
			case "timeout", "resource_exhausted":
				isRetryableStatus = false
			}
		}
		if isRetryableStatus && canRetryAfterSend && attempt < c.maxRetries && ctx.Err() == nil {
			if mutating && responseIndicatesAmbiguousWrite(data, resp.StatusCode) {
				outcomeAmbiguous = true
				serverReportedAmbiguous = true
			}
			if c.sleepBackoff(ctx, attempt, retryAfter) {
				continue
			}
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			bodyStr := string(data)
			if mutating && responseIndicatesAmbiguousWrite(data, resp.StatusCode) {
				outcomeAmbiguous = true
				serverReportedAmbiguous = true
			}
			if resp.StatusCode >= 300 && resp.StatusCode < 400 {
				if loc := strings.TrimSpace(resp.Header.Get("Location")); loc != "" {
					prefix := fmt.Sprintf("Unexpected HTTP %d redirect to %s", resp.StatusCode, sanitizeURLForError(loc))
					if bodyStr != "" {
						bodyStr = prefix + ": " + bodyStr
					} else {
						bodyStr = prefix
					}
				}
			}
			if method == http.MethodDelete && resp.StatusCode == http.StatusNotFound && deleteSentAmbiguous {
				return nil, &AmbiguousWriteError{
					IdempotencyKey: idempKey,
					Path:           path,
					Status:         resp.StatusCode,
					Body:           bodyStr,
				}
			}
			if mutating && (serverReportedAmbiguous || (outcomeAmbiguous && (idempKey != "" || deleteSentAmbiguous))) {
				return nil, &AmbiguousWriteError{
					IdempotencyKey: idempKey,
					Path:           path,
					Status:         resp.StatusCode,
					Body:           bodyStr,
					serverReported: serverReportedAmbiguous,
					// An in-flight 409 is handled above, so a 409 here is a definite conflict.
					definiteConflict: resp.StatusCode == http.StatusConflict,
				}
			}
			return nil, &HTTPError{Status: resp.StatusCode, Body: bodyStr, Path: path}
		}
		return data, nil
	}
	if outcomeAmbiguous && (idempKey != "" || serverReportedAmbiguous || deleteSentAmbiguous) {
		return nil, &AmbiguousWriteError{IdempotencyKey: idempKey, Path: path, Err: lastErr, serverReported: serverReportedAmbiguous}
	}
	return nil, lastErr
}

func (c *Client) sleepBackoff(ctx context.Context, attempt int, retryAfter string) bool {
	var delay time.Duration
	if parsed, ok := ParseRetryAfter(retryAfter, c.backoffMax, time.Now()); ok {
		delay = parsed
	} else {
		shift := attempt
		if shift > 20 {
			shift = 20
		}
		delay = c.backoffBase * time.Duration(1<<shift)
		if delay > c.backoffMax || delay <= 0 {
			delay = c.backoffMax
		}
		jitter := 0.5 + mrand.Float64()*0.5
		delay = time.Duration(float64(delay) * jitter)
	}
	if delay <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (c *Client) IngestSpan(ctx context.Context, span map[string]any) (map[string]any, error) {
	if span == nil {
		return nil, fmt.Errorf("trajectdb: span must not be nil")
	}
	b, err := json.Marshal(span)
	if err != nil {
		return nil, err
	}
	raw, err := c.doRaw(ctx, http.MethodPost, "/api/v1/spans", b)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, unmarshalJSONLossless(raw, &out)
}

func (c *Client) IngestSpans(ctx context.Context, spans []map[string]any) (map[string]any, error) {
	if spans == nil {
		spans = []map[string]any{}
	}
	b, err := json.Marshal(map[string]any{"spans": spans})
	if err != nil {
		return nil, err
	}
	raw, err := c.doRaw(ctx, http.MethodPost, "/api/v1/spans/batch", b)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, unmarshalJSONLossless(raw, &out)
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
	return out, unmarshalJSONLossless(raw, &out)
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
	return out, unmarshalJSONLossless(raw, &out)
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

func resolveParquetTargetPath(outPath string) (targetPath string, targetFi os.FileInfo, exists bool, isRegular bool, err error) {
	if fi, statErr := os.Stat(outPath); statErr == nil && !fi.Mode().IsRegular() && !fi.IsDir() {
		return outPath, fi, true, false, nil
	}
	if resolved, evalErr := filepath.EvalSymlinks(outPath); evalErr == nil {
		fi, statErr := os.Stat(resolved)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				return resolved, nil, false, true, nil
			}
			return "", nil, false, false, statErr
		}
		if fi.IsDir() {
			return "", fi, true, false, fmt.Errorf("trajectdb parquet output path %s is a directory", resolved)
		}
		return resolved, fi, true, fi.Mode().IsRegular(), nil
	} else if !errors.Is(evalErr, os.ErrNotExist) {
		return "", nil, false, false, evalErr
	}

	curr := outPath
	const maxSymlinkHops = 40
	for range maxSymlinkHops {
		fi, lstatErr := os.Lstat(curr)
		if lstatErr != nil {
			if errors.Is(lstatErr, os.ErrNotExist) {
				if realDir, dirErr := filepath.EvalSymlinks(filepath.Dir(curr)); dirErr == nil {
					curr = filepath.Join(realDir, filepath.Base(curr))
				}
				return curr, nil, false, true, nil
			}
			return "", nil, false, false, lstatErr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			linkDest, rlErr := os.Readlink(curr)
			if rlErr != nil {
				return "", nil, false, false, rlErr
			}
			if !filepath.IsAbs(linkDest) {
				linkDest = filepath.Join(filepath.Dir(curr), linkDest)
			}
			curr = linkDest
			continue
		}
		if fi.IsDir() {
			return "", fi, true, false, fmt.Errorf("trajectdb parquet output path %s is a directory", curr)
		}
		return curr, fi, true, fi.Mode().IsRegular(), nil
	}
	return "", nil, false, false, fmt.Errorf("trajectdb parquet output path %s: too many levels of symbolic links", outPath)
}

func writeParquetAtomic(outPath string, raw []byte) error {
	targetPath, targetFi, exists, isRegular, err := resolveParquetTargetPath(outPath)
	if err != nil {
		return err
	}
	if exists && !isRegular {
		return os.WriteFile(targetPath, raw, targetFi.Mode().Perm())
	}
	if exists && targetOwnedByOtherUser(targetFi) {
		return os.WriteFile(targetPath, raw, 0o644)
	}
	dir := filepath.Dir(targetPath)
	var tmp *os.File
	if exists {
		tmp, err = os.CreateTemp(dir, ".trajectdb-parquet-*.tmp")
	} else {
		// Create new file with mode 0644 masked by process umask.
		for range 16 {
			candidate := filepath.Join(dir, ".trajectdb-parquet-"+NewSpanID()+".tmp")
			f, openErr := os.OpenFile(candidate, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
			if openErr == nil {
				tmp = f
				err = nil
				break
			}
			err = openErr
			if !errors.Is(openErr, os.ErrExist) {
				break
			}
		}
	}
	if err != nil {
		return os.WriteFile(targetPath, raw, 0o644)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if exists {
		if tmpFi, statErr := tmp.Stat(); statErr == nil && fileOwnerDiffers(targetFi, tmpFi) {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
			cleanup = false
			return os.WriteFile(targetPath, raw, 0o644)
		}
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if exists {
		if err := os.Chmod(tmpPath, targetFi.Mode().Perm()); err != nil {
			_ = os.Remove(tmpPath)
			cleanup = false
			return os.WriteFile(targetPath, raw, 0o644)
		}
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		cleanup = false
		return os.WriteFile(targetPath, raw, 0o644)
	}
	cleanup = false
	return nil
}

// ExportParquet exports a SQL/ATQL query result directly as Zstd-compressed Apache Parquet v2.
// When writing outPath fails, the fetched Parquet bytes are still returned alongside the error.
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
		if err := writeParquetAtomic(outPath, raw); err != nil {
			return raw, err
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
	return out, unmarshalJSONLossless(raw, &out)
}
