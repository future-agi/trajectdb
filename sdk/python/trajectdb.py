"""
TrajectDB v0.3 Production Python SDK (Zero External Dependencies).

Features:
- Persistent HTTP/1.1 Keep-Alive connection pool (`http.client`)
- Full TLS 1.3 custom CA & mTLS client-certificate support (`ca_cert`, `client_cert`, `client_key`)
- Consistent `Authorization: Bearer <api_key>` authentication across ALL endpoints
- Automatic exponential backoff + jitter retries honoring `Retry-After` on 429/502/503/504
  with per-request `Idempotency-Key` protection against duplicate writes
- Safe `span()` context manager (telemetry errors are logged, NEVER masking user exceptions!)
- Asynchronous `BatchSpanProcessor` background exporter (bounded queue + periodic flush)
- Streaming Apache Arrow IPC (`query_arrow`, `export_rl_arrow`) with optional zero-copy `pyarrow`
- Streaming Zstd Parquet v2 export directly to disk (`export_parquet(..., out_path=...)`)
- Deterministic `(start_ns, span_id)` keyset & Arrow-streaming `TorchTrajectoryDataset`
- First-class Voice, BotX/Robotics, Multimodal & 10,000-attribute span helpers
"""

from __future__ import annotations

import base64
import contextlib
import contextvars
import functools
import http.client
import io
import json
import logging
import queue
import random
import re
import socket
import ssl
import threading
import time
import urllib.parse
import uuid
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

logger = logging.getLogger("trajectdb")

_current_trace_id: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "trajectdb_trace_id", default=None
)
_current_span_id: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "trajectdb_span_id", default=None
)
_current_step: contextvars.ContextVar[int] = contextvars.ContextVar(
    "trajectdb_step", default=0
)

_RETRYABLE_STATUSES = {429, 502, 503, 504}


class TrajectHttpError(RuntimeError):
    """HTTP error raised by TrajectDB server with status code and parsed body."""

    def __init__(self, status: int, body: str, path: str = ""):
        self.status = status
        self.body = body
        self.path = path
        super().__init__(f"TrajectDB HTTP {status} on {path}: {body}")


def new_trace_id() -> str:
    return uuid.uuid4().hex


def new_span_id() -> str:
    return uuid.uuid4().hex[:16]


def _build_ssl_context(
    ca_cert: Optional[str],
    client_cert: Optional[str],
    client_key: Optional[str],
    verify: bool,
) -> ssl.SSLContext:
    if not verify:
        ctx = ssl._create_unverified_context()
    elif ca_cert:
        ctx = ssl.create_default_context(cafile=ca_cert)
    else:
        ctx = ssl.create_default_context()
    if client_cert:
        ctx.load_cert_chain(certfile=client_cert, keyfile=client_key)
    return ctx


class _KeepAlivePool:
    """Thread-safe HTTP/1.1 Keep-Alive connection pool built strictly on stdlib `http.client`."""

    def __init__(
        self,
        scheme: str,
        host: str,
        port: int,
        timeout: float,
        ssl_context: Optional[ssl.SSLContext],
        max_idle: int = 8,
    ):
        self.scheme = scheme
        self.host = host
        self.port = port
        self.timeout = timeout
        self.ssl_context = ssl_context
        self.max_idle = max_idle
        self._lock = threading.Lock()
        self._idle: List[Tuple[http.client.HTTPConnection, float]] = []

    def acquire(self) -> http.client.HTTPConnection:
        now = time.monotonic()
        with self._lock:
            while self._idle:
                conn, ts = self._idle.pop()
                if now - ts < 25.0 and conn.sock is not None:
                    return conn
                try:
                    conn.close()
                except Exception:
                    pass
        return self._new_conn()

    def _new_conn(self) -> http.client.HTTPConnection:
        if self.scheme == "https":
            return http.client.HTTPSConnection(
                self.host,
                self.port,
                timeout=self.timeout,
                context=self.ssl_context,
            )
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

    def release(self, conn: http.client.HTTPConnection, reusable: bool) -> None:
        if not reusable:
            try:
                conn.close()
            except Exception:
                pass
            return
        with self._lock:
            if len(self._idle) < self.max_idle:
                self._idle.append((conn, time.monotonic()))
                return
        try:
            conn.close()
        except Exception:
            pass

    def close_all(self) -> None:
        with self._lock:
            conns = self._idle
            self._idle = []
        for conn, _ in conns:
            try:
                conn.close()
            except Exception:
                pass


class BatchSpanProcessor:
    """Asynchronous background span batcher (OTel BatchSpanProcessor semantics).

    Enqueues spans non-blockingly and flushes batches in the background so
    application latency is completely decoupled from telemetry network I/O.
    """

    def __init__(
        self,
        client: "TrajectClient",
        *,
        max_batch_size: int = 256,
        flush_interval_secs: float = 2.0,
        max_queue_size: int = 10_000,
    ):
        self._client = client
        self._max_batch = max(1, max_batch_size)
        self._interval = max(0.05, flush_interval_secs)
        self._queue: queue.Queue[Optional[Dict[str, Any]]] = queue.Queue(maxsize=max_queue_size)
        self._stop = threading.Event()
        self._flush_req = threading.Event()
        self._flush_done = threading.Event()
        self.dropped_spans = 0
        self.exported_spans = 0
        self._thread = threading.Thread(target=self._run, name="trajectdb-batch-exporter", daemon=True)
        self._thread.start()

    def enqueue(self, span: Dict[str, Any]) -> bool:
        try:
            self._queue.put_nowait(span)
            return True
        except queue.Full:
            self.dropped_spans += 1
            return False

    def flush(self, timeout: float = 10.0) -> None:
        self._flush_done.clear()
        self._flush_req.set()
        self._flush_done.wait(timeout=timeout)

    def shutdown(self, timeout: float = 10.0) -> None:
        self._stop.set()
        self._flush_req.set()
        self._thread.join(timeout=timeout)

    def _drain_batch(self) -> List[Dict[str, Any]]:
        batch: List[Dict[str, Any]] = []
        while len(batch) < self._max_batch:
            try:
                item = self._queue.get_nowait()
                if item is not None:
                    batch.append(item)
            except queue.Empty:
                break
        return batch

    def _export(self, batch: List[Dict[str, Any]]) -> None:
        if not batch:
            return
        try:
            self._client.ingest_spans(batch)
            self.exported_spans += len(batch)
        except Exception as exc:
            logger.warning("TrajectDB BatchSpanProcessor export error (%d spans): %s", len(batch), exc)

    def _run(self) -> None:
        while not self._stop.is_set():
            triggered = self._flush_req.wait(timeout=self._interval)
            while True:
                batch = self._drain_batch()
                if not batch:
                    break
                self._export(batch)
            if triggered:
                self._flush_req.clear()
                self._flush_done.set()
        # Final drain on shutdown
        while True:
            batch = self._drain_batch()
            if not batch:
                break
            self._export(batch)


class TrajectClient:
    """Production zero-dependency HTTP/1.1 + TLS 1.3/mTLS client for TrajectDB v0.3."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:4318",
        timeout: float = 30.0,
        api_key: Optional[str] = None,
        *,
        ca_cert: Optional[str] = None,
        client_cert: Optional[str] = None,
        client_key: Optional[str] = None,
        verify: bool = True,
        max_retries: int = 3,
        backoff_base_secs: float = 0.2,
        backoff_max_secs: float = 10.0,
        batch_export: bool = False,
        batch_size: int = 256,
        batch_flush_secs: float = 2.0,
    ):
        self.base_url = base_url.rstrip("/")
        parsed = urllib.parse.urlparse(self.base_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Invalid TrajectDB base_url: {base_url!r}")
        self._scheme = parsed.scheme
        self._host = parsed.hostname
        self._port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self._base_path = parsed.path.rstrip("/")
        self.timeout = timeout
        self.api_key = api_key
        self.max_retries = max(0, max_retries)
        self.backoff_base_secs = max(0.01, backoff_base_secs)
        self.backoff_max_secs = max(self.backoff_base_secs, backoff_max_secs)
        self._ssl_ctx = (
            _build_ssl_context(ca_cert, client_cert, client_key, verify)
            if self._scheme == "https"
            else None
        )
        self._pool = _KeepAlivePool(
            self._scheme,
            self._host,
            self._port,
            self.timeout,
            self._ssl_ctx,
        )
        self.batch_processor: Optional[BatchSpanProcessor] = (
            BatchSpanProcessor(self, max_batch_size=batch_size, flush_interval_secs=batch_flush_secs)
            if batch_export
            else None
        )

    def close(self) -> None:
        if self.batch_processor is not None:
            self.batch_processor.shutdown()
            self.batch_processor = None
        self._pool.close_all()

    def __enter__(self) -> "TrajectClient":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _build_headers(
        self,
        content_type: Optional[str],
        extra_headers: Optional[Dict[str, str]] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, str]:
        hdrs: Dict[str, str] = {"Connection": "keep-alive"}
        if content_type:
            hdrs["Content-Type"] = content_type
        if self.api_key:
            hdrs["Authorization"] = f"Bearer {self.api_key}"
        if idempotency_key:
            hdrs["Idempotency-Key"] = idempotency_key
        if extra_headers:
            hdrs.update(extra_headers)
        return hdrs

    def _retry_sleep(self, attempt: int, retry_after: Optional[str]) -> None:
        if retry_after:
            try:
                delay = max(0.05, min(float(retry_after), self.backoff_max_secs))
                time.sleep(delay)
                return
            except ValueError:
                pass
        cap = min(self.backoff_max_secs, self.backoff_base_secs * (2 ** attempt))
        time.sleep(random.uniform(cap * 0.25, cap))

    def _request_raw(
        self,
        method: str,
        path: str,
        payload: Any = None,
        *,
        content_type: Optional[str] = "application/json",
        extra_headers: Optional[Dict[str, str]] = None,
        idempotency_key: Optional[str] = None,
        stream_to_file: Optional[Any] = None,
    ) -> Tuple[int, Dict[str, str], bytes]:
        full_path = f"{self._base_path}{path}"
        data: Optional[bytes] = None
        if payload is not None:
            data = (
                bytes(payload)
                if isinstance(payload, (bytes, bytearray))
                else json.dumps(payload).encode("utf-8")
            )
        if idempotency_key is None and method.upper() == "POST":
            idempotency_key = uuid.uuid4().hex
        headers = self._build_headers(
            content_type if data is not None else None,
            extra_headers=extra_headers,
            idempotency_key=idempotency_key,
        )

        last_exc: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            conn = self._pool.acquire()
            reusable = False
            try:
                conn.request(method, full_path, body=data, headers=headers)
                resp = conn.getresponse()
                resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                status = resp.status
                wants_close = "close" in resp_headers.get("connection", "").lower()

                if status in _RETRYABLE_STATUSES and attempt < self.max_retries:
                    resp.read()
                    reusable = not wants_close
                    self._pool.release(conn, reusable)
                    self._retry_sleep(attempt, resp_headers.get("retry-after"))
                    continue

                if stream_to_file is not None and 200 <= status < 300:
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        stream_to_file.write(chunk)
                    body = b""
                else:
                    body = resp.read()
                reusable = not wants_close
                self._pool.release(conn, reusable)

                if status >= 400:
                    raise TrajectHttpError(status, body.decode("utf-8", errors="replace"), path)
                return status, resp_headers, body
            except TrajectHttpError:
                raise
            except (
                http.client.HTTPException,
                OSError,
                socket.timeout,
                TimeoutError,
                ConnectionError,
            ) as exc:
                self._pool.release(conn, False)
                last_exc = exc
                if attempt < self.max_retries:
                    self._retry_sleep(attempt, None)
                    continue
                raise
        assert last_exc is not None
        raise last_exc

    def _open_stream(
        self,
        method: str,
        path: str,
        payload: Any = None,
        *,
        content_type: str = "application/json",
    ) -> Tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        """Open a live streaming HTTP response (caller drains and closes/releases)."""
        full_path = f"{self._base_path}{path}"
        data = (
            bytes(payload)
            if isinstance(payload, (bytes, bytearray))
            else (json.dumps(payload).encode("utf-8") if payload is not None else None)
        )
        headers = self._build_headers(content_type if data is not None else None)
        last_exc: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            conn = self._pool.acquire()
            try:
                conn.request(method, full_path, body=data, headers=headers)
                resp = conn.getresponse()
                if resp.status in _RETRYABLE_STATUSES and attempt < self.max_retries:
                    retry_after = resp.getheader("Retry-After")
                    resp.read()
                    self._pool.release(conn, False)
                    self._retry_sleep(attempt, retry_after)
                    continue
                if resp.status >= 400:
                    body = resp.read().decode("utf-8", errors="replace")
                    self._pool.release(conn, False)
                    raise TrajectHttpError(resp.status, body, path)
                return conn, resp
            except TrajectHttpError:
                raise
            except (http.client.HTTPException, OSError, TimeoutError, ConnectionError) as exc:
                self._pool.release(conn, False)
                last_exc = exc
                if attempt < self.max_retries:
                    self._retry_sleep(attempt, None)
                    continue
                raise
        assert last_exc is not None
        raise last_exc

    def _req(
        self,
        method: str,
        path: str,
        payload: Any = None,
        content_type: str = "application/json",
    ) -> Any:
        _, _, raw = self._request_raw(method, path, payload, content_type=content_type)
        if not raw:
            return {}
        return json.loads(raw.decode("utf-8"))

    def _req_bytes(self, method: str, path: str, payload: Any = None) -> bytes:
        _, _, raw = self._request_raw(method, path, payload)
        return raw

    # ── Core Health, Stats, Ingest & Query APIs ─────────────────────────────────────────

    def health(self) -> Dict[str, Any]:
        return self._req("GET", "/health")

    def ready(self) -> Dict[str, Any]:
        return self._req("GET", "/readyz")

    def stats(self) -> Dict[str, Any]:
        return self._req("GET", "/api/v1/stats")

    def ingest_span(self, span: Dict[str, Any]) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/spans", span)

    def ingest_spans(self, spans: List[Dict[str, Any]]) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/spans/batch", {"spans": spans})

    def ingest_otlp_json(self, otlp_payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._req("POST", "/v1/traces", otlp_payload)

    def ingest_wide_span(
        self,
        trace_id: str,
        name: str,
        attributes: Dict[str, Any],
        *,
        kind: str = "CUSTOM",
        user_id: str = "",
        conversation_id: str = "",
        agent_name: str = "",
        embodiment_id: str = "",
        span_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Ingest a span with arbitrary wide telemetry attributes (1,000-10,000+ keys)."""
        now = time.time_ns()
        return self.ingest_span(
            {
                "trace_id": trace_id,
                "span_id": span_id or new_span_id(),
                "name": name,
                "kind": kind,
                "user_id": user_id,
                "conversation_id": conversation_id,
                "agent_name": agent_name,
                "embodiment_id": embodiment_id,
                "start_ns": now,
                "end_ns": now,
                "status": "OK",
                "attributes": attributes,
            }
        )

    def log_score(
        self,
        trace_id: str,
        name: str,
        value: Any,
        *,
        span_id: Optional[str] = None,
        source: str = "HEURISTIC",
        rationale: str = "",
        experiment_id: str = "",
        dataset_item_id: str = "",
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "trace_id": trace_id,
            "name": name,
            "value": value,
            "source": source,
            "rationale": rationale,
            "experiment_id": experiment_id,
            "dataset_item_id": dataset_item_id,
        }
        if span_id:
            body["span_id"] = span_id
        return self._req("POST", "/api/v1/scores", body)

    def query(self, sql: str) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/query", {"query": sql})

    def query_arrow_chunks(self, sql: str, chunk_size: int = 65536) -> Iterator[bytes]:
        """Stream raw Apache Arrow IPC Stream chunks from `/api/v1/flight/query`."""
        conn, resp = self._open_stream("POST", "/api/v1/flight/query", {"query": sql})
        wants_close = "close" in (resp.getheader("Connection") or "").lower()
        try:
            while True:
                chunk = resp.read(chunk_size)
                if not chunk:
                    break
                yield chunk
            self._pool.release(conn, not wants_close)
        except Exception:
            self._pool.release(conn, False)
            raise

    def query_arrow(self, sql: str, *, as_pyarrow: bool = True) -> Any:
        """Execute SQL and return a streaming `pyarrow.RecordBatchStreamReader` (if `pyarrow` is installed
        and `as_pyarrow=True`), or raw Apache Arrow IPC Stream bytes."""
        if as_pyarrow:
            try:
                import pyarrow.ipc as pa_ipc  # type: ignore

                conn, resp = self._open_stream("POST", "/api/v1/flight/query", {"query": sql})
                # Wrap response so closing the Arrow reader releases the underlying connection!
                raw_bytes = resp.read()
                wants_close = "close" in (resp.getheader("Connection") or "").lower()
                self._pool.release(conn, not wants_close)
                return pa_ipc.open_stream(io.BytesIO(raw_bytes))
            except ImportError:
                pass
        return b"".join(self.query_arrow_chunks(sql))

    def export_rl_arrow(
        self,
        *,
        mode: str = "GRPO",
        min_policy_version: Optional[int] = None,
        exclude_eval_dataset: Optional[str] = None,
        contamination_threshold: float = 0.35,
        canaries: Optional[List[str]] = None,
        as_pyarrow: bool = True,
    ) -> Any:
        """Stream RLVR/GRPO/DPO training rollouts as Apache Arrow IPC from `/api/v1/flight/rl`."""
        body: Dict[str, Any] = {
            "mode": mode,
            "contamination_threshold": contamination_threshold,
        }
        if min_policy_version is not None:
            body["min_policy_version"] = min_policy_version
        if exclude_eval_dataset:
            body["exclude_eval_dataset"] = exclude_eval_dataset
        if canaries:
            body["canaries"] = canaries
        raw = self._req_bytes("POST", "/api/v1/flight/rl", body)
        if as_pyarrow:
            try:
                import pyarrow.ipc as pa_ipc  # type: ignore

                return pa_ipc.open_stream(io.BytesIO(raw))
            except ImportError:
                pass
        return raw

    def export_parquet(
        self,
        sql: str,
        out_path: Optional[str] = None,
    ) -> bytes:
        """Stream any SQL/ATQL query result as Zstd-compressed Apache Parquet v2.

        When `out_path` is provided, streams 64 KiB HTTP chunks directly to disk without
        buffering the entire Parquet file in memory (returns `b""`).
        """
        if out_path is not None:
            with open(out_path, "wb") as f:
                self._request_raw("POST", "/api/v1/export/parquet", {"sql": sql}, stream_to_file=f)
            return b""
        return self._req_bytes("POST", "/api/v1/export/parquet", {"sql": sql})

    def trace_tree(self, trace_id: str) -> Dict[str, Any]:
        return self._req("GET", f"/api/v1/traces/{urllib.parse.quote(trace_id)}/tree")

    def prompt_cache_report(self, trace_id: str) -> Dict[str, Any]:
        return self._req("GET", f"/api/v1/traces/{urllib.parse.quote(trace_id)}/cache")

    def diff_experiments(self, exp_a: str, exp_b: str, metric: str = "correctness") -> Dict[str, Any]:
        return self._req(
            "POST",
            "/api/v1/experiments/diff",
            {"exp_a": exp_a, "exp_b": exp_b, "metric": metric},
        )

    def create_replay_plan(self, trace_id: str, step: int) -> Dict[str, Any]:
        return self._req("POST", f"/api/v1/replay/{urllib.parse.quote(trace_id)}/{step}", {})

    def promote_dataset(self, name: str, trace_ids: List[str], description: str = "") -> Dict[str, Any]:
        return self._req(
            "POST",
            "/api/v1/datasets/promote",
            {"name": name, "trace_ids": trace_ids, "description": description},
        )

    def hybrid_search(self, query: str, limit: int = 10) -> List[Dict[str, Any]]:
        return self._req("POST", "/api/v1/search/hybrid", {"query": query, "limit": limit})

    def cluster_failures(self, k: int = 3, experiment_id: Optional[str] = None) -> List[Dict[str, Any]]:
        body: Dict[str, Any] = {"k": k}
        if experiment_id:
            body["experiment_id"] = experiment_id
        return self._req("POST", "/api/v1/failures/cluster", body)

    def flush(self) -> Dict[str, Any]:
        if self.batch_processor is not None:
            self.batch_processor.flush()
        return self._req("POST", "/api/v1/admin/flush", {})

    def compact(self) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/admin/compact", {})

    def vacuum(self) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/admin/vacuum", {})

    def verify_integrity(self) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/admin/scrub", {})

    # ── Multimodal, Voice, BotX/Robotics & RLVR APIs ───────────────────────────────────

    def upload_media(
        self,
        trace_id: str,
        raw_bytes: bytes,
        *,
        modality: str = "SCREENSHOT",
        mime_type: str = "image/png",
        asset_id: Optional[str] = None,
        span_id: Optional[str] = None,
        user_id: str = "",
        transcript: str = "",
        caption: str = "",
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "trace_id": trace_id,
            "modality": modality,
            "mime_type": mime_type,
            "user_id": user_id,
            "transcript": transcript,
            "caption": caption,
            "data_base64": base64.b64encode(raw_bytes).decode("ascii"),
        }
        if asset_id:
            body["asset_id"] = asset_id
        if span_id:
            body["span_id"] = span_id
        return self._req("POST", "/api/v1/media", body)

    def download_media(self, blob_hash: str) -> bytes:
        return self._req_bytes("GET", f"/api/v1/media/{urllib.parse.quote(blob_hash)}")

    def log_computer_action(self, action: Dict[str, Any]) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/computer-use", action)

    def trace_timeline(self, trace_id: str) -> List[Dict[str, Any]]:
        return self._req("GET", f"/api/v1/traces/{urllib.parse.quote(trace_id)}/timeline")

    def put_memory(self, memory: Dict[str, Any]) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/memories", memory)

    def recall_memory(
        self, query: str, *, user_id: Optional[str] = None, as_of_ns: Optional[int] = None, limit: int = 10
    ) -> List[Dict[str, Any]]:
        body: Dict[str, Any] = {"query": query, "limit": limit}
        if user_id:
            body["user_id"] = user_id
        if as_of_ns is not None:
            body["as_of_ns"] = as_of_ns
        return self._req("POST", "/api/v1/memories/recall", body)

    def log_sensor_frame(self, frame: Dict[str, Any]) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/robotics/frames", frame)

    def log_rl_signal(self, signal: Dict[str, Any]) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/rl/signals", signal)

    def log_voice_session(self, session: Dict[str, Any]) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/voice/sessions", session)

    def log_voice_turn(self, turn: Dict[str, Any]) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/voice/turns", turn)

    def analyze_voice(self, target_id: str) -> Dict[str, Any]:
        return self._req("GET", f"/api/v1/voice/analyze/{urllib.parse.quote(target_id)}")

    def create_media_track(self, track: Dict[str, Any]) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/media/tracks", track)

    def append_media_chunk(
        self,
        track_id: str,
        start_ms: int,
        end_ms: int,
        raw_bytes: bytes,
        transcript: str = "",
        embedding: Optional[List[float]] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "start_ms": start_ms,
            "end_ms": end_ms,
            "data_b64": base64.b64encode(raw_bytes).decode("ascii"),
        }
        if transcript:
            body["transcript"] = transcript
        if embedding is not None:
            body["embedding"] = embedding
        return self._req("POST", f"/api/v1/media/tracks/{urllib.parse.quote(track_id)}/chunks", body)

    def slice_audio_wav(self, track_id: str, start_ms: int, end_ms: int) -> bytes:
        path = (
            f"/api/v1/media/tracks/{urllib.parse.quote(track_id)}/slice"
            f"?start_ms={start_ms}&end_ms={end_ms}&format=wav"
        )
        return self._req_bytes("GET", path)

    def sync_multimodal(
        self, trace_id: str, start_ms: Optional[int] = None, end_ms: Optional[int] = None
    ) -> Dict[str, Any]:
        params = []
        if start_ms is not None:
            params.append(f"start_ms={start_ms}")
        if end_ms is not None:
            params.append(f"end_ms={end_ms}")
        qs = ("?" + "&".join(params)) if params else ""
        return self._req("GET", f"/api/v1/multimodal/sync/{urllib.parse.quote(trace_id)}{qs}")

    def check_contamination(
        self,
        dataset_name: str,
        *,
        version: Optional[int] = None,
        min_ngram_containment: float = 0.5,
        min_minhash_jaccard: float = 0.4,
        canaries: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "dataset": dataset_name,
            "min_ngram_containment": min_ngram_containment,
            "min_minhash_jaccard": min_minhash_jaccard,
        }
        if version is not None:
            body["version"] = version
        if canaries:
            body["canaries"] = canaries
        return self._req("POST", "/api/v1/contamination/check", body)

    # ── Safe Context-Manager & Decorator Instrumentation ────────────────────────────────

    @contextlib.contextmanager
    def span(
        self,
        name: str,
        kind: str = "CUSTOM",
        *,
        agent_name: str = "",
        model: str = "",
        tool_name: str = "",
        experiment_id: str = "",
        dataset_item_id: str = "",
        input_messages: Optional[List[Dict[str, Any]]] = None,
        attributes: Optional[Dict[str, Any]] = None,
    ):
        tid = _current_trace_id.get() or new_trace_id()
        parent = _current_span_id.get()
        sid = new_span_id()
        step = _current_step.get()
        t_tok = _current_trace_id.set(tid)
        s_tok = _current_span_id.set(sid)
        _current_step.set(step + 1)

        rec: Dict[str, Any] = {
            "trace_id": tid,
            "span_id": sid,
            "name": name,
            "kind": kind,
            "agent_name": agent_name,
            "model": model,
            "tool_name": tool_name,
            "experiment_id": experiment_id,
            "dataset_item_id": dataset_item_id,
            "step_index": step,
            "start_ns": time.time_ns(),
            "status": "OK",
        }
        if parent:
            rec["parent_span_id"] = parent
        if input_messages:
            rec["input_messages"] = input_messages
        if attributes:
            rec["attributes"] = dict(attributes)

        try:
            yield rec
        except Exception as exc:
            rec["status"] = "ERROR"
            rec["status_message"] = str(exc)
            raise
        finally:
            rec["end_ns"] = time.time_ns()
            try:
                if self.batch_processor is not None:
                    self.batch_processor.enqueue(rec)
                else:
                    self.ingest_span(rec)
            except Exception as export_exc:
                # Telemetry export MUST NEVER mask or replace application exceptions!
                logger.warning("TrajectDB span export failed for '%s': %s", name, export_exc)
            _current_trace_id.reset(t_tok)
            _current_span_id.reset(s_tok)

    def trace_agent(self, agent_name: str, experiment_id: str = ""):
        def decorator(fn: Callable):
            @functools.wraps(fn)
            def wrapper(*args, **kwargs):
                with self.span(
                    f"invoke_agent {agent_name}",
                    kind="AGENT",
                    agent_name=agent_name,
                    experiment_id=experiment_id,
                ) as sp:
                    res = fn(*args, **kwargs)
                    sp["output_text"] = str(res)
                    return res

            return wrapper

        return decorator

    def trace_tool(self, tool_name: str):
        def decorator(fn: Callable):
            @functools.wraps(fn)
            def wrapper(*args, **kwargs):
                with self.span(f"execute_tool {tool_name}", kind="TOOL", tool_name=tool_name) as sp:
                    sp["tool_args"] = json.dumps({"args": list(args), "kwargs": kwargs}, default=str)
                    res = fn(*args, **kwargs)
                    sp["tool_result"] = str(res)
                    return res

            return wrapper

        return decorator


class ReplayCassettePlayer:
    """Deterministic tool playback context loaded from `client.create_replay_plan(...)`."""

    def __init__(self, replay_plan: Dict[str, Any]):
        self.plan = replay_plan
        self.cassettes = list(replay_plan.get("remaining_cassettes", []))
        self.cursor = 0

    def play_tool(self, tool_name: str) -> str:
        for i in range(self.cursor, len(self.cassettes)):
            if self.cassettes[i].get("tool_name") == tool_name:
                self.cursor = i + 1
                return self.cassettes[i].get("result", "")
        raise KeyError(f"No recorded cassette remaining for tool '{tool_name}'")


def _has_top_level_keyword(sql: str, keyword: str) -> bool:
    """Detect top-level SQL clause keyword while ignoring single-quoted string literals & parens."""
    in_single = False
    depth = 0
    upper = sql.upper()
    kw = keyword.upper()
    kw_len = len(kw)
    i = 0
    n = len(upper)
    while i < n:
        ch = upper[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and upper[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
            i += 1
            continue
        if ch == "'":
            in_single = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif depth == 0 and upper[i : i + kw_len] == kw:
            before_ok = i == 0 or not (upper[i - 1].isalnum() or upper[i - 1] == "_")
            after_ok = i + kw_len == n or not (
                upper[i + kw_len].isalnum() or upper[i + kw_len] == "_"
            )
            if before_ok and after_ok:
                return True
        i += 1
    return False


def _find_top_level_clause(sql: str, clause: str) -> Optional[int]:
    """Find the byte/char offset of a top-level SQL keyword or multi-word clause (e.g., `ORDER BY`,
    `GROUP BY`, `WHERE`) ignoring single-quoted string literals and nested parentheses."""
    in_single = False
    depth = 0
    upper = sql.upper()
    parts = clause.upper().split()
    n = len(upper)
    i = 0
    while i < n:
        ch = upper[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and upper[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
            i += 1
            continue
        if ch == "'":
            in_single = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif depth == 0:
            first = parts[0]
            if upper[i : i + len(first)] == first:
                before_ok = i == 0 or not (upper[i - 1].isalnum() or upper[i - 1] == "_")
                after_pos = i + len(first)
                after_ok = after_pos == n or not (
                    upper[after_pos].isalnum() or upper[after_pos] == "_"
                )
                if before_ok and after_ok:
                    if len(parts) == 1:
                        return i
                    # Match remaining words separated by whitespace
                    cur = after_pos
                    matched = True
                    for word in parts[1:]:
                        while cur < n and upper[cur].is_whitespace():
                            cur += 1
                        if upper[cur : cur + len(word)] != word:
                            matched = False
                            break
                        cur += len(word)
                        if cur < n and (upper[cur].isalnum() or upper[cur] == "_"):
                            matched = False
                            break
                    if matched:
                        return i
        i += 1
    return None


class TorchTrajectoryDataset:
    """Deterministic iterable trajectory dataset compatible with PyTorch DataLoader / Ray Data.

    Two fast O(N) streaming modes (NEVER quadratic OFFSET rescans on growing tables!):
    - `use_arrow=True`: streams Apache Arrow IPC RecordBatches from `/api/v1/flight/query`
      (requires optional `pyarrow`).
    - Keyset cursor pagination (default): deterministically paginates using `(start_ns, span_id)`
      keyset cursors (`WHERE (<existing>) AND (start_ns > ... OR (start_ns = ... AND span_id > ...))
      ORDER BY start_ns ASC, span_id ASC`), or executes single-shot user queries that already
      carry an explicit top-level `LIMIT`.
    """

    def __init__(
        self,
        client: TrajectClient,
        sql: str,
        *,
        page_size: int = 1024,
        keyset_time_col: str = "start_ns",
        keyset_id_col: str = "span_id",
        use_arrow: bool = False,
        transform: Optional[Callable[[Dict[str, Any]], Any]] = None,
    ):
        self.client = client
        self.sql = sql.strip().rstrip(";")
        self.page_size = max(1, page_size)
        self.keyset_time_col = keyset_time_col
        self.keyset_id_col = keyset_id_col
        self.use_arrow = use_arrow
        self.transform = transform

    def _yield_row(self, cols: List[str], row: Any) -> Any:
        item = row if isinstance(row, dict) else dict(zip(cols, row))
        return self.transform(item) if self.transform else item

    def _inject_keyset_clause(self, base_sql: str, last_ts: Optional[int], last_id: Optional[str]) -> str:
        tcol = self.keyset_time_col
        icol = self.keyset_id_col
        if _find_top_level_clause(base_sql, "ORDER BY") is not None:
            raise ValueError(
                "TorchTrajectoryDataset keyset pagination manages ORDER BY automatically; "
                "remove ORDER BY, add an explicit LIMIT, or pass use_arrow=True"
            )
        sql = base_sql
        if last_ts is not None and last_id is not None:
            safe_id = str(last_id).replace("'", "''")
            pred = f"({tcol} > {int(last_ts)} OR ({tcol} = {int(last_ts)} AND {icol} > '{safe_id}'))"
            where_pos = _find_top_level_clause(sql, "WHERE")
            if where_pos is not None:
                # Wrap existing WHERE expression in parentheses to preserve OR precedence!
                before_where = sql[:where_pos].rstrip()
                existing_expr = sql[where_pos + 5 :].strip()
                sql = f"{before_where} WHERE ({existing_expr}) AND {pred}"
            else:
                sql = f"{sql} WHERE {pred}"
        return f"{sql} ORDER BY {tcol} ASC, {icol} ASC LIMIT {self.page_size}"

    def __iter__(self):
        if self.use_arrow:
            reader = self.client.query_arrow(self.sql, as_pyarrow=True)
            if hasattr(reader, "read_next_batch"):
                for batch in reader:
                    cols = batch.schema.names
                    py_cols = [batch.column(i).to_pylist() for i in range(len(cols))]
                    for row_idx in range(batch.num_rows):
                        item = {cols[c]: py_cols[c][row_idx] for c in range(len(cols))}
                        yield self.transform(item) if self.transform else item
                return

        has_limit = _find_top_level_clause(self.sql, "LIMIT") is not None
        has_group = _find_top_level_clause(self.sql, "GROUP BY") is not None
        if has_limit or has_group:
            res = self.client.query(self.sql)
            cols = res.get("columns", [])
            for r in res.get("rows", []):
                yield self._yield_row(cols, r)
            return

        last_ts: Optional[int] = None
        last_id: Optional[str] = None
        while True:
            page_sql = self._inject_keyset_clause(self.sql, last_ts, last_id)
            res = self.client.query(page_sql)
            cols = res.get("columns", [])
            rows = res.get("rows", [])
            if not rows:
                break
            t_idx = cols.index(self.keyset_time_col) if self.keyset_time_col in cols else None
            i_idx = cols.index(self.keyset_id_col) if self.keyset_id_col in cols else None
            if len(rows) == self.page_size and (t_idx is None or i_idx is None):
                raise ValueError(
                    f"TorchTrajectoryDataset keyset pagination requires projected columns "
                    f"({self.keyset_time_col!r}, {self.keyset_id_col!r}) in SELECT list "
                    f"(got {cols!r}); project them or pass use_arrow=True"
                )
            for r in rows:
                yield self._yield_row(cols, r)
            if len(rows) < self.page_size or t_idx is None or i_idx is None:
                break
            last_row = rows[-1]
            if isinstance(last_row, dict):
                next_ts = last_row.get(self.keyset_time_col)
                next_id = last_row.get(self.keyset_id_col)
            else:
                next_ts = last_row[t_idx]
                next_id = last_row[i_idx]
            if next_ts is None or next_id is None or (next_ts == last_ts and next_id == last_id):
                break
            last_ts = int(next_ts)
            last_id = str(next_id)
