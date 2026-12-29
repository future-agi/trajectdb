#!/usr/bin/env python3
"""TrajectDB Studio — Standalone, Zero-Dependency pgAdmin-style Web IDE & Proxy Server.

Runs independently of TrajectDB with Python 3 standard library only (no npm, no external packages).
Provides:
  - Full browser-based SQL IDE, Schema/Part Explorer, Data Importer, Vector/BM25 Playground,
    Live Metrics Dashboard, and Cluster/Branches/CDC Inspector (`index.html`).
  - Authenticated, SSRF-hardened reverse proxy (`/proxy/...`) restricted strictly to `--target`
    and saved connection profiles, forwarding only an explicit allowlist of headers and injecting
    saved profile credentials server-side (never returning saved tokens to clients).
  - Per-launch random authentication secret (`X-Studio-Secret`) required on every `/studio-api/*`
    and `/proxy/*` route; non-loopback binds require an explicit `--secret` / `TRAJECTDB_STUDIO_SECRET`.
  - Persistent local connection profiles (`~/.trajectdb-studio/connections.json`, 0600 perms)
    so users can switch between dev/staging/prod TrajectDB servers effortlessly.

Usage:
  trajectdb-studio [--port 5050] [--host 127.0.0.1] [--target http://127.0.0.1:4318] [--secret SECRET] [--open]
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import http.server
import ipaddress
import json
import os
import secrets
import socketserver
import ssl
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from pathlib import Path
from typing import Any

STUDIO_VERSION = "1.0.0"
APP_DIR = Path(__file__).resolve().parent
INDEX_HTML_PATH = APP_DIR / "index.html"

ALLOWED_FORWARD_HEADERS = frozenset({
    "authorization",
    "x-api-key",
    "content-type",
    "accept",
})
ALLOWED_FORWARD_PREFIXES = ("x-clickhouse-",)

READ_ONLY_ALLOWED_GET_PATHS = frozenset({
    "/",
    "/health",
    "/healthz",
    "/readyz",
    "/ping",
    "/metrics",
    "/api/v1/query",
    "/api/v1/branches",
    "/api/v1/alerts",
    "/api/v1/streaming/rollups",
    "/api/v1/lake/external-tables",
    "/api/v1/autocomplete",
})
READ_ONLY_ALLOWED_POST_PATHS = frozenset({
    "/",
    "/api/v1/query",
    "/api/v1/export/parquet",
    "/api/v1/flight/query",
})


def canonicalize_proxy_path(raw_path: str) -> str | None:
    """Validate and canonicalize an upstream proxy path; reject traversal or control bytes."""
    decoded = urllib.parse.unquote(raw_path)
    if "\\" in decoded or any(ord(ch) < 0x20 for ch in decoded):
        return None
    segments = decoded.split("/")
    if any(seg in (".", "..") for seg in segments):
        return None
    norm = "/" + "/".join(seg for seg in segments if seg)
    return norm


def state_dir() -> Path:
    env_home = os.environ.get("TRAJECTDB_STUDIO_HOME")
    if env_home:
        return Path(env_home)
    return Path.home() / ".trajectdb-studio"


def profiles_path() -> Path:
    return state_dir() / "connections.json"


def is_loopback_host(host: str) -> bool:
    h = (host or "").strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if h.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def validate_target_url(raw: str) -> str:
    url = (raw or "").strip().rstrip("/")
    if not url or any(ch.isspace() or ord(ch) < 0x20 for ch in url):
        raise ValueError("Target URL must not be empty or contain control/whitespace characters")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Target URL must start with http:// or https:// and include a host")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Target URL must not embed credentials (userinfo)")
    if parsed.query or parsed.fragment:
        raise ValueError("Target URL must be a base URL without query or fragment")
    # Trigger port validation (raises ValueError on invalid port)
    _ = parsed.port
    return url


def canonical_target_key(url: str) -> tuple[str, str, int, str]:
    parsed = urllib.parse.urlsplit(validate_target_url(url))
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    base_path = parsed.path.rstrip("/")
    return (scheme, host, port, base_path)


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Never auto-follow HTTP redirects from upstream targets (prevents redirect SSRF)."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        return None


_PROFILES_LOCK = threading.Lock()
_PROFILES_REVISION_KEY = secrets.token_bytes(32)


class ProfileStoreError(RuntimeError):
    """Raised when an existing connections.json file cannot be read or parsed."""


def profiles_revision(profiles: list[dict[str, Any]]) -> str:
    canonical = json.dumps(profiles, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(_PROFILES_REVISION_KEY, canonical, hashlib.sha256).hexdigest()[:32]


def _default_profiles(default_target: str) -> list[dict[str, Any]]:
    return [
        {
            "id": "local-default",
            "name": "Local TrajectDB",
            "url": default_target,
            "database": "default",
            "authType": "none",
            "token": "",
            "color": "#38bdf8",
        }
    ]


def load_profiles(default_target: str) -> list[dict[str, Any]]:
    p = profiles_path()
    if p.exists():
        try:
            raw = p.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as exc:
            raise ProfileStoreError(f"Unable to read Studio profiles file {p}: {exc}") from exc
        if not raw.strip():
            return _default_profiles(default_target)
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ProfileStoreError(f"Invalid JSON in Studio profiles file {p}: {exc}") from exc
        if not isinstance(data, list) or not all(isinstance(x, dict) for x in data):
            raise ProfileStoreError(
                f"Studio profiles file {p} must contain a JSON array of profile objects."
            )
        if not data:
            return _default_profiles(default_target)
        return data
    return _default_profiles(default_target)


def sanitize_profiles_for_client(profiles: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return profiles without cleartext tokens (tokens are injected server-side)."""
    out: list[dict[str, Any]] = []
    for p in profiles:
        if not isinstance(p, dict):
            continue
        out.append(
            {
                "id": str(p.get("id") or ""),
                "name": str(p.get("name") or ""),
                "url": str(p.get("url") or ""),
                "database": str(p.get("database") or "default"),
                "authType": str(p.get("authType") or "none"),
                "hasToken": bool(p.get("token")),
                "color": str(p.get("color") or "#38bdf8"),
            }
        )
    return out


def save_profiles(profiles: list[dict[str, Any]]) -> None:
    sdir = state_dir()
    sdir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(sdir, 0o700)
    except OSError:
        pass
    ppath = profiles_path()
    fd, tmp_name = tempfile.mkstemp(prefix=".connections.", suffix=".tmp", dir=str(sdir))
    tmp = Path(tmp_name)
    try:
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(profiles, indent=2))
            fh.flush()
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, ppath)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def resolve_allowed_target(
    raw_target: str,
    default_target: str,
    profile_id: str | None = None,
) -> tuple[str, dict[str, Any] | None] | None:
    """Validate that `raw_target` matches `--target` or a saved profile URL.

    Returns `(validated_base_url, matching_profile_or_None)` if allowed, or `None` if denied.
    """
    target_base = validate_target_url(raw_target)
    want_key = canonical_target_key(target_base)
    is_default_target = want_key == canonical_target_key(default_target)
    try:
        with _PROFILES_LOCK:
            profiles = load_profiles(default_target)
    except ProfileStoreError:
        if is_default_target:
            return (target_base, None)
        raise

    matched_profile: dict[str, Any] | None = None
    allowed = is_default_target
    for p in profiles:
        if not isinstance(p, dict):
            continue
        try:
            pk = canonical_target_key(str(p.get("url") or ""))
        except ValueError:
            continue
        if pk == want_key:
            allowed = True
            if profile_id and str(p.get("id") or "") == profile_id:
                matched_profile = p
                break
            if matched_profile is None:
                matched_profile = p

    if not allowed:
        return None
    return (target_base, matched_profile)


def attach_profile_auth_headers(headers: dict[str, str], profile: dict[str, Any] | None) -> None:
    """Attach saved profile auth headers server-side if the caller did not supply explicit auth."""
    if not profile:
        return
    lower_keys = {k.lower() for k in headers}
    if "authorization" in lower_keys or "x-api-key" in lower_keys:
        return
    auth_type = str(profile.get("authType") or "none").lower()
    token = str(profile.get("token") or "")
    if not token:
        return
    if auth_type == "bearer":
        headers["Authorization"] = f"Bearer {token}"
    elif auth_type == "apikey":
        headers["X-API-Key"] = token


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_handler(
    default_target: str,
    insecure_tls: bool,
    read_only: bool,
    studio_secret: str,
) -> type[http.server.BaseHTTPRequestHandler]:
    ssl_ctx = ssl._create_unverified_context() if insecure_tls else ssl.create_default_context()
    url_opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl_ctx),
        NoRedirectHandler(),
    )
    ro_support_cache: dict[str, tuple[float, bool]] = {}
    ro_support_lock = threading.Lock()

    def target_supports_read_only_header(target_base: str) -> bool:
        """Probe `{target_base}/health` for `X-TrajectDB-Read-Only-Support: 1` (cached 60s).

        Fails closed against older or non-TrajectDB servers that ignore `X-TrajectDB-Read-Only`
        so `--read-only` Studio never silently lets write/DDL SQL through (`TRA-74`).
        """
        now = time.monotonic()
        with ro_support_lock:
            cached = ro_support_cache.get(target_base)
            if cached is not None and (now - cached[0]) < 60.0:
                return cached[1]
        supported = False
        try:
            probe = urllib.request.Request(
                f"{target_base}/health",
                headers={"Accept": "application/json"},
                method="GET",
            )
            with url_opener.open(probe, timeout=5) as resp:
                val = (resp.headers.get("X-TrajectDB-Read-Only-Support") or "").strip().lower()
                supported = val in ("1", "true", "yes")
        except urllib.error.HTTPError as he:
            if he.headers:
                val = (he.headers.get("X-TrajectDB-Read-Only-Support") or "").strip().lower()
                supported = val in ("1", "true", "yes")
        except Exception:
            supported = False
        with ro_support_lock:
            ro_support_cache[target_base] = (now, supported)
        return supported

    class StudioHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            if os.environ.get("TRAJECTDB_STUDIO_VERBOSE"):
                super().log_message(fmt, *args)

        def _send_bytes(
            self,
            status: int,
            content_type: str,
            body: bytes,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "SAMEORIGIN")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _send_json(self, status: int, obj: Any, extra_headers: dict[str, str] | None = None) -> None:
            self._send_bytes(
                status,
                "application/json; charset=utf-8",
                json.dumps(obj).encode("utf-8"),
                extra_headers=extra_headers,
            )

        def _require_auth(self) -> bool:
            supplied = (
                self.headers.get("X-Studio-Secret")
                or self.headers.get("X-TrajectDB-Studio-Secret")
                or ""
            )
            if not supplied or not hmac.compare_digest(
                supplied.encode("utf-8", errors="surrogatepass"),
                studio_secret.encode("utf-8"),
            ):
                self.close_connection = True
                self._send_json(
                    401,
                    {"error": "Unauthorized: missing or invalid X-Studio-Secret header"},
                    extra_headers={
                        "WWW-Authenticate": "Studio-Secret",
                        "Connection": "close",
                    },
                )
                return False
            return True

        def _read_body(self, max_bytes: int = 64 * 1024 * 1024) -> bytes:
            raw_len = self.headers.get("Content-Length")
            if not raw_len:
                return b""
            length = int(raw_len)
            if length < 0 or length > max_bytes:
                raise ValueError(f"Request body exceeds limit ({max_bytes} bytes)")
            return self.rfile.read(length)

        def do_OPTIONS(self) -> None:
            self.send_response(204)
            self.send_header("Allow", "GET, HEAD, POST, DELETE, OPTIONS")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_HEAD(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path.startswith("/proxy/"):
                self._proxy_request("HEAD")
                return
            self.do_GET()

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if path in ("/", "/index.html"):
                if not INDEX_HTML_PATH.exists():
                    self._send_json(500, {"error": f"Missing studio UI at {INDEX_HTML_PATH}"})
                    return
                html = INDEX_HTML_PATH.read_bytes()
                self._send_bytes(200, "text/html; charset=utf-8", html)
                return

            if path == "/studio-api/info":
                if not self._require_auth():
                    return
                self._send_json(
                    200,
                    {
                        "name": "TrajectDB Studio",
                        "version": STUDIO_VERSION,
                        "default_target": default_target,
                        "read_only": read_only,
                        "profiles_path": str(profiles_path()),
                    },
                )
                return

            if path == "/studio-api/profiles":
                if not self._require_auth():
                    return
                try:
                    with _PROFILES_LOCK:
                        loaded = load_profiles(default_target)
                        rev = profiles_revision(loaded)
                except ProfileStoreError as exc:
                    self._send_json(500, {"error": str(exc)})
                    return
                self._send_json(
                    200,
                    {
                        "profiles": sanitize_profiles_for_client(loaded),
                        "revision": rev,
                    },
                )
                return

            if path.startswith("/proxy/"):
                self._proxy_request("GET")
                return

            self._send_json(404, {"error": f"Not found: {path}"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if path == "/studio-api/profiles":
                if not self._require_auth():
                    return
                try:
                    payload = json.loads(self._read_body().decode("utf-8"))
                    if not isinstance(payload, dict):
                        raise ValueError("request body must be a JSON object")
                    profiles = payload.get("profiles")
                    if not isinstance(profiles, list) or not profiles:
                        raise ValueError("profiles must be a non-empty list")
                    expected_rev = payload.get("expectedRevision")
                    with _PROFILES_LOCK:
                        existing_profiles = load_profiles(default_target)
                        current_rev = profiles_revision(existing_profiles)
                        if expected_rev is not None and str(expected_rev) != current_rev:
                            self._send_json(
                                409,
                                {
                                    "error": (
                                        "Saved connections changed in another tab or session. "
                                        "Reloaded the latest profile list; please retry your change."
                                    ),
                                    "code": "revision_conflict",
                                    "revision": current_rev,
                                    "profiles": sanitize_profiles_for_client(existing_profiles),
                                },
                            )
                            return
                        existing_by_id = {
                            str(ep.get("id") or ""): ep
                            for ep in existing_profiles
                            if isinstance(ep, dict)
                        }
                        cleaned = []
                        for p in profiles:
                            if not isinstance(p, dict):
                                continue
                            url = validate_target_url(str(p.get("url", "")))
                            pid = str(p.get("id") or f"srv-{len(cleaned)+1}")
                            auth_type = str(p.get("authType") or "none")
                            if auth_type == "none" or p.get("clearToken"):
                                token = ""
                            elif "token" in p and str(p.get("token") or "") != "":
                                token = str(p.get("token"))
                            else:
                                # Preserve saved token ONLY when the canonical target URL is unchanged;
                                # rebinding a profile ID to a different host/port/base path clears it.
                                prev = existing_by_id.get(pid)
                                prev_same_target = False
                                if prev:
                                    try:
                                        prev_same_target = canonical_target_key(
                                            str(prev.get("url") or "")
                                        ) == canonical_target_key(url)
                                    except ValueError:
                                        prev_same_target = False
                                token = str(prev.get("token") or "") if (prev and prev_same_target) else ""
                            cleaned.append(
                                {
                                    "id": pid,
                                    "name": str(p.get("name") or url)[:80],
                                    "url": url,
                                    "database": str(p.get("database") or "default")[:80],
                                    "authType": auth_type,
                                    "token": token,
                                    "color": str(p.get("color") or "#38bdf8")[:20],
                                }
                            )
                        if not cleaned:
                            raise ValueError("profiles must contain at least one valid profile object")
                        save_profiles(cleaned)
                        new_rev = profiles_revision(cleaned)
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "count": len(cleaned),
                            "revision": new_rev,
                            "profiles": sanitize_profiles_for_client(cleaned),
                        },
                    )
                except ProfileStoreError as exc:
                    self._send_json(500, {"error": str(exc)})
                except Exception as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            if path == "/studio-api/ping":
                if not self._require_auth():
                    return
                try:
                    payload = json.loads(self._read_body().decode("utf-8"))
                    raw_target = str(payload.get("url") or default_target)
                    profile_id = str(payload.get("profileId") or "") or None
                    resolved = resolve_allowed_target(raw_target, default_target, profile_id)
                except ProfileStoreError as exc:
                    self._send_json(500, {"error": str(exc)})
                    return
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
                except Exception as exc:
                    self._send_json(400, {"error": str(exc)})
                    return

                if resolved is None:
                    self._send_json(
                        403,
                        {
                            "error": (
                                "Target URL is not allowed; only --target or a saved connection "
                                "profile URL may be reached."
                            )
                        },
                    )
                    return

                target, matched_profile = resolved
                auth_type = str(payload.get("authType") or "none").lower()
                token = str(payload.get("token") or "")
                hdrs: dict[str, str] = {"Accept": "application/json"}
                if auth_type == "bearer" and token:
                    hdrs["Authorization"] = f"Bearer {token}"
                elif auth_type == "apikey" and token:
                    hdrs["X-API-Key"] = token
                else:
                    attach_profile_auth_headers(hdrs, matched_profile)

                try:
                    t0 = time.perf_counter()
                    req = urllib.request.Request(f"{target}/health", headers=hdrs, method="GET")
                    with url_opener.open(req, timeout=8) as resp:
                        raw = resp.read().decode("utf-8", errors="replace")
                        dt_ms = (time.perf_counter() - t0) * 1000.0
                        self._send_json(
                            200,
                            {
                                "ok": 200 <= resp.status < 300,
                                "status": resp.status,
                                "latency_ms": round(dt_ms, 2),
                                "body": raw[:512],
                            },
                        )
                except urllib.error.HTTPError as he:
                    self._send_json(
                        200,
                        {
                            "ok": False,
                            "status": he.code,
                            "error": he.read().decode("utf-8", errors="replace")[:512],
                        },
                    )
                except Exception as exc:
                    self._send_json(200, {"ok": False, "status": 0, "error": str(exc)})
                return

            if path.startswith("/proxy/"):
                self._proxy_request("POST")
                return

            self._send_json(404, {"error": f"Not found: {path}"})

        def do_DELETE(self) -> None:
            if urllib.parse.urlsplit(self.path).path.startswith("/proxy/"):
                self._proxy_request("DELETE")
                return
            self._send_json(404, {"error": "Not found"})

        def _proxy_request(self, method: str) -> None:
            if not self._require_auth():
                return

            raw_target = self.headers.get("X-TrajectDB-Target") or default_target
            profile_id = self.headers.get("X-TrajectDB-Profile-Id") or None
            try:
                resolved = resolve_allowed_target(raw_target, default_target, profile_id)
            except ProfileStoreError as exc:
                self.close_connection = True
                self._send_json(500, {"error": str(exc)}, extra_headers={"Connection": "close"})
                return
            except ValueError as exc:
                self.close_connection = True
                self._send_json(400, {"error": str(exc)}, extra_headers={"Connection": "close"})
                return

            if resolved is None:
                self.close_connection = True
                self._send_json(
                    403,
                    {
                        "error": (
                            "Target URL is not allowed; only --target or a saved connection "
                            "profile URL may be proxied."
                        )
                    },
                    extra_headers={"Connection": "close"},
                )
                return

            target_base, matched_profile = resolved

            parsed = urllib.parse.urlsplit(self.path)
            upstream_path = parsed.path[len("/proxy"):] or "/"
            if not upstream_path.startswith("/"):
                upstream_path = "/" + upstream_path
            norm_path = canonicalize_proxy_path(upstream_path)
            if norm_path is None:
                self.close_connection = True
                self._send_json(400, {"error": "Invalid proxy path"}, extra_headers={"Connection": "close"})
                return

            if read_only:
                allowed = (
                    (method in ("GET", "HEAD") and norm_path in READ_ONLY_ALLOWED_GET_PATHS)
                    or (method == "POST" and norm_path in READ_ONLY_ALLOWED_POST_PATHS)
                )
                if not allowed:
                    self.close_connection = True
                    self._send_json(
                        403,
                        {
                            "error": (
                                "Studio is running in --read-only mode; only allowlisted "
                                "read-only routes are permitted."
                            )
                        },
                        extra_headers={"Connection": "close"},
                    )
                    return

            upstream_url = f"{target_base}{upstream_path}"
            if parsed.query:
                upstream_url += f"?{parsed.query}"

            try:
                body = self._read_body() if method in ("POST", "PUT", "DELETE") else None
            except ValueError as exc:
                self._send_json(413, {"error": str(exc)})
                return

            # Forward ONLY an explicit allowlist of safe headers (never Cookie, X-Studio-Secret, etc.)
            fwd_headers: dict[str, str] = {}
            for k, v in self.headers.items():
                kl = k.lower()
                if kl in ALLOWED_FORWARD_HEADERS or any(kl.startswith(p) for p in ALLOWED_FORWARD_PREFIXES):
                    fwd_headers[k] = v

            # Stamp authoritative server-side read-only header in --read-only mode (TRA-74):
            # Verify target server advertises server-side enforcement before forwarding SQL routes
            # so older servers that ignore unknown headers fail closed with HTTP 403.
            if read_only:
                is_sql_proxy_route = norm_path in (
                    "/",
                    "/api/v1/query",
                    "/api/v1/export/parquet",
                    "/api/v1/flight/query",
                ) and (method == "POST" or bool(parsed.query))
                if is_sql_proxy_route and not target_supports_read_only_header(target_base):
                    self.close_connection = True
                    self._send_json(
                        403,
                        {
                            "error": (
                                "Target server does not advertise X-TrajectDB-Read-Only-Support: 1; "
                                "refusing SQL request in --read-only mode (upgrade TrajectDB server)."
                            )
                        },
                        extra_headers={"Connection": "close"},
                    )
                    return
                fwd_headers["X-TrajectDB-Read-Only"] = "1"

            # Inject saved profile credentials server-side when not explicitly supplied by caller
            attach_profile_auth_headers(fwd_headers, matched_profile)

            req = urllib.request.Request(upstream_url, data=body, headers=fwd_headers, method=method)
            try:
                with url_opener.open(req, timeout=120) as resp:
                    resp_body = resp.read()
                    ct = resp.headers.get("Content-Type", "application/octet-stream")
                    extra: dict[str, str] = {}
                    cd = resp.headers.get("Content-Disposition")
                    if cd:
                        extra["Content-Disposition"] = cd
                    self._send_bytes(resp.status, ct, resp_body, extra)
            except urllib.error.HTTPError as he:
                err_body = he.read()
                ct = (
                    he.headers.get("Content-Type", "application/json; charset=utf-8")
                    if he.headers
                    else "application/json; charset=utf-8"
                )
                self._send_bytes(he.code, ct, err_body)
            except Exception as exc:
                self._send_json(
                    502,
                    {
                        "error": f"Unable to reach TrajectDB at {target_base}: {exc}",
                        "target": target_base,
                    },
                )

    return StudioHandler


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="trajectdb-studio",
        description="TrajectDB Studio — Standalone pgAdmin-style browser IDE for TrajectDB",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("TRAJECTDB_STUDIO_HOST", "127.0.0.1"),
        help="Bind host (default: 127.0.0.1; non-loopback requires --secret / TRAJECTDB_STUDIO_SECRET)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("TRAJECTDB_STUDIO_PORT", "5050")),
        help="Bind port (default: 5050)",
    )
    parser.add_argument(
        "--target",
        default=os.environ.get("TRAJECTDB_URL", "http://127.0.0.1:4318"),
        help="Default TrajectDB HTTP URL (default: http://127.0.0.1:4318)",
    )
    parser.add_argument(
        "--secret",
        default=os.environ.get("TRAJECTDB_STUDIO_SECRET", ""),
        help="Shared Studio API secret (env: TRAJECTDB_STUDIO_SECRET). Auto-generated on loopback if omitted; required on non-loopback binds.",
    )
    parser.add_argument("--open", action="store_true", help="Open TrajectDB Studio automatically in your default browser")
    parser.add_argument("--insecure", action="store_true", help="Allow self-signed TLS certificates on target TrajectDB servers")
    parser.add_argument(
        "--read-only",
        action="store_true",
        help="Enforce default-deny proxy route allowlist and stamp X-TrajectDB-Read-Only: 1 for server-side read-only SQL enforcement (fails closed against older servers)",
    )
    parser.add_argument("--version", action="version", version=f"trajectdb-studio {STUDIO_VERSION}")
    args = parser.parse_args()

    explicit_secret = (args.secret or "").strip()
    if not is_loopback_host(args.host) and not explicit_secret:
        print(
            f"ERROR: Refusing to bind TrajectDB Studio to non-loopback host '{args.host}' without "
            "an explicit --secret or TRAJECTDB_STUDIO_SECRET.",
            file=sys.stderr,
        )
        sys.exit(2)

    studio_secret = explicit_secret or secrets.token_urlsafe(32)
    default_target = validate_target_url(args.target)
    handler = make_handler(default_target, args.insecure, args.read_only, studio_secret)
    httpd = ThreadingHTTPServer((args.host, args.port), handler)

    browse_host = "127.0.0.1" if args.host in ("0.0.0.0", "::") else args.host
    url = f"http://{browse_host}:{args.port}"
    print(f"TrajectDB Studio v{STUDIO_VERSION}")
    print(f"  Browser UI:     {url}")
    if explicit_secret:
        print("  Studio Secret:  (configured via --secret / TRAJECTDB_STUDIO_SECRET)")
    else:
        print(f"  Studio Secret:  {studio_secret}")
    print(f"  Default Target: {default_target}")
    print(f"  Profiles File:  {profiles_path()}")
    if args.read_only:
        print("  Mode:           READ-ONLY (allowlist + server-side X-TrajectDB-Read-Only: 1)")
    print("  Press Ctrl+C to stop.")
    sys.stdout.flush()

    if args.open:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down TrajectDB Studio...")
        httpd.shutdown()


if __name__ == "__main__":
    main()
