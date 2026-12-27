"""Render the standalone router and the tools/list response in the API guide.

Run through check_interface_docs.py --write so the manifest comes from a
locally started binary. The router is imperative. Explicit exceptions below
describe handler-level permissions not available from the path or schema.
"""
import difflib
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
ROUTER = (ROOT / "src/server/routes.rs").read_text()


def section(start, end):
    return ROUTER.split(start, 1)[1].split(end, 1)[0]


def dynamic_routes():
    """Translate literal segment checks. Nested dispatchers have their own syntax."""
    dispatch = section("fn handle_dynamic_routes(", "const MAX_HTTP_BLOB_DECODED_BYTES")
    for condition in re.findall(r"^    if (.*?)\{", dispatch, re.M | re.S):
        method = re.search(r'req.method == "(\w+)"', condition)
        if not method:  # Iceberg dispatchers are covered below.
            continue
        prefix = re.search(r'req.path.starts_with\("([^"]+)"\)', condition)
        if prefix:
            yield method[1], prefix[1] + "{name}"
            continue
        length = int(re.search(r"segs.len\(\) == (\d+)", condition)[1])
        parts = ["{id}"] * length
        for idx, value in re.findall(r'segs\[(\d+)\] == "([^"]+)"', condition):
            parts[int(idx)] = value
        path = "/" + "/".join(parts)
        if path == "/api/v1/traces/{id}/{id}":
            for suffix in re.findall(r'^            "(\w+)" =>', dispatch, re.M):
                yield method[1], "/api/v1/traces/{id}/" + suffix
        else:
            yield method[1], path.replace("/replay/{id}/{id}", "/replay/{id}/{step}")
    iceberg = section("fn handle_iceberg_rest_dynamic(", "const MAX_EDGE_SYNC_SPANS")
    iceberg_prefixes = ["/v1/namespaces/{namespace}"]
    if 'segs[1] == "trajectdb"' in dispatch:
        iceberg_prefixes.append("/v1/trajectdb/namespaces/{namespace}")
    for method, count in re.findall(r'\("(\w+)", (\d+)\)', iceberg):
        suffix = {2: "", 3: "/tables", 4: "/tables/{table}"}[int(count)]
        for prefix in iceberg_prefixes:
            yield method, prefix + suffix
    refs = "/api/v1/iceberg/v1/namespaces/{namespace}/tables/{table}/refs"
    yield "POST", refs
    yield "DELETE", refs
    yield "DELETE", refs + "/{name}"


# The read and write lists are compiled separately because some verbs share paths.
READ_PATHS = set(re.findall(r'"(/[^"]+)"', section("let is_sql_or_parquet =", "let is_ingest_write =")))
WRITE_PATHS = set(re.findall(r'"(/[^"]+)"', section("let is_ingest_write =", "if !principal.can_write")))
SUPERUSER = (
    "/api/v1/streaming/sources", "/api/v1/streaming/cdc-sinks",
    "/api/v1/cluster/geo/", "/api/v1/robotics/flight-recorder/policy",
)


def privilege(method, path):
    if path == "/mcp":
        return "Per tool"
    if path == "/":
        return "Open UI" if method == "GET" else "SQL grants"
    if path == "/?query=…":
        return "SQL grants"
    if not path.startswith(("/api/", "/v1/")):
        return "Open"
    if (
        path.startswith(("/api/v1/admin/", "/api/v1/audit/"))
        or path in (
            "/api/v1/internal/shard/export",
            "/api/v1/internal/shard/export_scores",
            "/api/v1/internal/shard/import",
            "/api/v1/internal/shard/rebalance_inventory",
            "/api/v1/internal/shard/prune_traces",
            "/api/v1/replication/wal",
            "/api/v1/stream",
        )
    ):  # Whole-store endpoints unfiltered by row-level security.
        return "Superuser, or Admin without row-level security policies"
    if path.startswith(SUPERUSER):
        return "Superuser"
    if path.startswith("/api/v1/security/"):
        return "Read" if path in READ_PATHS else "Superuser"
    if path.startswith("/api/v1/lake/external-tables") and method != "GET":
        return "Superuser"
    if path == "/api/v1/lake/query":
        return "Read registered tables, Superuser for URIs"
    if path == "/api/v1/query":
        return "SQL grants"
    if path == "/v1/config":
        return "Read"
    if path.startswith(("/v1/namespaces", "/v1/trajectdb/namespaces", "/api/v1/iceberg/v1/namespaces/")):
        return "Read" if method in ("GET", "HEAD") else "Write"
    if method == "DELETE":
        return "Write" if path.startswith(("/api/v1/traces/", "/api/v1/streaming/rollups/")) else "Admin"
    if path in ("/api/v1/branches/{id}/spans", "/api/v1/branches/{id}/traces/{id}"):
        return "Write" if method == "POST" else "Read"
    if method == "POST":
        if path in WRITE_PATHS or path.startswith(("/api/v1/media/tracks/", "/api/v1/dictionaries/")):
            return "Write"
        if path in ("/api/v1/alerts", "/api/v1/alerts/drop"):
            return "Admin"
    if path == "/api/v1/media/tracks":  # Negated prefix in the media GET rule.
        return "Admin"
    if path in READ_PATHS or path.startswith(("/api/v1/blobs/", "/api/v1/media/image/",
                                              "/api/v1/media/{id}", "/api/v1/streaming/rollups/")):
        return "Read"
    return "Admin"


def guard_routes():
    """Routes answered before dispatch, so Multi-Raft log apply never reaches them."""
    guard = section("fn handle_authenticated_request_with_replica_guard(", "fn handle_request_with_principal(")
    if 'req.method == "POST"' in guard and "route_fence::ROUTE_FENCE_PATH" in guard:
        fence = (ROOT / "src/server/route_fence.rs").read_text()
        yield "POST", re.search(r'pub const ROUTE_FENCE_PATH: &str = "([^"]+)";', fence)[1]


def routes():
    dispatch = section("fn dispatch_http_route(", "fn handle_dynamic_routes(")
    literal = re.findall(r'\("([A-Z]+)", "(/[^"]*)"\)', dispatch)
    endpoints = (set(literal) | set(dynamic_routes()) | set(guard_routes())
                 | {("POST", "/"), ("GET", "/?query=…"), ("POST", "/mcp")})
    rows = ["| Method | Path | Required access |", "| --- | --- | --- |"]
    for method, path in sorted(endpoints, key=lambda x: (x[1], x[0])):
        rows.append(f"| `{method}` | `{path}` | {privilege(method, path)} |")
    return "\n".join(rows)


# tools/list describes input schemas but does not publish permissions. Classify
# every tool explicitly so an unclassified addition breaks the documentation test.
TOOLS = dict.fromkeys("""
trajectdb_autocomplete trajectdb_mcp_tool_analytics discover_causal_forks
scan_merkle_pii search_merkle_bm25 simulate_kv_routing analyze_drift detect_changepoints
rehydrate_trajectory analyze_compaction mine_scenarios prove_trace get_attestation_public_key
slice_video query_spatial_4d training_stream_stats
""".split(), ("Read", "Read"))
TOOLS.update({
    "trajectdb_query_sql": ("Read/write", "SQL grants for the statement"),
    "trajectdb_recall_memory": ("Read", "Admin"),
    "trajectdb_mine_rl": ("Read", "Admin"),
    "trajectdb_store_memory": ("Write", "Write"),
    "prove_erasure": ("Read", "Superuser"),
    "manage_branch": ("Read/write", "Read list/diff/spans, Write create/write_spans/merge, Admin drop"),
    "manage_continuous_alert": ("Read/write", "Read list/history, Admin create/drop, Superuser for global changes"),
    "update_training_priorities": ("Write", "Write"),
    "verify_compliance": ("Read", "Superuser"),
    "manage_rollup_view": ("Read/write", "Read list/query, Write create/drop"),
    "query_external_lake": ("Read", "Read registered tables, Superuser for URIs"),
    "manage_geo_residency": ("Read/write", "Superuser"),
    "list_streaming_pipelines": ("Read", "Superuser"),
})


def tools(manifest, *, full=False):
    names = [item["name"] for item in manifest]
    source = re.findall(r'make_tool\(\s*"(\w+)"', section("fn mcp_tools_manifest_json(", "fn mcp_initialize_result_json("))
    if names != source:
        raise ValueError(f"binary manifest disagrees with source: {names} != {source}")
    if set(names) != TOOLS.keys():
        raise ValueError(f"review MCP privileges for {set(names) ^ TOOLS.keys()}")
    title = "Arguments" if full else "Required arguments"
    rows = [f"| Tool | Effect | Required access | {title} |", "| --- | --- | --- | --- |"]
    for item in manifest:
        name = item["name"]
        effect, access = TOOLS[name]
        schema = item["inputSchema"]
        required = schema["required"]
        if full:
            params = ", ".join(
                f"`{key}*`" if key in required else f"`{key}`"
                for key in schema["properties"]
            ) or "—"
        else:
            params = ", ".join(f"`{key}`" for key in required) or "—"
        rows.append(f"| `{name}` | {effect} | {access} | {params} |")
    return "\n".join(rows)


def generate(manifest, write):
    update(ROOT / "docs/interfaces/http-rest-api.md",
           {"routes": routes(), "tools": tools(manifest)}, write)
    update(ROOT / "docs/reference/mcp.md", {"tools": tools(manifest, full=True)}, write)


def update(path, tables, write):
    original = doc = path.read_text()
    for marker, table in tables.items():
        first, last = f"<!-- {marker}:start -->", f"<!-- {marker}:end -->"
        if doc.count(first) != 1 or doc.count(last) != 1:
            raise ValueError(f"missing or repeated {marker} markers")
        doc = doc.split(first)[0] + first + "\n\n" + table + "\n\n" + last + doc.split(last)[1]
        print(f"{path.name} {marker}: {len(table.splitlines()) - 2} entries")
    if write:
        path.write_text(doc)
    elif doc != original:
        print("".join(difflib.unified_diff(original.splitlines(True), doc.splitlines(True))))
        raise SystemExit("Regenerate the interface docs with --write")
