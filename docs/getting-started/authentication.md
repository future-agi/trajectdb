# Authentication and TLS

A fresh local database without keys or identity configuration grants anonymous superuser access. Restrict it to a disposable development environment on loopback. The [HTTP origin policy](https://github.com/future-agi/trajectdb/blob/main/src/server/http.rs) checks browser origins and allows explicit exceptions. It does not issue wildcard CORS permission on this development build. CORS does not authenticate a client.

## Keys and roles {#roles}

Store one `role:key` pair per line in a private file and pass its path through `--api-keys-file`. Blank lines and lines beginning with `#` are skipped. The server appends comma- or newline-delimited entries from `TRAJECTDB_API_KEYS`. The singular `TRAJECTDB_API_KEY` is a client setting.

| Name in the [role mapper](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) | Access on a writer |
| --- | --- |
| `reader`, `analyst`, `readonly`, `viewer`, `auditor`, prefix `ro_` or `read_`, suffix `_readonly` | Read only |
| `admin`, `superuser`, `root` or first unnamed key | Administrative |
| Other names or later unnamed keys | Write access |

Use explicit names. A descriptive name such as `dashboard` permits writes. Use `ro_dashboard` for a reporting client. Previously configured directories can retain an authentication requirement after keys are removed.

## Local CA and server certificate {#local-ca}

Run these blocks in order in the same Bash session with OpenSSL, curl and `trajectdb` in PATH. Use a fresh directory. Keep the private files out of source control. The certificates are for this local exercise only.

<!-- test -->
```bash
umask 077
mkdir local-tls && cd local-tls
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=local-test-ca \
  -addext 'basicConstraints=critical,CA:TRUE' -keyout ca.key -out ca.pem
openssl req -newkey rsa:2048 -nodes -subj /CN=localhost -keyout server.key -out server.csr
printf '%s\n' 'subjectAltName=IP:127.0.0.1,DNS:localhost' 'extendedKeyUsage=serverAuth' > server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -days 1 -extfile server.ext -out server.pem
printf 'ro_dashboard:%s\n' "$(openssl rand -hex 32)" > keys
sed 's/^ro_dashboard:/Authorization: Bearer /' keys > headers
```

## Bind guard and listener {#listener}

`serve` checks the public protocol binds and requires both TLS and authentication for non-loopback use unless explicitly overridden. Keep probes and monitoring private. For remote traffic use a certificate containing the actual service name and a trusted CA. See the [security model](../operations/security-model.md).

<!-- test -->
```bash
trajectdb serve --data ./demo --bind 127.0.0.1:17843 \
  --tls-cert server.pem --tls-key server.key --api-keys-file keys \
  --drain-secs 0 > server.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
url=https://127.0.0.1:17843
curl --retry 10 --retry-connrefused --retry-delay 1 -fsS --cacert ca.pem "$url/healthz"
kill -0 "$pid"
```

## Check both responses {#verify}

A successful health check is insufficient. The query below must return HTTP 401 without a key and HTTP 200 with the reader key.

<!-- test -->
```bash
query_status() {
  curl -sS --cacert ca.pem -o response.json -w '%{http_code}' "$@" \
    -H 'Content-Type: application/json' -d '{"sql":"SELECT 42"}' "$url/api/v1/query"
}
test "$(query_status)" = 401
test "$(query_status -H @headers)" = 200
grep -q 42 response.json
kill "$pid"
wait "$pid"
trap - EXIT
cd ..
```

## Credentials by protocol {#credentials}

| Interface | Credential |
| --- | --- |
| REST, OTLP over HTTP and MCP | Bearer header over HTTPS |
| ClickHouse native | Password field over TLS |
| PostgreSQL wire | Matching user and password over verified TLS |
| gRPC | Authorization metadata over TLS |

Check [client setup](connect.md) before enabling additional listeners.

## Limits

Key names select broad permissions. Apply table and tenant policies separately. Protect both the keys and the generated header file.

Shards refuse a repeated role name in `--api-keys-file` / `TRAJECTDB_API_KEYS`, and roles created from CLI keys start with access to all tables (`*`). Access to unneeded tables can be revoked with `REVOKE SELECT ON * FROM <role>` (or `REVOKE ALL ON * FROM <role>`) followed by explicit `GRANT` statements; see [Enterprise security](../operations/enterprise-security.md).

On a cluster coordinator, the optional third metadata field (`role:key:project_id=<tenant>`) or JSON `tenant_scopes` belongs only in the coordinator's key configuration: shards split each line at the first `:` (so sharing a three-field line with a shard returns `401`), and in `TRAJECTDB_API_KEYS` multiple metadata parts must be separated with `;` (`role:key:project_id=tenant_a;org_id=org_1`) because `,` starts a new key entry. Coordinator tenant scopes apply only to keyed span, OTLP, score, and annotation writes (plus explicit branch tenant fields on span and OTLP ingest) and have no effect on admin keys; they do not restrict SQL reads, `/api/v1/branches/*` requests, `/api/v1/edge/sync`, forwarded SQL inserts, `UPDATE`, or `DELETE`. Only row-level security policies on the shards isolate tenants: configure plain `role:key` entries on every shard under the same role name (one role per tenant) and add a `CREATE POLICY` for each table the role may read. A shard started without API keys treats every caller as an administrator. The coordinator prints a `[SECURITY WARNING]` to stderr at startup whenever any configured API key sets a tenant scope.

## Not supported

A client environment variable alone does not enable server authentication. A browser client cannot enforce server-side read-only access.
