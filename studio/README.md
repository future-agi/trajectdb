# TrajectDB Studio

Browse a TrajectDB server, run SQL and inspect results in your browser. Studio uses a local [Python proxy](server.py) and a [browser UI](index.html).

> **Keep Studio on loopback.** It is a single-user tool. The Studio secret grants access to saved connections. Keep the terminal output private. Never expose Studio directly to a network. Remote access requires an authenticating TLS proxy. Use a database key with no write grant for browsing.

## Start from a checkout

Use a trusted checkout pinned to a reviewed release tag or commit. With [Python 3.9 or newer](install.sh) and a [running TrajectDB server](../docs/getting-started/quickstart.md), run this from the repository root.

```bash
python3 studio/server.py --target http://127.0.0.1:4318 --open
```

If the browser does not open, open the terminal's **Browser UI** URL and enter the printed **Studio Secret** when prompted. The [default Studio port](server.py) is `5050`. The [database HTTP port](../src/bin/trajectdb.rs) is `4318`. Stop Studio with Ctrl+C before using an alternative launcher.

To install and launch from the local checkout, run the following command.

```bash
TRAJECTDB_URL=http://127.0.0.1:4318 ./studio/install.sh --launch
```

For later launches, use `"$HOME/.local/bin/trajectdb-studio" --target http://127.0.0.1:4318 --open` or add `$HOME/.local/bin` to your `PATH`.

## Docker

The [container](Dockerfile) requires a Studio secret. Keep logs and the named volume private. The volume preserves profiles after exit. On Linux, the host gateway needs a reachable database interface. For a database bound only to host loopback, use the direct Python launcher above. Studio does not print a configured secret, so the example prints it once. Enter it when the browser prompts.

```bash
STUDIO_SECRET="$(openssl rand -hex 32)"
printf 'Studio secret: %s\n' "$STUDIO_SECRET"
docker build -t trajectdb-studio ./studio
docker run --rm -p 127.0.0.1:5050:5050 \
  --add-host=host.docker.internal:host-gateway \
  -v trajectdb-studio-home:/home/studio \
  -e TRAJECTDB_STUDIO_HOME=/home/studio/.trajectdb-studio \
  -e TRAJECTDB_URL=http://host.docker.internal:4318 \
  -e TRAJECTDB_STUDIO_SECRET="$STUDIO_SECRET" \
  trajectdb-studio
```

## Use the workbench

- **Servers** stores connection profiles. **Test Connection** only checks `/health`. Run a query to check database access. Bearer tokens are pasted and require manual renewal.
- **Read-only mode** helps prevent accidental writes across every profile in the process. Confirm `--read-only` in the terminal. The UI still shows write controls. Enforce read access with a [database role](../docs/guides/studio-troubleshooting.md#use-a-read-only-database-key).
- **Object Explorer** shows a flat list. The database selector does not filter it. **Preview 100 rows**, **Inspect parts** and **Insert SELECT** use unqualified names. Check the database before running generated SQL.
- **SQL Workbench** sends one selection or the entire tab with Cmd/Ctrl+Enter. Run one statement at a time. Add a `LIMIT`. **Format** can alter string literals and comments.
- **Results** can be inspected in the grid, as JSON or as a bar chart over the first [40 rows](index.html). Download CSV or JSON, or copy up to [500 rows](index.html) as Markdown. Parquet reruns the editor SQL without the database selector.
- **Imports** load small CSV, NDJSON or JSON files. Each [250-row batch](index.html) commits independently. There is no rollback across batches. CSV accepts quoted newlines and doubled quotes and rejects rows whose column count differs from the header. Use String columns for zero-padded codes. JSON arrays and NDJSON batch consecutive rows with the same key set into SQL `INSERT ... VALUES` statements (preserving row order and omitting absent keys so column defaults apply), preserving nested arrays, tuples and maps as typed SQL literals. Inspect the original destination before retrying a partial import.

Profiles contain **unencrypted** tokens in `~/.trajectdb-studio/connections.json` unless you change `TRAJECTDB_STUDIO_HOME`. Browser storage retains raw SQL. Uninstalling leaves both in place. See the [Studio guide](../docs/guides/trajectdb-studio.md) and [limits, troubleshooting and deletion steps](../docs/guides/studio-troubleshooting.md).

## Local regression tests

Run Python unit tests with `python3 -m unittest discover -s studio -p 'test_*.py'`. Browser and JavaScript regression suites live in [tests_js/](tests_js/) and run with Node 22+ from the repository root after building the database, for example `node studio/tests_js/test_studio_json_bigint.mjs` or `node studio/tests_js/test_studio_csv_import.mjs`. Browser tests drive a local Chrome/Chromium binary over Chrome DevTools Protocol via [cdp.mjs](tests_js/cdp.mjs) and require Python 3; set `TRAJECTDB_BIN` to override the default `target/debug/trajectdb` and `CHROME_BIN` to use a specific Chrome executable. Tests use temporary data directories, a local Studio proxy, and loopback upstreams.
