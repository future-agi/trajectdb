# TrajectDB TypeScript SDK

Use the ESM build with [Node.js 20 or later](https://github.com/future-agi/trajectdb/blob/main/sdk/typescript/package.json).
Install the package from a checkout of this repository. Run this from your
project directory, with `TRAJECTDB_CHECKOUT` set to the checkout path. The
checkout includes the compiled `dist/` build.

<!-- illustrative -->
```bash
npm install "${TRAJECTDB_CHECKOUT:?set the path to your trajectdb checkout}/sdk/typescript"
```

Set `TRAJECTDB_URL` and `TRAJECTDB_API_KEY` to the server URL and a read key.
The SDK sends a bearer token. Use HTTPS outside an isolated local demo.
Run this as an ES module, such as `node query.mjs`.

<!-- test -->
```javascript
import { TrajectClient } from "@future-agi/trajectdb";

const client = new TrajectClient({
  baseUrl: process.env.TRAJECTDB_URL,
  apiKey: process.env.TRAJECTDB_API_KEY,
});
try {
  const result = await client.query("SELECT count(*) AS n FROM spans");
  console.log(result.rows[0].n);
} finally {
  client.close();
}
```

Rows are objects keyed by column label. When a label repeats, for example
`SELECT a.id, b.id` from a join, every row is an array of values in column order.
Call `client.query<unknown[]>(sql)` for such queries, or give the columns distinct aliases.

| Method | Endpoint | Required access |
| --- | --- | --- |
| `query` with SELECT | POST /api/v1/query | Read on referenced tables |
| `ingestSpan` | POST /api/v1/spans | Write on spans |
| `ingestSpans` | POST /api/v1/spans/batch | Write on spans |

When `batchExport: true` is enabled, prefer `await client.closeAsync()` before exiting so queued spans flush cleanly before HTTP agents are destroyed.

**Embedded mode** uses the local `trajectdb` CLI. Put it on PATH or set
`TRAJECTDB_BIN` to its absolute path before calling `openEmbedded`. Call
`close()` to save a `.tdb` bundle. For browser persistence, use the separate
[WebAssembly SDK](https://future-agi.github.io/trajectdb/playground/).
