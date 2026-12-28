# TrajectDB Python SDK

The [Python HTTP client](https://github.com/future-agi/trajectdb/blob/main/sdk/python/trajectdb.py)
uses the Python standard library. Use [Python 3.9 or later](https://github.com/future-agi/trajectdb/blob/main/sdk/python/pyproject.toml).
In a virtual environment, install it from the root of a checkout of this repository.

<!-- illustrative -->
```bash
python3 -m pip install ./sdk/python
```

The package has two modes. HTTP mode connects to a running server and needs
nothing else. Embedded mode opens a database file in your process and needs the
native library. Each mode has its own install check.

## Check the HTTP install

Set `TRAJECTDB_URL` to your server and `TRAJECTDB_API_KEY` to a key for the
`ingestor` role, because the check writes one span and reads it back. Use HTTPS
outside an isolated local demo. The SDK sends the key as a bearer token.

<!-- test -->
```python
import os
from trajectdb import TrajectClient, new_span_id, new_trace_id

trace_id = new_trace_id()
with TrajectClient(os.environ["TRAJECTDB_URL"], api_key=os.environ["TRAJECTDB_API_KEY"]) as client:
    client.ingest_span({"trace_id": trace_id, "span_id": new_span_id(), "name": "http_install_check"})
    result = client.query(f"SELECT name FROM spans WHERE trace_id = '{trace_id}'")
    print(result["rows"][0]["name"])
```

It prints `http_install_check`. A read key is enough for `query` with SELECT.

| Method | Endpoint | Required access |
| --- | --- | --- |
| `query` with SELECT | POST /api/v1/query | Read on referenced tables |
| `ingest_span` | POST /api/v1/spans | Write on spans |
| `ingest_spans` | POST /api/v1/spans/batch | Write on spans |

**Span context manager.** `client.span(...)` copies `input_messages` when the
`with` block starts (in both sync and batch modes), so messages appended to the
caller's list inside or after the block are not recorded on that span. Store the
model answer in `sp["output_text"]`, and assign `sp["input_messages"] = ...`
inside the block to replace the prompt. A generator decorated with `trace_agent`
or `trace_tool` sends its span when it ends or is closed; one that never starts
sends none.

**Training datasets.** The package also installs the
[`trajectdb_dlpack`](https://github.com/future-agi/trajectdb/blob/main/sdk/python/trajectdb_dlpack.py)
module. It provides `TrajectDbRlvrIterableDataset` for PyTorch,
`TrajectDbGrainSource` for JAX Grain and `TrajectDbRayDatasource` for Ray Data.
Importing it needs no third-party package. Without PyTorch,
`TrajectDbRlvrIterableDataset` uses a plain Python base class. Install the
`torch` extra (`python3 -m pip install './sdk/python[torch]'`) to pass it to a
PyTorch `DataLoader`. With `ring_scope="global"` or `shard_by_rank=True`, ranks
can end after different numbers of batches; use PyTorch DDP's `join()` context
manager. For `TorchTrajectoryDataset`, list `TorchTrajectoryDataset` first when
combining it with PyTorch's `IterableDataset` in multiple inheritance
(`class X(TorchTrajectoryDataset, IterableDataset):`), since the reverse order
raises `TypeError` at class definition time. `TorchTrajectoryDataset` itself
shards rows across `DataLoader` workers; if you set `sql` in `worker_init_fn`,
subclass it (`class MySpans(TorchTrajectoryDataset): pass`).

<!-- illustrative -->
```python
from trajectdb_dlpack import (
    TrajectDbGrainSource,
    TrajectDbRayDatasource,
    TrajectDbRlvrIterableDataset,
)
```

## Check the embedded install

Embedded mode requires a native library that this package does not contain.
Build it from the root of the checkout you installed the package from, and set
its absolute path. The commands use Cargo's default target directory.

<!-- illustrative -->
```bash
cargo build --locked --release --lib
case "$(uname -s)" in
  Linux) export TRAJECTDB_LIB_PATH="$PWD/target/release/libtrajectdb.so" ;;
  Darwin) export TRAJECTDB_LIB_PATH="$PWD/target/release/libtrajectdb.dylib" ;;
esac
```

Then write one span to a database file, close the file and read the span back.

<!-- test -->
```python
import trajectdb

with trajectdb.open("./python-demo.tdb") as db:
    db.ingest_spans([{"trace_id": trajectdb.new_trace_id(), "name": "embedded_install_check"}])

with trajectdb.open("./python-demo.tdb") as db:
    print(db.query("SELECT name FROM spans")["rows"][0]["name"])
```

It prints `embedded_install_check`. The context manager closes the database and
saves the single-file bundle. See
[embedded mode](https://github.com/future-agi/trajectdb/blob/main/docs/getting-started/embedded.md)
for storage paths, locking and recovery.
