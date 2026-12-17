# Embedded mode

Use one writer per database. A native handle can run queries in a process
without opening network ports. Python calls the C API with `ctypes`. The
TypeScript wrapper starts the local CLI for each operation.

## Choose a storage path

| Path | Lifetime | What to watch for |
| --- | --- | --- |
| Directory | Files live at that path | A writable native engine holds a directory lock. Close it before opening another writer. |
| File ending in `.tdb` | A working directory is packed on save or close | The [bundle limit](https://github.com/future-agi/trajectdb/blob/main/include/trajectdb.h) is 16 GiB uncompressed, including entry metadata and paths. |
| `:memory:` | Temporary working files are removed on close | This mode uses disk and provides no persistent copy. |

The [native API](https://github.com/future-agi/trajectdb/blob/main/src/ffi.rs)
holds a lock on a `.tdb` bundle while it is open. The
[Node wrapper](https://github.com/future-agi/trajectdb/blob/main/sdk/typescript/trajectdb.ts)
stages a separate directory. With a matching Unix CLI and SDK, the wrapper
holds the bundle lock until close. Older clients may lack this coordination.
Never open a second writer. After a failed close, preserve
the reported working directory for recovery.

A native open extracts into a private directory before publishing a complete
working copy. If extraction stops early, the next open uses the original
bundle. If a native writer exits without closing, the next open by a native
or matching Node client replays that working copy and repacks the bundle.

An older client may have left a partial extraction or unsaved writes in a
directory such as `.agent.tdb.work.123.0`. If opening reports an unverified
workspace or multiple workspaces, stop all clients and preserve both the
bundle and each listed directory. Move those directories out of the bundle's
folder for separate inspection before reopening the bundle. Compare any
recovered rows with the saved version before choosing which data to keep.
The [recovery rules](sdks-and-ingestion.md#embedded-mode) list each
directory name that an open checks.

The persistent native API uses the [native configuration](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs)
of `SyncMode::EveryN(64)` for the span WAL. Acknowledged writes since the
last sync can be lost after a crash. The counter is in
[WAL entries](https://github.com/future-agi/trajectdb/blob/main/src/storage/wal.rs),
so a batch can represent multiple spans. For sync on every write use
`SyncMode::Always` with Rust's `DbConfig` or use a server with
`--wal-fsync-every 1`. A WAL sync alone does not repack a `.tdb` file.
Check save and close errors.

## Python

In a checkout, use the [source prerequisites](installation.md#build-from-source)
and a virtual environment. The Python wheel omits the native library. Build
the library from matching sources and set its absolute path. These examples
use Cargo's default target directory.

<!-- illustrative -->
```bash
python3 -m pip install ./sdk/python
cargo build --locked --release --lib
case "$(uname -s)" in
  Linux) export TRAJECTDB_LIB_PATH="$PWD/target/release/libtrajectdb.so" ;;
  Darwin) export TRAJECTDB_LIB_PATH="$PWD/target/release/libtrajectdb.dylib" ;;
esac
```

<!-- illustrative -->
```python
import trajectdb

with trajectdb.open("./python-demo.tdb") as db:
    print(db.query("SELECT count(*) AS n FROM spans"))
    db.save()
```

The context manager closes the handle. If opening raises `OSError`, check
the file path, target architecture and runtime dependencies.

## TypeScript and Node.js

Install [the package from a checkout](access.md#typescript-and-nodejs) and put
`trajectdb` on PATH or set `TRAJECTDB_BIN` to its absolute path. Run this
as an ES module. A successful close saves the bundle and removes the staging
directory.

<!-- illustrative -->
```javascript
import { openEmbedded } from "@future-agi/trajectdb";

const db = openEmbedded("./node-demo.tdb");
try {
  console.log(db.query("SELECT count(*) AS n FROM spans"));
} finally {
  db.close();
}
```

## C

Save this as `demo.c` in the checkout. Use the
[public header](https://github.com/future-agi/trajectdb/blob/main/include/trajectdb.h).
Release each JSON string with `trajectdb_free_string`. A close consumes the
handle even when it reports an error.

<!-- illustrative -->
```c
#include <stdio.h>
#include "trajectdb.h"

int main(void) {
    TrajectDbHandle *db = trajectdb_open("./c-demo.tdb");
    if (!db) {
        fprintf(stderr, "%s\n", trajectdb_last_error());
        return 1;
    }
    char *result = trajectdb_query_json(db, "SELECT count(*) AS n FROM spans");
    int failed = result == NULL;
    if (result) {
        puts(result);
        trajectdb_free_string(result);
    } else {
        fprintf(stderr, "%s\n", trajectdb_last_error());
    }
    if (trajectdb_close(db) != 0) {
        fprintf(stderr, "%s\n", trajectdb_last_error());
        return 1;
    }
    return failed;
}
```

Build and run on Linux or macOS with the library from the same checkout.

<!-- illustrative -->
```bash
cargo build --locked --release --lib
cc -Iinclude demo.c -Ltarget/release -Wl,-rpath,"$PWD/target/release" -ltrajectdb -o demo
./demo
```
