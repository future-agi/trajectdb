/**
 * Over-limit embedded save/close. CI runs this on import from test_sdk_e2e.ts; it also
 * runs alone. Uses TRAJECTDB_BIN, else target/release/trajectdb. No native Node dependencies.
 */
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { EmbeddedTrajectDb } from "./trajectdb.ts";

const repoRoot = fileURLToPath(new URL("../../", import.meta.url));
const binaryPath = process.env.TRAJECTDB_BIN ??
  path.join(repoRoot, "target", "release", process.platform === "win32" ? "trajectdb.exe" : "trajectdb");

function run(): void {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "tdb-limit-node-"));
  const target = path.join(root, "agent.tdb");
  const oldTemp = process.env.TMPDIR;
  process.env.TMPDIR = root;
  try {
    const seed = new EmbeddedTrajectDb(target, { binaryPath });
    seed.ingestSpans([{ trace_id: "1".padStart(32, "0"), name: "first" }]);
    seed.close();
    const clean = fs.readFileSync(target);
    const db = new EmbeddedTrajectDb(target, { binaryPath });
    assert.equal(Object.values(db.query("SELECT count() AS n FROM spans").rows[0])[0], 1);
    db.ingestSpans([{ trace_id: "2".padStart(32, "0"), name: "second" }]);
    const work = path.join(root, fs.readdirSync(root).find(x => x.startsWith(".agent.tdb.work.ready-v1."))!);
    // A directory replacing the destination simulates a publish failure even when run as root.
    const saved = target + ".saved";
    fs.renameSync(target, saved);
    fs.mkdirSync(target);
    assert.throws(() => db.close(), /pack/);
    assert.ok(fs.existsSync(work), "failed close removed unsaved data");
    fs.rmdirSync(target);
    fs.renameSync(saved, target);
    const filler = path.join(work, "filler.bin");
    fs.writeFileSync(filler, "");
    fs.truncateSync(filler, 16.5 * 1024 ** 3);
    for (const op of [() => db.save(), () => db.close()]) {
      assert.throws(op, (e: Error) => e.message.includes("16 GiB") && e.message.includes(work));
      assert.deepEqual(fs.readFileSync(target), clean);
      assert.ok(fs.existsSync(filler));
    }
    fs.unlinkSync(filler);
    db.close();
    const reopened = new EmbeddedTrajectDb(target, { binaryPath });
    assert.equal(Object.values(reopened.query("SELECT count() AS n FROM spans").rows[0])[0], 2);

    // Multi-statement embedded SQL returns the final statement result without JSON parse errors.
    const multi1 = reopened.query(
      "CREATE TABLE multi_stmt_t (x INT); INSERT INTO multi_stmt_t VALUES (1); SELECT count(*) AS n FROM multi_stmt_t"
    );
    assert.equal(Object.values(multi1.rows[0])[0], 1);
    const multi2 = reopened.query(
      "INSERT INTO multi_stmt_t VALUES (2); SELECT count(*) AS n FROM multi_stmt_t"
    );
    assert.equal(Object.values(multi2.rows[0])[0], 2);

    reopened.close();
    console.log("Node pack/close failure, sparse size guard and two-span reopen passed");
  } finally {
    if (oldTemp === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = oldTemp;
    fs.rmSync(root, { recursive: true, force: true });
  }
}

// The 16.5 GiB filler must be a sparse file; NTFS would allocate it.
if (process.platform === "win32") console.log("SKIP: embedded size-limit test needs a sparse filler");
else run();
