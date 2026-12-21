import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test, { type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { type EmbeddedTrajectDb, newTraceId, openEmbedded } from "../sdk/typescript/trajectdb.ts";
import { newTraceId as shippedTraceId, openEmbedded as openShipped } from "../sdk/typescript/dist/trajectdb.js";

const root = fileURLToPath(new URL("../", import.meta.url));
const release = process.env.TRAJECTDB_TEST_BUILD ?? path.join(root, "target/release");
const binaryPath = path.join(release, process.platform === "win32" ? "trajectdb.exe" : "trajectdb");
const library = path.join(release, process.platform === "win32" ? "trajectdb.dll" :
  process.platform === "darwin" ? "libtrajectdb.dylib" : "libtrajectdb.so");

function fixture(t: TestContext) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tdb-embedded-"));
  const file = path.join(dir, "runs.tdb");
  const handles: EmbeddedTrajectDb[] = [];
  t.after(() => {
    try {
      for (const db of handles) db.close();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
  function open(target = file) {
    const db = openEmbedded(target, { binaryPath });
    handles.push(db);
    return db;
  }
  return { dir, file, open };
}

function add(db: EmbeddedTrajectDb, name: string) {
  db.ingestSpans([{ trace_id: newTraceId(), name, kind: "TOOL" }]);
}

function check(db: EmbeddedTrajectDb, ...names: string[]) {
  const result = db.query("SELECT name FROM spans ORDER BY name");
  assert.deepEqual(result.rows, names.map((name) => [name]));
}

test("shipped dist entry locks a bundle until close, including across save", (t) => {
  const { file } = fixture(t);
  const open = () => openShipped(file, { binaryPath });
  const writer = open();
  try {
    assert.throws(open, /already locked/);
    writer.ingestSpans([{ trace_id: shippedTraceId(), name: "shipped", kind: "TOOL" }]);
    writer.save();
    assert.throws(open, /already locked/);
  } finally {
    writer.close();
  }
  const reader = open();
  try {
    assert.deepEqual(reader.query("SELECT name FROM spans").rows, [["shipped"]]);
  } finally {
    reader.close();
  }
});

test("an older reader cannot open a writer's bundle and replace its rows on close", (t) => {
  const { open } = fixture(t);
  const seed = open();
  add(seed, "first_step");
  seed.close();
  const writer = open();
  assert.throws(() => open(), /already locked/);
  add(writer, "second_step");
  writer.close();
  check(open(), "first_step", "second_step");
});

test("two writers contend before the first pack and after save", (t) => {
  const { open } = fixture(t);
  const writer = open();
  assert.throws(() => open(), /already locked/);
  add(writer, "x");
  writer.save();
  assert.throws(() => open(), /already locked/);
  writer.close();
  const next = open();
  add(next, "y");
  next.close();
  check(open(), "x", "y");
});

test("Python and Node exclude each other, including a bare relative native path", async (t) => {
  const { dir, open } = fixture(t);
  const script = `
import sys
sys.path.insert(0, sys.argv[1])
import trajectdb
with trajectdb.open("runs.tdb", lib_path=sys.argv[2]) as db:
    db.ingest_span({"trace_id": "1" * 32, "name": "native", "kind": "TOOL"})
    db.save()
    print("ready", flush=True)
    sys.stdin.readline()
`;
  const args = ["-I", "-c", script, path.join(root, "sdk/python"), library];
  const child = spawn("python3", args, { cwd: dir, timeout: 30000, stdio: ["pipe", "pipe", "inherit"] });
  const exited = once(child, "close");
  try {
    const [ready] = await Promise.race([once(child.stdout, "data"), exited]);
    assert.equal(String(ready).trim(), "ready");
    assert.throws(() => open(), /already locked/);
  } finally {
    child.stdin.end();
    const [status] = await exited;
    assert.equal(status, 0);
  }
  const node = open();
  check(node, "native");
  const attempt = spawnSync("python3", args, { cwd: dir, encoding: "utf8", input: "" });
  assert.notEqual(attempt.status, 0);
  assert.match(attempt.stderr, /already locked/);
});

test("standalone pack cannot replace the saved rows of an open bundle", (t) => {
  const { dir, file, open } = fixture(t);
  const empty = path.join(dir, "empty");
  fs.mkdirSync(empty);
  const db = open();
  add(db, "saved");
  db.save();
  const pack = () => spawnSync(binaryPath, ["pack", empty, file], { encoding: "utf8" });
  const rejected = pack();
  assert.notEqual(rejected.status, 0);
  assert.match(rejected.stderr, /already locked/);
  // Read the actual destination before close could restore it from the private copy.
  const snapshot = path.join(dir, "snapshot.tdb");
  fs.copyFileSync(file, snapshot);
  check(open(snapshot), "saved");
  db.close();
  assert.equal(pack().status, 0);
});

test("sequential handles, mid-session save, memory and directory targets retain rows", (t) => {
  const { dir, open } = fixture(t);
  const first = open();
  add(first, "a");
  first.close();
  const next = open();
  check(next, "a");
  add(next, "b");
  next.save();
  add(next, "c");
  next.close();
  check(open(), "a", "b", "c");
  for (const target of [":memory:", path.join(dir, "directory")]) {
    const db = open(target);
    add(db, "local");
    db.save();
    check(db, "local");
    db.close();
  }
  check(open(path.join(dir, "directory")), "local");
});

test("failed unpack and failed final pack release the lock", (t) => {
  const { file, open } = fixture(t);
  fs.writeFileSync(file, "bad");
  assert.throws(() => open(), /truncated/);
  fs.unlinkSync(file);
  const db = open();
  fs.mkdirSync(file);
  assert.throws(() => db.close(), /pack failed|rename/);
  fs.rmdirSync(file);
  open().close();
});

if (process.platform !== "win32") {
  test("process exit without close releases the lock and retains the last save", (t) => {
    const { dir, file, open } = fixture(t);
    const sdk = new URL("../sdk/typescript/trajectdb.ts", import.meta.url).href;
    const script = `
      const { openEmbedded, newTraceId } = await import(process.argv[1]);
      const db = openEmbedded(process.argv[2], { binaryPath: process.argv[3] });
      db.ingestSpans([{ trace_id: newTraceId(), name: "committed", kind: "TOOL" }]);
      db.save();
      process.exit(0);
    `;
    const child = spawnSync(process.execPath, [
      "--experimental-strip-types", "--input-type=module", "-e", script, sdk, file, binaryPath,
    ], { encoding: "utf8", env: { ...process.env, TMPDIR: dir } });
    assert.equal(child.status, 0, child.stderr);
    check(open(), "committed");
  });
}

// TRA-293: a sidecar left by any earlier client (native open, pack, Node) never blocks an open.
test("a sidecar left behind by an earlier client is reusable", (t) => {
  const { dir, open } = fixture(t);
  fs.writeFileSync(path.join(dir, ".runs.tdb.lock"), "pid=123456789\n");
  const db = open();
  add(db, "committed");
  db.close();
  assert.ok(fs.existsSync(path.join(dir, ".runs.tdb.lock")), "close must not delete the sidecar");
  check(open(), "committed");
  // A standalone pack leaves its own sidecar behind as well.
  const empty = path.join(dir, "empty");
  fs.mkdirSync(empty);
  const other = path.join(dir, "other.tdb");
  const packed = spawnSync(binaryPath, ["pack", empty, other], { encoding: "utf8" });
  assert.equal(packed.status, 0, packed.stderr);
  assert.ok(fs.existsSync(path.join(dir, ".other.tdb.lock")));
  const next = open(other);
  add(next, "after_pack");
  next.close();
  check(open(other), "after_pack");
});

test("failed dirty close preserves exclusive ownership and permits retry", (t) => {
  const { file, open } = fixture(t);
  const db = open();
  add(db, "pending");
  fs.mkdirSync(file);
  assert.throws(() => db.close(), /Unsaved data retained/);
  fs.rmdirSync(file);
  assert.throws(() => open(), /already locked/);
  db.close();
  check(open(), "pending");
});

if (process.platform !== "win32") {
  test("a partial legacy workspace cannot replace the bundle through either Node entry", (t) => {
    const { dir, file, open } = fixture(t);
    const seed = open();
    add(seed, "committed");
    seed.close();
    const committed = fs.readFileSync(file);
    const orphan = path.join(dir, ".runs.tdb.work.123.0");
    fs.mkdirSync(orphan);
    fs.writeFileSync(path.join(orphan, "partial"), "first file");
    assert.throws(() => open(), /unverified \.tdb workspace/);
    assert.throws(() => openShipped(file, { binaryPath }), /unverified \.tdb workspace/);
    assert.deepEqual(fs.readFileSync(file), committed);
    assert.equal(fs.readFileSync(path.join(orphan, "partial"), "utf8"), "first file");
    fs.renameSync(orphan, path.join(dir, "retained"));
    check(open(), "committed");
  });

  test("Node recovers a native orphan before adding new rows", (t) => {
    const { dir, open } = fixture(t);
    const child = spawnSync("python3", ["-I", "-c", `
import os, sys
sys.path.insert(0, sys.argv[1])
import trajectdb
db = trajectdb.open("runs.tdb", lib_path=sys.argv[2])
db.ingest_span({"trace_id": "1"*32, "name": "native", "kind": "TOOL"})
os._exit(0)
`, path.join(root, "sdk/python"), library], { cwd: dir, encoding: "utf8" });
    assert.equal(child.status, 0, child.stderr);
    const db = open();
    check(db, "native");
    add(db, "node");
    db.close();
    check(open(), "native", "node");
  });

  test("symlink aliases share one lock and save preserves the symlink", (t) => {
    const { dir, open } = fixture(t);
    const runsDir = path.join(dir, "runs");
    fs.mkdirSync(runsDir, { recursive: true });
    const realFile = path.join(runsDir, "agent.tdb");
    const linkFile = path.join(dir, "current.tdb");
    fs.symlinkSync(realFile, linkFile);

    const realHandle = open(realFile);
    assert.throws(
      () => open(linkFile),
      (err: unknown) => {
        const msg = String(err);
        assert.match(msg, /already locked/);
        assert.ok(msg.includes(linkFile), `expected given path '${linkFile}' in: ${msg}`);
        assert.ok(!msg.includes("\\\\?\\"), `unexpected verbatim prefix in: ${msg}`);
        return true;
      },
    );
    assert.throws(
      () => openShipped(linkFile, { binaryPath }),
      (err: unknown) => {
        const msg = String(err);
        assert.match(msg, /already locked/);
        assert.ok(msg.includes(linkFile), `expected given path '${linkFile}' in: ${msg}`);
        assert.ok(!msg.includes("\\\\?\\"), `unexpected verbatim prefix in: ${msg}`);
        return true;
      },
    );
    add(realHandle, "via_real");
    realHandle.close();

    const linkHandle = open(linkFile);
    assert.throws(
      () => open(realFile),
      (err: unknown) => {
        const msg = String(err);
        assert.match(msg, /already locked/);
        assert.ok(msg.includes(realFile), `expected given path '${realFile}' in: ${msg}`);
        assert.ok(!msg.includes("\\\\?\\"), `unexpected verbatim prefix in: ${msg}`);
        return true;
      },
    );
    add(linkHandle, "via_symlink");
    linkHandle.save();
    linkHandle.close();

    assert.ok(fs.lstatSync(linkFile).isSymbolicLink(), "save/close must preserve symlink");
    check(open(realFile), "via_real", "via_symlink");
  });
}

test("embedded ingest handles resourceSpans in JSONL and query handles leading comments and large SQL", (t) => {
  const { open } = fixture(t);
  const db = open(":memory:");
  db.ingestSpans([
    {
      trace_id: newTraceId(),
      name: "jsonl_with_otlp_word",
      kind: "TOOL",
      output_text: 'payload mentioning {"resourceSpans":[]}',
    },
    {
      trace_id: newTraceId(),
      name: "second_span",
      kind: "TOOL",
      output_text: "plain",
    },
  ]);

  const commented = db.query("-- leading comment\n-- second comment\nSELECT count() AS n FROM spans");
  assert.deepEqual(commented.rows, [[2]]);

  const largeSql = `-- ${"x".repeat(185 * 1024)}\nSELECT count() AS n FROM spans`;
  const largeRes = db.query(largeSql);
  assert.deepEqual(largeRes.rows, [[2]]);
  db.close();
});
