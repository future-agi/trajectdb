"""Local PostgreSQL 15–17 process tests. Requires psql, initdb, pg_ctl and curl.

Run python3 tests/pg_mirror_cli.py target/debug/trajectdb. Pass --large cli
or --large helm to run the separate million-row checks (helm also needs the
helm binary).
"""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import tempfile
import time


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def output(*args, timeout=60):
    return sp.check_output(args, text=True, timeout=timeout).strip()


def until(proc, condition, timeout=45):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if proc.poll() is not None:
            raise AssertionError(f"{proc.args[1]} exited {proc.returncode}")
        try:
            result = condition()
        except sp.CalledProcessError as err:
            if err.cmd[0] != "curl":
                raise
        else:
            if result:
                return result
        time.sleep(0.15)
    raise AssertionError(f"{proc.args[1]} timed out after {timeout}s")


@contextmanager
def running(args):
    proc = sp.Popen(args)
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=30)
            except sp.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
    assert proc.returncode == 0, (args[1], proc.returncode)


@contextmanager
def cluster(directory):
    pg = Path(os.environ.get("PG_BIN_DIR") or output("pg_config", "--bindir"))
    db = directory / "pg"
    pgport = port()
    output(pg / "initdb", "-D", db, "-U", "postgres", "--auth=trust",
           "--locale=C", "--encoding=UTF8", "--no-sync")
    with (db / "postgresql.conf").open("a") as conf:
        conf.write(f"""
wal_level = logical
max_prepared_transactions = 10
logical_decoding_work_mem = '64kB'
port = {pgport}
listen_addresses = '127.0.0.1'
unix_socket_directories = ''
""")
    ctl = [pg / "pg_ctl", "-D", db, "-w"]
    output(*ctl, "-l", directory / "postgres.log", "start")
    dsn = f"postgres://postgres@127.0.0.1:{pgport}/postgres?sslmode=disable"

    def sql(statement):
        return output(pg / "psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-d", dsn, "-c", statement)

    try:
        version = int(sql("SHOW server_version_num"))
        print(f"live PostgreSQL server_version_num={version}", flush=True)
        assert version // 10000 >= 15
        if "TRAJECTDB_TEST_PG_MAJOR" in os.environ:
            assert version // 10000 == int(os.environ["TRAJECTDB_TEST_PG_MAJOR"])
        yield dsn, sql
    finally:
        output(*ctl, "stop", "-m", "fast")


def get(address, path):
    return output("curl", "-qfs", "--noproxy", "*", "--max-time", "3",
                  f"http://{address}/{path}")


def monitor(proc, address, required, timeout=45):
    last = {}

    def check():
        last.update(json.loads(get(address, "status")))
        assert last["reconnects_total"] == 0, last
        return all(last[key] >= count for key, count in required.items())

    try:
        until(proc, check, timeout)
    finally:
        print("status", last, flush=True)


def features(binary, directory, dsn, sql):
    sql("CREATE TABLE orders (id int PRIMARY KEY, n int, v text)")
    sql("ALTER TABLE orders ALTER COLUMN v SET STORAGE EXTERNAL")
    sql("INSERT INTO orders SELECT i, 0, repeat('x', 128) FROM generate_series(1, 1200) i")
    # Exclude INSERTs so a later TOAST update can exercise a missing prior
    # row. Delete that probe row before requesting exact parity.
    sql("CREATE PUBLICATION p FOR TABLE orders WITH (publish='update,delete')")
    addr = f"127.0.0.1:{port()}"
    data = directory / "mirror"
    ck = directory / "s.pgcd"
    # A stale spill file for this checkpoint is swept at startup; one that
    # belongs to the s2.pgcd checkpoint in the same directory is kept.
    stale = directory / ".s.pgcd.spill.12345_1_1.tmp"
    sibling = directory / ".s2.pgcd.spill.12345_1_1.tmp"
    stale.touch()
    sibling.touch()
    base = [binary, "pg-mirror", "--pg-dsn", dsn, "--slot", "s", "--publication", "p",
            "--checkpoint", ck, "--allow-private-endpoints", "--table-route-override",
            "public.orders=order_copy"]
    local = [*base, "--data", data]
    args = [*local, "--metrics-bind", addr, "--pgoutput-proto-version", "3",
            "--pgoutput-streaming", "--pgoutput-two-phase", "--snapshot-parallelism", "2",
            "--tx-spill-threshold-mb", "1", "--heartbeat-interval-secs", "1",
            "--status-interval-secs", "1", "--error-policy", "dead-letter"]
    with running(args) as proc:
        until(proc, lambda: get(addr, "readyz"))
        sql("BEGIN; UPDATE orders SET v=repeat('y', 1200); PREPARE TRANSACTION 'batch'")
        sql("COMMIT PREPARED 'batch'")
        sql("INSERT INTO orders VALUES (9999, 0, repeat('z', 5000))")
        sql("UPDATE orders SET n=1 WHERE id=9999")
        sql("DELETE FROM orders WHERE id=9999")
        monitor(proc, addr, {"tx_spills_total": 1, "snapshot_parallel_chunks_total": 2,
                             "heartbeats_received_total": 1, "two_phase_committed_total": 1,
                             "dlq_rows_total": 1, "rows_deleted_total": 1})
        assert not stale.exists() and sibling.is_file(), "incorrect spill cleanup scope"

    def parity(args):
        report, = json.loads(output(*args, "--verify-parity-deep"))
        print("parity", report, flush=True)
        assert report["matched"] and report["pg_row_count"] == 1200
        assert report["target_table"] == "order_copy"

    parity(local)
    http = f"127.0.0.1:{port()}"
    with running([binary, "serve", "--data", data, "--bind", http]) as server:
        until(server, lambda: get(http, "healthz"))
        parity([*base, "--target-url", f"http://{http}"])

    bad = sp.run([binary, "pg-mirror", "--heal-drift"], text=True, capture_output=True, timeout=10)
    assert bad.returncode != 0 and "--heal-drift requires --verify-parity-deep" in bad.stderr
    help_text = output(binary, "pg-mirror", "--help")
    assert "default: _trajectdb_cdc_dlq" in help_text


def helm_options():
    """Use the rendered chart's limits, changing only deployment-specific endpoints."""
    chart = Path(__file__).resolve().parents[1] / "deploy/helm/trajectdb"
    manifest = output(
        "helm", "template", "cdc", chart, "--set", "pgMirror.enabled=true",
        "--set", "pgMirror.credentialsSecret=fixture", "--show-only",
        "templates/pg-mirror-deployment.yaml"
    )
    block = manifest.split("          args:\n", 1)[1].split("          ports:", 1)[0]
    args = [json.loads(line.strip()[2:]) for line in block.splitlines() if line.strip()]
    options = []
    for name in ["max-tx-buffer-ops", "max-tx-buffer-mb", "tx-spill-threshold-mb",
                 "max-tx-spill-mb", "pgoutput-proto-version", "flush-interval-ms",
                 "flush-max-rows", "max-slot-lag-mb", "status-interval-secs", "error-policy"]:
        flag = "--" + name
        options.extend((flag, args[args.index(flag) + 1]))
    print("Helm options", options, flush=True)
    return options


def large(binary, directory, dsn, sql, helm):
    sql("CREATE TABLE t(id int PRIMARY KEY, v text)")
    sql("ALTER TABLE t ALTER COLUMN v SET STORAGE EXTERNAL")
    sql("CREATE PUBLICATION p FOR TABLE t")
    addr = f"127.0.0.1:{port()}"
    data = directory / "large"
    base = [binary, "pg-mirror", "--pg-dsn", dsn, "--slot", "s", "--publication", "p",
            "--allow-private-endpoints", "--data", data, "--checkpoint", directory / "s.pgcd"]
    if helm:
        base.extend(helm_options())
    writes = [
        ("INSERT INTO t SELECT i, 'x' FROM generate_series(1, 1000000) i",
         {"rows_inserted_total": 1000000}),
        ("UPDATE t SET id=id+1000000 WHERE id<=150000",
         {"pk_changes_total": 150000, "rows_updated_total": 150000}),
        ("INSERT INTO t SELECT i, repeat('z', 1048576) FROM generate_series(1, 100) i",
         {"rows_inserted_total": 1000100}),
    ]
    with running([*base, "--metrics-bind", addr]) as proc:
        until(proc, lambda: get(addr, "readyz"))
        for n, (statement, counters) in enumerate(writes, 1):
            print("source", statement, flush=True)
            sql(statement)
            started = time.monotonic()
            lsn = sql("SELECT pg_current_wal_insert_lsn()")
            monitor(proc, addr, {**counters, "tx_spills_total": n}, timeout=280)
            until(proc, lambda: sql(f"SELECT confirmed_flush_lsn >= '{lsn}'::pg_lsn "
                                    "FROM pg_replication_slots WHERE slot_name='s'") == "t", 18)
            elapsed = time.monotonic() - started
            print(f"transaction {n} ack >= {lsn} after {elapsed:.2f}s", flush=True)
            assert elapsed <= 300
    report, = json.loads(output(*base, "--verify-parity", timeout=180))
    print(report, flush=True)
    assert report["matched"] and report["pg_row_count"] == 1000100
    assert not list(directory.glob(".s.pgcd.spill.*.tmp"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--large", choices=["cli", "helm"])
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="tdb_pg_cli_") as tmp:
        with cluster(Path(tmp)) as (dsn, sql):
            if args.large:
                large(args.binary.resolve(), Path(tmp), dsn, sql, args.large == "helm")
            else:
                features(args.binary.resolve(), Path(tmp), dsn, sql)


if __name__ == "__main__":
    main()
