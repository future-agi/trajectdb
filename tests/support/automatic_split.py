"""Opt-in automatic span split against real shard processes (TRA-27).

Run with TRAJECTDB_BIN=target/debug/trajectdb python3 tests/support/automatic_split.py.
The first pass lets the coordinator split without any rebalance request. The second pass
throttles the backfill, kills the coordinator mid-split and checks journal recovery.
"""
from contextlib import ExitStack
from pathlib import Path
import tempfile

from cluster_serve import HOST, api, count, node, port, query, request, wait_for

TOPOLOGY = "/api/v1/cluster/topology"
REBALANCE = "/api/v1/cluster/rebalance"
N = 4000


def spans(start, end):
    return [{"trace_id": f"{i:032x}", "span_id": f"{i:016x}", "name": f"split-{i}",
             "start_ns": 1780000000000000000 + i, "end_ns": 1780000000000000100 + i}
            for i in range(start, end)]


def scenario(resume):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)
        shards = []
        for i in range(4):
            address = port()
            stack.enter_context(node(root / f"shard-{i}", address))
            shards.append(address)
        coord = port()
        seed = ",".join(f"{i}=http://{HOST}:{addr}" for i, addr in enumerate(shards[:3]))
        spare = f"http://{HOST}:{shards[3]}"
        state = root / "state"
        flags = ["--shards", seed, "--state-dir", state, "--health-probe-interval-ms", "250"]
        options = ["--auto-split-target", spare, "--auto-split-max-spans", "2000"]
        if resume:
            options += ["--auto-split-rate", "250"]

        def start(extra):
            return node(root / "coord", coord, "coordinator", [*flags, *extra])

        # Seed one shard before enabling automatic management. No rebalance request is sent.
        for start_id in range(1, N + 1, 500):
            api(shards[0], "/api/v1/spans/batch", {"spans": spans(start_id, start_id + 500)})
        with start([]):
            assert api(coord, TOPOLOGY)["shard_count"] == 3
            assert count(coord) == N
        with start(options) as proc:
            if resume:
                wait_for(lambda: count(shards[3]) > 0)
                status = api(coord, REBALANCE + "/status")
                assert status["phase"] == "BACKFILLING", status
                assert request(coord, REBALANCE, {"shard_id": 3, "endpoints": [spare]})[0] == 409
                assert request(coord, "/api/v1/query", {"query": "SELECT count() FROM spans"})[0] == 503
                assert request(coord, "/readyz")[0] == 503
                proc.kill()
                proc.wait()
                print("SIGKILL at", status["phase"], "spare rows", count(shards[3]), flush=True)
            else:
                wait_for(lambda: api(coord, TOPOLOGY)["shard_count"] == 4)
                assert count(coord) == N
                print("automatic cutover without a POST", count(coord), flush=True)
        assert (state / "shard-split.trbl").read_bytes().startswith(b"TRBL01")
        with start(options):
            wait_for(lambda: api(coord, TOPOLOGY)["shard_count"] == 4)
            status = api(coord, REBALANCE + "/status")
            assert status["phase"] == "COMMITTED" and status["prune_completed"], status
            assert status["verification_digest_hex"] and status["verification_span_count"] > 0
            totals = [count(addr) for addr in shards]
            assert totals[-1] > 0 and sum(totals) == count(coord) == N, totals
            actual = query(coord, "SELECT span_id FROM spans ORDER BY span_id")
            assert [row["span_id"] for row in actual] == [f"{i:016x}" for i in range(1, N + 1)]
            api(coord, "/api/v1/spans/batch", {"spans": spans(N + 1, N + 11)})
            assert count(coord) == N + 10
            print("recovered", totals, "verified rows", status["verification_span_count"],
                  "after writes", count(coord), flush=True)
        # The journal belongs to this spare: dropping the flag must not silently serve the seed ring.
        try:
            with start([]):
                raise AssertionError("coordinator started without --auto-split-target")
        except RuntimeError as refused:
            assert "--auto-split-target" in str(refused), refused


if __name__ == "__main__":
    scenario(False)
    scenario(True)
