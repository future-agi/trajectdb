"""Real clients for the held-permit scenario in e2e_query_governor.rs."""

from concurrent.futures import ThreadPoolExecutor
import sys
import time

import psycopg
import pyarrow.flight as flight

from query_governor import HEAVY, FAST, connect, metrics
from wire_serve import Node


pg_addr, grpc_addr, http_addr = sys.argv[1:]
node = Node()
node.http = int(http_addr.split(":")[1])
node.ingest(1, 100)


def waiting(count):
    start = time.monotonic()
    while time.monotonic() - start < 5:
        sample = metrics(node)
        if (sample["heavy_active"], sample["heavy_waiting"]) == (1, count):
            return
        time.sleep(.02)
    raise AssertionError(sample)


with (ThreadPoolExecutor(2) as pool, connect(int(pg_addr.split(":")[1])) as pg,
      flight.FlightClient("grpc://" + grpc_addr) as client):
    desc = flight.FlightDescriptor.for_command(HEAVY)
    options = flight.FlightCallOptions(timeout=65)
    cancelled = pool.submit(pg.execute, HEAVY)
    waiting(1)
    pg.cancel()
    try:
        cancelled.result(timeout=5)
    except psycopg.Error as exc:
        assert exc.sqlstate == "57014", exc
        print("cancel returned", exc.sqlstate, flush=True)
    else:
        raise AssertionError("cancelled query succeeded")
    waiting(0)
    assert metrics(node)["heavy_rejected_total"] == 0
    assert pg.execute(FAST).fetchone() == (100,)

    blocked = pool.submit(pg.execute, HEAVY)
    waiting(1)
    # Flight runs on the bounded gRPC worker pool. With a heavy query already waiting at heavy
    # cap 1, it is refused at once instead of waiting.
    try:
        client.get_flight_info(desc, options)
    except Exception as exc:
        print("Flight at the waiter cap returned", str(exc), flush=True)
        assert "resource exhausted" in str(exc).lower().replace("_", " ") and "too many simultaneous queries" in str(exc)
    else:
        raise AssertionError("Flight query at the waiter cap succeeded")
    waiting(1)
    try:
        blocked.result(timeout=60)
    except psycopg.Error as exc:
        assert exc.sqlstate == "53000", exc
        print("PGwire timeout returned", exc.sqlstate, flush=True)
    else:
        raise AssertionError("blocked PGwire query succeeded")
    assert metrics(node)["heavy_rejected_total"] == 2
    # The Flight query queues first. The PGwire query has its own session thread, so it queues
    # past the heavy waiter limit behind it.
    resumed_flight = pool.submit(client.get_flight_info, desc, options)
    waiting(1)
    resumed = pool.submit(pg.execute, HEAVY)
    assert resumed.result(timeout=10).fetchone() == (100,)
    assert resumed_flight.result(timeout=10).total_records == 1
