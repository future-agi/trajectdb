"""Run with TRAJECTDB_BIN=... python tests/support/flight_snapshots.py.

Uses PyArrow Flight, protobuf and the shipped server. No generated stubs needed.
"""

import json
import unittest

from google.protobuf import any_pb2, descriptor_pb2, descriptor_pool, message_factory
import pyarrow as pa
import pyarrow.flight as flight

from wire_serve import serve


SQL = b"SELECT span_id FROM spans ORDER BY start_ns"


# Flight SQL messages needed for statement, prepared and transaction tests.
def sql_messages():
    proto = descriptor_pb2.FileDescriptorProto(name="FlightSql.proto", syntax="proto3",
                                               package="arrow.flight.protocol.sql")
    field = descriptor_pb2.FieldDescriptorProto
    statements = [("query", field.TYPE_STRING), ("transaction_id", field.TYPE_BYTES)]
    prepared = [("prepared_statement_handle", field.TYPE_BYTES)]
    for name, fields in {
        "CommandStatementQuery": statements,
        "ActionCreatePreparedStatementRequest": statements,
        "ActionCreatePreparedStatementResult": prepared,
        "CommandPreparedStatementQuery": prepared,
        "ActionBeginTransactionRequest": [],
        "ActionBeginTransactionResult": [("transaction_id", field.TYPE_BYTES)],
        "ActionEndTransactionRequest": [("transaction_id", field.TYPE_BYTES),
                                        ("action", field.TYPE_INT32)],
    }.items():
        message = proto.message_type.add(name=name)
        for index, (key, typ) in enumerate(fields, 1):
            message.field.add(name=key, number=index, type=typ, label=field.LABEL_OPTIONAL)
    desc = descriptor_pool.DescriptorPool().Add(proto)
    return {name: message_factory.GetMessageClass(m) for name, m in desc.message_types_by_name.items()}


MESSAGES = sql_messages()


def command(name, **kwargs):
    wrapped = any_pb2.Any()
    wrapped.Pack(MESSAGES[name](**kwargs))
    return wrapped.SerializeToString()


def action(client, name, **kwargs):
    body = command(f"Action{name}Request", **kwargs)
    results = list(client.do_action(flight.Action(name, body), flight.FlightCallOptions(timeout=10)))
    if name == "EndTransaction":
        return
    result, = results
    response = MESSAGES[f"Action{name}Result"]()
    assert any_pb2.Any.FromString(result.body.to_pybytes()).Unpack(response)
    return response


def prepared(client, query=SQL, tx=b""):
    result = action(client, "CreatePreparedStatement", query=query.decode(), transaction_id=tx)
    return command("CommandPreparedStatementQuery",
                   prepared_statement_handle=result.prepared_statement_handle)


def info(client, sql=SQL, parts=None):
    headers = [] if parts is None else [(b"x-trajectdb-partitions", str(parts).encode())]
    return client.get_flight_info(flight.FlightDescriptor.for_command(sql),
                                  flight.FlightCallOptions(timeout=20, headers=headers))


def rows(client, endpoint):
    reader = client.do_get(endpoint.ticket, flight.FlightCallOptions(timeout=20))
    return reader.read_all().column(0).to_pylist()


class Snapshots(unittest.TestCase):
    def setUp(self):
        self.node = self.enterContext(serve())
        self.client = self.enterContext(flight.FlightClient(f"grpc://127.0.0.1:{self.node.grpc}"))

    def single(self, count, sql=SQL, parts=None):
        plan = info(self.client, sql, parts)
        self.assertEqual(plan.total_records, count)
        self.assertEqual(len(plan.endpoints), 1)
        self.assertEqual(rows(self.client, plan.endpoints[0]), self.expected(count))

    @staticmethod
    def expected(count):
        return [f"{i:016x}" for i in range(2, count + 2)]

    def test_defaults(self):
        self.node.ingest(2, 1000)
        self.single(1000)
        for index in [1002, 3002]:
            self.node.ingest(index, 2000)
            self.assertEqual(self.node.request("/api/v1/admin/flush", {})[0], 200)
        with self.subTest(rows=5000):
            self.single(5000)
        self.node.ingest(5002, 15000)
        with self.subTest(rows=20000):
            self.single(20000)

    def test_large_default_endpoint(self):
        count = 17_000
        self.node.ingest(2, count)
        # The response is over 64 MiB, while each Arrow batch is well below
        # the per-message limit. Standard clients need no partition header.
        query = b"SELECT span_id, '" + b"w" * 4096 + b"' AS wide FROM spans ORDER BY start_ns"
        plan = info(self.client, query)
        self.assertEqual((plan.total_records, len(plan.endpoints)), (count, 1))
        reader = self.client.do_get(plan.endpoints[0].ticket, flight.FlightCallOptions(timeout=60))
        ids, total_bytes = [], 0
        for chunk in reader:
            total_bytes += chunk.data.nbytes
            ids.extend(chunk.data.column(0).to_pylist())
            self.assertEqual(chunk.data.column(1)[0].as_py(), "w" * 4096)
        self.assertGreater(total_bytes, 64 * 1024 * 1024)
        self.assertEqual(ids, self.expected(count))

    def test_fanout(self):
        self.node.ingest(2, 20000)
        plan = info(self.client, parts=4)
        self.assertEqual(len(plan.endpoints), 4)
        total, ids = 0, []
        for i in [2, 0, 3, 1]:
            endpoint = plan.endpoints[i]
            meta = json.loads(endpoint.app_metadata)
            self.assertEqual((meta["partition_idx"], meta["total_partitions"]), (i, 4))
            part = rows(self.client, endpoint)
            self.assertEqual(meta["row_count"], len(part))
            total += meta["row_count"]
            ids.extend(part)
        self.assertEqual(total, plan.total_records)
        self.assertEqual(sorted(ids), self.expected(20000))

    def stale(self, endpoint):
        with self.assertRaisesRegex(flight.FlightError, "ABORTED:.*re-issue GetFlightInfo"):
            rows(self.client, endpoint)

    def changed_data(self, before, after, bound=False):
        self.node.ingest(2, 20000)
        query = prepared(self.client) if bound else SQL
        plan = info(self.client, query, 5)
        self.assertEqual((len(plan.endpoints), plan.total_records), (5, 20000))
        for idx in before:
            self.assertEqual(rows(self.client, plan.endpoints[idx]),
                             self.expected(20000)[idx * 4000:(idx + 1) * 4000])
        self.node.ingest(1, 1)
        for idx in after:
            with self.subTest(endpoint=idx):
                self.stale(plan.endpoints[idx])

    def test_insert_after_first(self):
        self.changed_data([0], [1, 2, 3, 4])

    def test_insert_after_last(self):
        self.changed_data([2, 3, 4], [0, 1])

    def test_prepared_insert(self):
        self.changed_data([0], [1, 2, 3, 4], bound=True)

    def test_transaction(self):
        self.node.ingest(2, 1000)
        tx = action(self.client, "BeginTransaction").transaction_id
        try:
            query = command("CommandStatementQuery", query=SQL.decode(), transaction_id=tx)
            for sql in [query, prepared(self.client, tx=tx)]:
                with self.subTest(prepared=sql != query):
                    self.single(1000, sql, 4)
        finally:
            action(self.client, "EndTransaction", transaction_id=tx, action=2)

    def test_evicted(self):
        self.node.ingest(2, 1000)
        plans = [info(self.client, parts=2) for _ in range(9)]
        self.stale(plans[0].endpoints[0])
        self.assertEqual(len(rows(self.client, plans[-1].endpoints[1])), 500)

    def test_oversize(self):
        self.node.ingest(2, 20000)
        # More than 16 MiB of Arrow UTF-8 values without a large ingest payload.
        query = b"SELECT span_id, '" + b"w" * 1024 + b"' AS wide FROM spans ORDER BY start_ns"
        with self.assertRaisesRegex(pa.ArrowInvalid, "resource exhausted.*cannot retain Arrow Flight partition snapshot"):
            info(self.client, query, 5)
        self.single(20000, query)


if __name__ == "__main__":
    unittest.main(verbosity=2)
