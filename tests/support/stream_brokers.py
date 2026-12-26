"""Real-broker integration checks for Kafka and NATS consumers.

Use an unpacked Apache Kafka distribution, nats-server, JAVA_HOME, nats-py and confluent-kafka.
python tests/support/stream_brokers.py --kafka /path/to/kafka --nats /path/to/nats-server
The ignored Rust test real_kafka_and_nats_brokers_drive_the_shipped_serve_binary in
tests/e2e_stream_consumers.rs runs this script against the cargo-built serve binary;
see its doc comment for the environment variables.
The script always creates fresh brokers with temporary on-disk stores on loopback.
"""

import argparse
import asyncio
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

import nats
from nats.js.api import ConsumerConfig
from confluent_kafka import Consumer, KafkaException, Producer, TopicPartition
from confluent_kafka.admin import AdminClient, NewTopic

HOST = "127.0.0.1"
SOURCES = "/api/v1/streaming/sources"


def port():
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


def request(addr, endpoint, body=None):
    conn = http.client.HTTPConnection(addr, timeout=15)
    try:
        conn.request("GET" if body is None else "POST", endpoint,
                     None if body is None else json.dumps(body),
                     {"Content-Type": "application/json", "Authorization": "Bearer fixture-key"})
        response = conn.getresponse()
        payload = response.read()
        assert response.status in (200, 201), (response.status, payload[:250])
        return json.loads(payload)
    finally:
        conn.close()


@contextmanager
def process(cmd, addr, log, env):
    with log.open("ab") as output:
        child = subprocess.Popen(cmd, env=env, stdout=output, stderr=output)
        try:
            for _ in range(1200):
                if child.poll() is not None:
                    break
                try:
                    with socket.create_connection((HOST, addr), timeout=.2):
                        pass
                except OSError:
                    time.sleep(.05)
                    continue
                yield child
                return
            raise RuntimeError(log.read_bytes()[-1400:])
        finally:
            child.kill()
            child.wait()


@contextmanager
def server(binary, data):
    http = port()
    keys = data / "fixture.txt"
    keys.write_text("fixture-key\n")
    keys.chmod(0o600)
    env = {k: v for k, v in os.environ.items() if not k.startswith("TRAJECTDB_")}
    cmd = [binary, "serve", "--bind", f"{HOST}:{http}", "--data", data / "db",
           "--allow-private-stream-brokers", "--api-keys-file", keys, "--workers", "4"]
    with process(cmd, http, data / "serve.log", env):
        yield f"{HOST}:{http}"  # Context exit SIGKILLs only our child.


@contextmanager
def kafka_server(home, data):
    broker, controller = port(), port()
    address = f"{HOST}:{broker}"
    env = dict(PATH=os.environ["PATH"], JAVA_HOME=os.environ["JAVA_HOME"],
               LOG_DIR=str(data / "logs"),
               KAFKA_HEAP_OPTS="-Xms96m -Xmx256m -XX:ActiveProcessorCount=2")
    config = data / "kraft.properties"
    config.write_text(f"""process.roles=broker,controller
node.id=1
controller.quorum.voters=1@{HOST}:{controller}
controller.listener.names=CONTROLLER
listeners=PLAINTEXT://{address},CONTROLLER://{HOST}:{controller}
advertised.listeners=PLAINTEXT://{address}
listener.security.protocol.map=PLAINTEXT:PLAINTEXT,CONTROLLER:PLAINTEXT
inter.broker.listener.name=PLAINTEXT
log.dirs={data}/kraft
offsets.topic.replication.factor=1
offsets.topic.num.partitions=1
transaction.state.log.replication.factor=1
transaction.state.log.min.isr=1
group.initial.rebalance.delay.ms=0
log.segment.bytes=16777216
""")
    storage = home / "bin/kafka-storage.sh"
    cluster = subprocess.check_output([storage, "random-uuid"], env=env, text=True).strip()
    subprocess.run([storage, "format", "-t", cluster, "-c", config], env=env, check=True)
    with process([home / "bin/kafka-server-start.sh", config], broker, data / "kafka.log", env):
        yield address


def format_for(case):
    if case == "mixed_otlp":
        return "otlp_json"
    return case if case in ("otlp_json", "otlp_protobuf", "auto") else "json"


def span(case, i):
    name = f"ok-{i}"
    if format_for(case) == "otlp_json":
        return json.dumps({"resourceSpans": [{"scopeSpans": [{"spans": [{"name": name}]}]}]}).encode()
    if case == "otlp_protobuf":
        # Small ExportTraceServiceRequest with a single span containing only a name.
        def field(tag, value):
            return bytes([(tag << 3) | 2, len(value)]) + value
        return field(1, field(2, field(2, field(5, name.encode()))))
    return json.dumps({"name": name}).encode()


def ids(http):
    rows = request(http, "/api/v1/query", {"query": "SELECT span_id FROM spans"})["rows"]
    return [row["span_id"] for row in rows]


def source_status(http):
    sources = request(http, SOURCES)["sources"]
    assert len(sources) == 1, sources
    return sources[0]


async def verify(args, label, kind, position, total, invalid):
    with tempfile.TemporaryDirectory() as temp:
        data = Path(temp)
        definition = dict(source_id="orders:eu[0]", tenant_id="acme", payload_format=format_for(label.split()[-1]), kind=kind)
        with server(args.binary, data) as http:
            request(http, SOURCES, definition)
            deadline = time.monotonic() + args.wait
            while True:
                original = ids(http)
                status = source_status(http)
                committed = await position()
                if len(original) == total - invalid and committed == total:
                    break
                if time.monotonic() >= deadline:
                    raise AssertionError((label, len(original), committed, status.get("last_error")))
                await asyncio.sleep(.15)
            assert len(set(original)) == len(original)
            if invalid:
                assert status["skipped_count"] == invalid, status
                assert status["last_error"] and not status["stalled"], status
                bad = status["partition_status"][0]["last_skipped_offset"]
                assert bad == (11 if kind["type"] == "nats_jetstream" else 10), status
            print(label, "rows", len(original), "broker position", committed,
                  "skipped", status.get("skipped_count"), flush=True)
        with server(args.binary, data) as http:
            await asyncio.sleep(1.4)
            assert sorted(ids(http)) == sorted(original)
            assert await position() == total
            if invalid:
                assert source_status(http)["skipped_count"] == invalid
            print(label, "SIGKILL restart retained exact IDs", flush=True)


async def verify_pre_ack_crash(args, label, kind, position, publish):
    """Force a checkpoint staging failure, then kill after durable ingest."""
    with tempfile.TemporaryDirectory() as temp:
        data = Path(temp)
        definition = dict(source_id="crash", tenant_id="acme", payload_format="json", kind=kind)
        with server(args.binary, data) as http:
            request(http, SOURCES, definition)
            catalog = data / "db/streaming/stream_sources.tsof"
            old = catalog.with_suffix(".saved")
            catalog.rename(old)
            catalog.mkdir()
            await publish()
            deadline = time.monotonic() + args.wait
            while True:
                original = ids(http)
                status = source_status(http)
                if len(original) == 100 and status.get("stalled"):
                    assert "directory" in status["last_error"], status
                    break
                if time.monotonic() >= deadline:
                    raise AssertionError((label, len(original), status))
                await asyncio.sleep(.1)
            assert len(set(original)) == 100 and await position() == 0
            print(label, "durable ingest before SIGKILL, 100 unique IDs, broker position 0", flush=True)
        catalog.rmdir()
        old.rename(catalog)
        with server(args.binary, data) as http:
            deadline = time.monotonic() + args.wait
            while await position() != 100:
                if time.monotonic() >= deadline:
                    raise AssertionError((label, "did not resume", source_status(http)))
                await asyncio.sleep(.1)
            assert sorted(ids(http)) == sorted(original)
            print(label, "broker position 100 and same 100 IDs after replay", flush=True)


def cases(args):
    if args.scenario in ("all", "crash"):
        yield "crash", None
    if args.scenario in ("all", "valid"):
        yield "smoke", None
        yield "control", None
    if args.scenario in ("all", "invalid"):
        yield "truncated", b'{"name":"x"'
        yield "utf8", b"\xff"
        yield "array", b'[{"name":"a"},5]'
        yield "auto", b'{"name":"x"'
        yield "otlp_json", b'{"resourceSpans":'
        yield "mixed_otlp", b'{"resourceSpans":[{"scopeSpans":[{"spans":[{"name":"a"},5]}]}]}'
        yield "otlp_protobuf", b'\x0a\xff'


async def kafka_checks(args, addr):
    config = {"bootstrap.servers": addr}
    admin = AdminClient(config)
    tests = [(name, invalid, 1, "none", 100 if name in ("smoke", "crash") else 1011) for name, invalid in cases(args)]
    if args.scenario in ("all", "valid"):
        tests.extend(("codec" + codec, None, 3, codec, 100)
                     for codec in ("none", "gzip", "snappy", "lz4", "zstd"))
    for name, invalid, partitions, codec, total in tests:
        topic = "test_" + name
        admin.create_topics([NewTopic(topic, partitions, 1)])[topic].result(timeout=30)
        producer = Producer(dict(config, **{"compression.type": codec, "linger.ms": 50}))
        async def publish():
            for i in range(total):
                value = invalid if i == 10 and invalid else span(name, i)
                producer.produce(topic, value=value, partition=i % partitions)
            assert producer.flush(20) == 0

        consumer = Consumer(dict(config, **{"group.id": "trajectdb-consumer", "enable.auto.commit": False}))

        async def position():
            targets = [TopicPartition(topic, p) for p in range(partitions)]
            # A freshly formatted KRaft broker may still be electing the offsets leader.
            deadline = time.monotonic() + 10
            while True:
                try:
                    offsets = consumer.committed(targets, timeout=10)
                    return sum(max(0, p.offset) for p in offsets)
                except KafkaException as exc:
                    if exc.args[0].name() not in ("NOT_COORDINATOR", "COORDINATOR_NOT_AVAILABLE",
                                                  "COORDINATOR_LOAD_IN_PROGRESS") or time.monotonic() >= deadline:
                        raise
                    await asyncio.sleep(.2)

        try:
            kind = dict(type="kafka", brokers=[addr], topic=topic)
            if partitions > 1:
                kind["partitions"] = list(range(partitions))
            if name == "crash":
                await verify_pre_ack_crash(args, "Kafka", kind, position, publish)
            else:
                await publish()
                await verify(args, "Kafka " + name, kind, position, total, int(invalid is not None))
        except AssertionError as exc:
            print("Kafka", name, "failed", exc, flush=True)
            args.failed.append(name)
        finally:
            consumer.close()


async def nats_checks(args, addr):
    client = await nats.connect("nats://" + addr, allow_reconnect=False)
    try:
        js = client.jetstream()
        for name, invalid in cases(args):
            stream = "S" + name
            await js.add_stream(name=stream, subjects=[name])
            await js.add_consumer(stream, config=ConsumerConfig(durable_name="C"))
            total = 100 if name in ("smoke", "crash") else 111
            async def publish():
                for i in range(total):
                    await js.publish(name, invalid if i == 10 and invalid else span(name, i))
                assert (await js.stream_info(stream)).state.messages == total

            async def position():
                status = await js.consumer_info(stream, "C")
                return status.ack_floor.stream_seq

            try:
                kind = dict(type="nats_jetstream", addr=addr, stream=stream, consumer="C")
                if name == "crash":
                    await verify_pre_ack_crash(args, "NATS", kind, position, publish)
                else:
                    await publish()
                    await verify(args, "NATS " + name, kind, position, total, int(invalid is not None))
            except AssertionError as exc:
                print("NATS", name, "failed", exc, flush=True)
                args.failed.append(name)
    finally:
        await client.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, default=Path("target/debug/trajectdb"))
    parser.add_argument("--nats", type=Path)
    parser.add_argument("--kafka", type=Path)
    parser.add_argument("--wait", type=int, default=60)
    parser.add_argument("--scenario", choices=["valid", "invalid", "all", "crash"], default="all")
    options = parser.parse_args()
    if not (options.nats or options.kafka):
        parser.error("select --kafka or --nats or both")
    options.failed = []
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        if options.nats:
            nport = port()
            with process([options.nats, "-js", "-sd", root / "jetstream", "-a", HOST,
                          "-p", str(nport)], nport, root / "nats.log", {"PATH": os.environ["PATH"]}):
                asyncio.run(nats_checks(options, f"{HOST}:{nport}"))
        if options.kafka:
            with kafka_server(options.kafka.resolve(), root) as broker:
                asyncio.run(kafka_checks(options, broker))
    assert not options.failed, options.failed
