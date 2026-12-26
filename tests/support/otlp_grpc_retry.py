"""Exercise both Export branches with grpcio and an official local Collector.

Requires grpcio, opentelemetry-proto and OTELCOL_BIN. Use the same local
filesystem object-store outage as the OTLP HTTP retry regression.
"""
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep

import grpc
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2_grpc import TraceServiceStub

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from otlp_retry_collector import BIN, COLLECTOR, HOST, curl, data, port, rows, start


def run(root, mode):
    bucket = root/"bucket"
    bucket.mkdir()
    http, exporter, receiver, telemetry = port(), port(), port(), port()
    addr = f"{HOST}:{http}"
    env = {"PATH": os.environ["PATH"], "HOME": str(root), "TRAJECTDB_STATELESS_MAX_BATCH_SPANS": "1"}
    if mode == "async":
        env["TRAJECTDB_STATELESS_MAX_RETRY_BYTES"] = "0"
    cmd = [BIN, "serve", "--data", root/"node", "--bind", addr, "--workers", "4", "--drain-secs", "1",
           "--grpc-bind", f"{HOST}:{exporter}", "--object-store-dir", bucket, "--object-store-prefix", "otlp",
           "--stateless-s3", "--stateless-s3-durability", mode]
    config = root/"collector.yaml"
    config.write_text(f"""receivers:
  otlp:
    protocols:
      http:
        endpoint: {HOST}:{receiver}
exporters:
  otlp:
    endpoint: {HOST}:{exporter}
    tls:
      insecure: true
    compression: none
    timeout: 10s
    retry_on_failure:
      enabled: true
      initial_interval: 1s
      max_interval: 3s
      max_elapsed_time: 40s
    sending_queue:
      enabled: true
      num_consumers: 1
service:
  telemetry:
    metrics:
      address: {HOST}:{telemetry}
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [otlp]
""")
    with (start(cmd, root/"db.log", http, env),
          start([COLLECTOR, "--config", config], root/"collector.log", receiver, env),
          grpc.insecure_channel(f"{HOST}:{exporter}") as channel):
        stub = TraceServiceStub(channel)
        valid = ExportTraceServiceRequest.FromString(data([1], True))
        mixed = ExportTraceServiceRequest.FromString(data([0, 2], True))
        # Keep the trace ID valid but use an all-zero span ID.
        mixed.resource_spans[0].scope_spans[0].spans[0].trace_id = bytes([3])*16
        raw = channel.unary_unary("/opentelemetry.proto.collector.trace.v1.TraceService/Export")
        try:
            raw(b"\x0a\xff", timeout=10)
        except grpc.RpcError as exc:
            assert exc.code() == grpc.StatusCode.INVALID_ARGUMENT, exc
        else:
            raise AssertionError("truncated protobuf accepted")
        paused = root/"paused"
        bucket.rename(paused)
        bucket.touch()
        started = monotonic()
        codes = []
        try:
            for body in [valid, mixed]:
                try:
                    stub.Export(body, timeout=10)
                except grpc.RpcError as exc:
                    codes.append(exc.code())
                else:
                    raise AssertionError("export unexpectedly succeeded during outage")
            status, headers, _ = curl(addr, "/v1/traces", data([3]))
            assert status == (429 if mode == "async" else 503), status
            assert b"retry-after: 1" in headers
            assert curl(f"{HOST}:{receiver}", "/v1/traces", data([4]))[0] == 200
            sleep(max(0, 6 - (monotonic() - started)))
        finally:
            bucket.unlink()
            paused.rename(bucket)
        assert stub.Export(valid, timeout=10).partial_success.rejected_spans == 0
        assert stub.Export(mixed, timeout=10).partial_success.rejected_spans == 1
        assert curl(addr, "/v1/traces", data([3]))[0] == 200
        deadline = monotonic()+15
        while monotonic()<deadline:
            found = rows(addr)
            if found["n"]>=4:
                break
            sleep(.25)
        log = (root/"collector.log").read_text()
        print(mode, "outage codes", codes, "HTTP", status, "retries", log.count("Will retry"),
              "dropped", "Dropping data" in log, "rows", found, flush=True)
        assert codes == [grpc.StatusCode.UNAVAILABLE]*2, codes
        assert found == {"n":4,"unique_ids":4} and "Will retry" in log and "Dropping data" not in log


if __name__ == "__main__":
    failures = []
    for durability in ["sync", "async"]:
        with TemporaryDirectory() as tmp:
            try:
                run(Path(tmp), durability)
            except AssertionError as error:
                print(durability,"failed",error, flush=True)
                failures.append(durability)
    assert not failures, failures
