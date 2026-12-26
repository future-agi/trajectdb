"""Exercise real otelcol otlphttp retry against an async loopback serve process.

Use uv run --no-project --with opentelemetry-proto python tests/otlp_retry_collector.py
with TRAJECTDB_BIN and OTELCOL_BIN pointing at installed local binaries.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest

HOST = "127.0.0.1"
BIN = Path(os.environ.get("TRAJECTDB_BIN", "target/debug/trajectdb")).resolve()
COLLECTOR = os.environ.get("OTELCOL_BIN", "otelcol")
N = 128


def port():
    with socket.socket() as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


def curl(address, path, payload=None, fmt="application/json", timeout=10):
    args = ["curl", "--noproxy", "*", "-sS", "--max-time", str(timeout),
            "--dump-header", "-", "-o", "/dev/null" if path == "/readyz" else "-",
            f"http://{address}{path}"]
    if payload is not None:
        args.extend(["-H", f"Content-Type: {fmt}", "--data-binary", "@-"])
    response = subprocess.run(args, input=payload, capture_output=True, check=True)
    headers, body = response.stdout.split(b"\r\n\r\n", 1)
    return int(headers.split()[1]), headers.lower(), body


def rows(address):
    query = "SELECT count() AS n, count(DISTINCT span_id) AS unique_ids FROM spans"
    status, _, body = curl(address, "/api/v1/query", json.dumps({"query":query}).encode())
    assert status == 200, (status, body)
    return json.loads(body)["rows"][0]


def trace(i):
    return {"traceId":f"{i:032x}", "spanId": f"{i:016x}", "name":"collector-retry",
            "startTimeUnixNano":"1760000040000001000","endTimeUnixNano":"1760000040000050000"}


def data(ids, protobuf=False):
    if not protobuf:
        return json.dumps({"resourceSpans":[{"scopeSpans":[{"spans":[trace(i) for i in ids]}]}]}).encode()
    req = ExportTraceServiceRequest()
    group = req.resource_spans.add().scope_spans.add()
    for i in ids:
        s = group.spans.add()
        s.trace_id = i.to_bytes(16,"big")
        s.span_id = i.to_bytes(8,"big")
        s.name = "collector-retry"
        s.start_time_unix_nano = 1760000040000001000
        s.end_time_unix_nano = 1760000040000050000
    return req.SerializeToString()


@contextmanager
def start(cmd, path, check_port, env):
    with path.open("wb") as log:
        p = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, env=env)
        try:
            deadline = monotonic()+30
            while monotonic()<deadline and p.poll() is None:
                try:
                    with socket.create_connection((HOST, check_port), timeout=1):
                        break
                except OSError:
                    sleep(0.1)
            else:
                raise RuntimeError(path.read_text()[-1500:])
            yield p
        finally:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()


def run(root, bounded):
    bucket = root/"bucket"
    bucket.mkdir()
    http, collector, telemetry = port(), port(), port()
    addr = f"{HOST}:{http}"
    env = {"PATH":os.environ["PATH"], "HOME": str(root), "TRAJECTDB_STATELESS_MAX_BATCH_SPANS":"1"}
    if bounded:
        env["TRAJECTDB_STATELESS_MAX_RETRY_BYTES"]="0"
    cmd = [BIN, "serve", "--data",root/"node","--bind",addr,"--workers","4","--drain-secs","1",
           "--object-store-dir",bucket,"--object-store-prefix","telemetry","--stateless-s3",
           "--stateless-s3-durability","async","--stateless-s3-snapshot-every","1"]
    config = root/"collector.yaml"
    config.write_text(f"""receivers:
  otlp:
    protocols:
      http:
        endpoint: {HOST}:{collector}
exporters:
  otlphttp:
    endpoint: http://{addr}
    compression: none
    timeout: 10s
    retry_on_failure:
      enabled: true
      initial_interval: 1s
      max_interval: 3s
      max_elapsed_time: 90s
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
      exporters: [otlphttp]
""")
    print("binary", BIN, "retry cap", 0 if bounded else "default",flush=True)
    with start(cmd, root/"db.log",http,env), start([COLLECTOR,"--config",config],root/"col.log",collector,env):
        assert curl(addr,"/readyz")[0]==200
        assert rows(addr)=={"n":0,"unique_ids":0}
        for pb in [False,True]:
            ct="application/x-protobuf" if pb else "application/json"
            status,headers,_=curl(addr,"/v1/traces", b"\x0a\xff" if pb else b'{"resourceSpans":',ct)
            print("malformed",ct,status,flush=True)
            assert status==400 and b"retry-after:" not in headers
        # Replace only our temporary bucket's path with a normal file. All
        # writes to the storage backend fail until the directory is restored.
        paused=root/"paused"
        bucket.rename(paused)
        bucket.touch()
        t=monotonic()
        statuses=[]
        try:
            for i,pb in [(1,False),(2,True)]:
                ct="application/x-protobuf" if pb else "application/json"
                status,headers,_=curl(addr,"/v1/traces",data([i],pb),ct)
                statuses.append(status)
                print("outage",ct,status,"retry-after",b"retry-after: 1" in headers,flush=True)
                if bounded and status==429:
                    assert b"retry-after: 1" in headers
            assert statuses==([429,429] if bounded else [200,200]),statuses
            first=1 if bounded else 3
            for lo in range(first,N+1,16):
                sent=range(lo,min(lo+16,N+1))
                status,_,body=curl(f"{HOST}:{collector}","/v1/traces",data(sent))
                assert status==200,(status,body)
            sleep(max(0,30-(monotonic()-t)))
        finally:
            bucket.unlink()
            paused.rename(bucket)
        print("outage seconds",round(monotonic()-t,2),flush=True)
        deadline=monotonic()+65
        while monotonic()<deadline:
            found=rows(addr)
            if found["n"]>=N: break
            sleep(0.5)
        log=(root/"col.log").read_text()
        retry=log.count("Will retry")
        print("sql",found,"collector retry log messages",retry,flush=True)
        assert found=={"n":N,"unique_ids":N}
        if bounded:assert retry>0,log[-900:]
        assert "Dropping data" not in log
        latest=sorted(bucket.rglob("v*.json"))[-1]
        manifest=json.loads(latest.read_bytes())
        count=sum(int(s["row_count"]) for s in manifest["segments"])
        print("manifest",latest.name,"rows",count,flush=True)
        assert count==N


if __name__=="__main__":
    for bounded in [True,False]:
        with TemporaryDirectory() as temp:
            run(Path(temp),bounded)
