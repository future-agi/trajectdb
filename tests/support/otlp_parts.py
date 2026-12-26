"""Exercise the shipped binary with grpcio and opentelemetry-proto."""

import http.client
import json
from pathlib import Path
import tempfile

import grpc
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2_grpc import TraceServiceStub

from cluster_serve import HOST, KEY, api, node, port, query


def send(http, client, index, transport, message):
    tid, sid = f"{index:032x}", f"{index:016x}"
    name = f"parts-{index}"
    messages = json.dumps([message])
    if transport == "native":
        api(http, "/api/v1/spans", {"trace_id": tid, "span_id": sid, "name": name,
                                     "input_messages": [message]})
    elif transport == "json":
        span = dict(traceId=tid, spanId=sid, name=name,
                    startTimeUnixNano="1700000000000000000", endTimeUnixNano="1700000000100000000",
                    attributes=[{"key":"gen_ai.input.messages","value":{"stringValue":messages}}])
        api(http,"/v1/traces",{"resourceSpans":[{"scopeSpans":[{"spans":[span]}]}]})
    else:
        body = ExportTraceServiceRequest()
        span = body.resource_spans.add().scope_spans.add().spans.add()
        span.trace_id, span.span_id, span.name = bytes.fromhex(tid), bytes.fromhex(sid), name
        span.start_time_unix_nano, span.end_time_unix_nano = 1700000000000000000, 1700000000100000000
        attr = span.attributes.add()
        attr.key, attr.value.string_value = "gen_ai.input.messages", messages
        if transport == "grpc":
            result = client.Export(body, timeout=12, metadata=(("authorization", f"Bearer {KEY}"),))
            assert result.partial_success.rejected_spans == 0
        else:
            conn = http_client(http)
            try:
                conn.request("POST", "/v1/traces", body.SerializeToString(),
                             {"Content-Type":"application/x-protobuf", "Authorization":f"Bearer {KEY}"})
                response = conn.getresponse()
                assert response.status == 200, response.read()[:200]
            finally:
                conn.close()
    return tid, name


def http_client(address):
    return http.client.HTTPConnection(HOST, address, timeout=12)


def run(stateless):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        http, rpc = port(), port()
        flags = ["--grpc-bind", f"{HOST}:{rpc}"]
        if stateless:
            flags += ["--stateless-s3", "--object-store-dir", root/"bucket", "--object-store-prefix", "test"]
        prompts = ["Explain photosynthesis", "Explain gravity"]
        cases = [("native", {"role":"user","content":prompts[0]}, prompts[0])]
        for transport in ("json", "protobuf", "grpc", "native"):
            cases.extend((transport, {"role":"user","parts":[{"type":"text","content":text}]},text)
                         for text in prompts)
        cases.extend(("json", {"role":"user","parts":[{"type":"uri","uri":uri}]},"")
                     for uri in ["file:///a","file:///b"])
        cases += [
            ("grpc", {"role":"assistant","parts":[{"type":"tool_call","id":"c1","name":"get_weather",
                                                    "arguments":{"city":"Paris"}}]}, ""),
            ("protobuf", {"role":"tool","parts":[{"type":"tool_call_response","id":"c1",
                                                  "response":{"temp":22}}]}, '{"temp":22}'),
        ]
        with node(root/"writer", http, flags=flags), grpc.insecure_channel(f"{HOST}:{rpc}") as channel:
            client = TraceServiceStub(channel)
            sent = [send(http, client, i, wire, msg) for i,(wire,msg,_) in enumerate(cases,1)]
            api(http,"/api/v1/admin/flush",{})
        with node(root/("reader" if stateless else "writer"), http, flags=flags):
            texts = {r["name"]:r["input_text"] for r in query(http,"SELECT name,input_text FROM spans")}
            assert len(texts) == len(sent)
            errors, heads = [], []
            for (tid,name),(wire,msg,expected) in zip(sent,cases):
                span, = api(http,"/api/v1/traces/"+tid)["spans"]
                hydrated, = span["input_messages"]
                heads.append(span.get("context_dag_head"))
                if (hydrated.get("parts") != msg.get("parts") or hydrated["content"] != expected
                        or texts[name] != expected):
                    errors.append((wire, name, texts[name], hydrated["content"]))
                if wire == "grpc" and msg["role"] == "assistant":
                    calls = hydrated.get("tool_calls",[])
                    if calls != [{"id":"c1","name":"get_weather","arguments":'{"city":"Paris"}'}]:
                        errors.append(("calls",calls))
                if msg["role"] == "tool" and hydrated.get("tool_call_id") != "c1":
                    errors.append(("tool_call_id",hydrated))
            print("stateless",stateless,"flat head",heads[0],"first two",heads[1:3],
                  "distinct heads",len(set(heads)),"errors",errors, flush=True)
            if not stateless:
                assert heads[0] == "1c5e1888b2c9a07d74f53584d3335d180e322ea02b8b12e5c84b125b4441845d"
                assert None not in heads
                assert heads[1:3] == heads[3:5] == heads[5:7] == heads[7:9]
                assert len(set(heads)) == 7
            assert not errors, errors


if __name__ == "__main__":
    run(False)
    run(True)
