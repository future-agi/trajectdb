# Send traces with the OpenTelemetry Collector

The [OTLP receiver](../OTLP_COMPATIBILITY.md#transport) accepts traces. Keep logs and metrics on separate pipelines. Both recipes below use loopback, gzip and a `TRAJECTDB_API_KEY` in the Collector environment with write access to `spans`.

## Choose the exporter

| Destination | Database setting | Collector exporter |
| --- | --- | --- |
| OTLP/HTTP | `--bind 127.0.0.1:4318` | `otlphttp/trajectdb` uses the base URL and appends `/v1/traces`. |
| OTLP/gRPC | `--grpc-bind 127.0.0.1:4317` | `otlp/trajectdb` calls `TraceService/Export`. The listener is off by default. |

This [Collector configuration](https://opentelemetry.io/docs/collector/configuration/) receives gRPC on a different port from the database. The traces pipeline selects HTTP. To use gRPC instead, change the pipeline's exporter list to `[otlp/trajectdb]`. Selecting both sends each batch twice.

<!-- illustrative -->
```yaml
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:14317
processors:
  batch:
    send_batch_size: 256
    send_batch_max_size: 512
    timeout: 1s
exporters:
  otlphttp/trajectdb:
    endpoint: http://127.0.0.1:4318
    headers:
      Authorization: "Bearer ${env:TRAJECTDB_API_KEY}"
    compression: gzip
    sending_queue:
      enabled: true
      queue_size: 128
      num_consumers: 2
    retry_on_failure:
      enabled: true
      initial_interval: 1s
      max_interval: 10s
      max_elapsed_time: 1m
  otlp/trajectdb:
    endpoint: 127.0.0.1:4317
    headers:
      authorization: "Bearer ${env:TRAJECTDB_API_KEY}"
    compression: gzip
    tls:
      insecure: true
    sending_queue:
      enabled: true
      queue_size: 128
      num_consumers: 2
    retry_on_failure:
      enabled: true
      initial_interval: 1s
      max_interval: 10s
      max_elapsed_time: 1m
service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [batch]
      exporters: [otlphttp/trajectdb]
```

Save the file as `otel.yaml`. Use a Collector distribution containing the OTLP receiver, batch processor and both exporters. Validate with `otelcol validate --config=otel.yaml` and launch with `otelcol --config=otel.yaml`. Point your application’s OTLP/gRPC exporter to `127.0.0.1:14317`.

For a remote destination, use HTTPS for HTTP or replace `tls.insecure` with a verified gRPC TLS configuration including the CA.

## Size the queue and handle retries

The batch and retry values are example settings, independent of the database's [wire limits](../OTLP_COMPATIBILITY.md#transport). Batch size counts spans. A large attribute may hit a byte limit before the span count. Estimate queue capacity from peak requests per second multiplied by the outage duration you want to absorb and check resulting memory usage under load.

Use [bounded retries](https://opentelemetry.io/docs/collector/resiliency/) for transient failures such as HTTP 429 or 503 and gRPC UNAVAILABLE. Check Collector logs for rejected spans and queue drops. Persistent permission errors require fixing the role or tenant configuration.

## Limits

HTTP rejects the whole batch when tenant policy fails. A successful gRPC response, or a `200` OTLP/HTTP response from a coordinator whose shards partly failed, can report partial success with rejected spans. If every span fails validation, expect a non-OK status. Avoid replaying the accepted subset.

## Not supported

This in-memory queue does not survive a Collector restart. It cannot guarantee exactly-once ingestion. TrajectDB does not accept OTLP logs or metrics.
