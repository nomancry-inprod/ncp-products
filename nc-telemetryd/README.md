# `nc-telemetryd`: Gorilla Time-Series & Observability Collector

Turnkey, zero-dependency ISO C99 time-series collector and HTTP server built on top of Nomancry runtime headers (no `-lm`, no external libraries).

## Architecture & Reused Runtime Headers

- `runtime/nc_tsdb.h`, Gorilla delta-of-delta timestamp coding + IEEE-754 XOR float compression, out-of-order rejection, chunk pruning, and rollup aggregations (`MIN`, `MAX`, `AVG`, `SUM`, `COUNT`, `RATE`).
- `runtime/nc_sketches.h`, Fixed 1 KB HyperLogLog (`p=10`, 1024 registers) for unique tenant/service cardinality, Bloom filter for `tenant:service` membership checks (0% false negatives), and Algorithm R reservoir sampling for streaming `p50`/`p90`/`p95`/`p99`/`p99.9` latency quantiles.
- `runtime/nc_metrics.h`, Thread-safe Prometheus/OpenMetrics exposition registry (Note: this repository names the Prometheus registry header `nc_metrics.h`).
- `runtime/nc_compress.h`: RFC 1951/1952 Deflate/Gzip compression with CRC32 and ISIZE trailer verification for snapshot export.

## Files

- `telemetryd_core.h`, Header-only collector core (`static inline` API, strict ISO C99).
- `main.c`: Runnable CLI/HTTP server supporting `--self-test` and `--port <N>`.
- `test_telemetryd.c`: Unit & integration test suite.

## Build & Run

```sh
# Run self-test (strict ISO C99 + ASan/UBSan, NO -lm)
cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
   -I runtime -I products/nc-telemetryd \
   products/nc-telemetryd/main.c -o /tmp/nc-telemetryd
/tmp/nc-telemetryd --self-test

# Run unit tests
cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
   -I runtime -I products/nc-telemetryd \
   products/nc-telemetryd/test_telemetryd.c -o /tmp/test_telemetryd
/tmp/test_telemetryd

# Start HTTP collector
/tmp/nc-telemetryd --port 9095
```

## HTTP Endpoints

- `GET /health`: Liveness probe JSON.
- `POST /ingest`: Ingest JSON sample:
  ```json
  {"metric":"http_requests","tenant":"acme","service":"api","ts":1700000000,"value":42.5,"latency_ms":3.2}
  ```
- `GET /query?metric=M&tenant=T&service=S&start=A&end=B&step=W&agg=MIN|MAX|AVG|SUM|COUNT|RATE`. Time-range rollup query returning bucketed JSON.
- `GET /stats`: Collector stats including Gorilla compression ratio, HLL cardinality estimates, Bloom insert count, and streaming latency quantiles.
- `GET /snapshot.gz`, RFC 1952 Gzip-compressed JSON snapshot (`Content-Type: application/gzip`).
- `GET /metrics`: Prometheus/OpenMetrics text exposition format for self-observability.
