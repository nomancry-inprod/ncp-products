<p align="center">
  <img src="assets/logo.jpg" alt="ncp-products" width="220" />
</p>

# ncp-products

Legacy zero-dependency ISO C99 turnkey daemons extracted from `nomancry/products`.

Note on naming boundary: these 7 `nc-*` daemons are C99 binaries compiled against `nomancry/runtime/`. For the 6 newer pure-NC infrastructure daemons, see `ncp-db`, `ncp-broker`, `ncp-vault`, `ncp-gateway`, `ncp-metrics`, and `ncp-storage` in `nomancry-inprod`.

## Daemons

| Directory | Description |
| --- | --- |
| [`nc-authd`](./nc-authd/README.md) | Zero-trust identity provider daemon with WebAuthn passkeys and anti-cloning `signCount` verification. |
| [`nc-gateway`](./nc-gateway/README.md) | Legacy C99 API gateway and edge proxy daemon (distinct from pure-NC `ncp-gateway`). |
| [`nc-kv`](./nc-kv/README.md) | Durable LSM-KV storage and RESP3 cache server daemon. |
| [`nc-ledgerd`](./nc-ledgerd/README.md) | FinTech double-entry ledger and webhook engine daemon. |
| [`nc-mq`](./nc-mq/README.md) | Multi-protocol edge message broker (MQTT, NATS, AMQP, Kafka) with CRDT/Raft support. |
| [`nc-searchd`](./nc-searchd/README.md) | Hybrid full-text (Okapi BM25) and WGS-84 geospatial discovery engine HTTP server. |
| [`nc-telemetryd`](./nc-telemetryd/README.md) | Gorilla time-series and observability collector with PromQL alerting. |

## Building and Testing

Compile and run against `nomancry` `v0.0.41` `runtime/` headers with `-std=c99 -O2 -Wall -Wextra -Werror`. Link flags: `nc-gateway` test (`-lpthread`), `nc-ledgerd` test and main (`-lpthread`), `nc-telemetryd` test (`-lm`).
