<p align="center">
  <img src="assets/logo.jpg" alt="ncp-products" width="220" />
</p>

# ncp-products

Turnkey daemons extracted from `nomancry/products`.

## Daemons

| Directory | Description |
| --- | --- |
| [`nc-authd`](./nc-authd/README.md) | Zero-trust identity provider daemon with WebAuthn passkeys and anti-cloning `signCount` verification. |
| [`nc-gateway`](./nc-gateway/README.md) | API gateway and edge proxy daemon with 12-factor config, proxy pooling, and WebSocket/SSE support. |
| [`nc-kv`](./nc-kv/README.md) | Durable LSM-KV storage and RESP3 cache server daemon. |
| [`nc-ledgerd`](./nc-ledgerd/README.md) | FinTech double-entry ledger and webhook engine daemon. |
| [`nc-mq`](./nc-mq/README.md) | Multi-protocol edge message broker (MQTT, NATS, AMQP, Kafka) with CRDT/Raft support. |
| [`nc-searchd`](./nc-searchd/README.md) | Hybrid full-text (Okapi BM25) and WGS-84 geospatial discovery engine HTTP server. |
| [`nc-telemetryd`](./nc-telemetryd/README.md) | Gorilla time-series and observability collector with PromQL alerting. |
