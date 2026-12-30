# nc-mq

Multi-protocol edge message broker built as a strict ISO C99, zero-dependency turnkey product on top of the Nomancry runtime headers (`runtime/nc_mqtt_wire.h`, `runtime/nc_nats_wire.h`, `runtime/nc_amqp_wire.h`, `runtime/nc_kafka_wire.h`, `runtime/nc_crdt.h`, `runtime/nc_raft_core.h`).

## Features

- **Multi-Protocol Ingress & Bridging**:
  - **MQTT 5.0**: Decodes `PUBLISH` frames, enforces `+`, `#`, and `[MQTT-4.7.2-1]` `$SYS` topic isolation rules, generates `PUBACK` for QoS > 0, and encodes outbound MQTT 5.0 `PUBLISH` frames.
  - **NATS**: Parses and validates `PUB` and `HPUB` frames (with CRLF/header-injection checks), supports `*` and `>` subject wildcards, and preserves headers when bridging to NATS subscribers.
  - **AMQP 0-9-1**: Decodes `Basic.Publish` (Method + Content Header + Content Body frames), matches dotted topic exchange patterns (`*`, `#`), and encodes outbound `Basic.Deliver` frame sequences.
- **Kafka `RecordBatch v2` Segment Log**:
  - Batches ingested messages with `src_proto` headers into CRC32C-verified Kafka `RecordBatch v2` segments.
  - Exposes `nc_mq_verify_kafka_segment()` to detect magic or CRC32C corruption.
- **CRDT Counters + HLC**:
  - Tracks cluster-wide published, delivered, and persisted Kafka record counts via grow-only CRDT G-Counters (`nc_gcounter_t`).
  - Orders events causally with Hybrid Logical Clocks (`nc_hlc_t`).
- **Sans-I/O Raft Metadata Consensus**:
  - Replicates topic metadata (`TOPIC|<name>|<partitions>|<retention_ms>`) across cluster nodes via `nc_raft_core.h`.

## Build & Run

No external libraries and no `-lm` required.

```sh
# Self-test
cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
   -I runtime -I products/nc-mq products/nc-mq/main.c -o /tmp/nc_mq
/tmp/nc_mq --self-test

# Run broker daemon on localhost:1883
/tmp/nc_mq --port 1883

# Run test suite
cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
   -I runtime -I products/nc-mq products/nc-mq/test_mq.c -o /tmp/test_mq
/tmp/test_mq
```
