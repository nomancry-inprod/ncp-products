#ifndef NC_MQ_BROKER_H
#define NC_MQ_BROKER_H

/*
 * Nomancry Turnkey Product 7: nc-mq
 * Multi-Protocol Edge Message Broker (strict ISO C99, header-only, static inline).
 *
 * Bridges MQTT 5.0, NATS (PUB/HPUB), and AMQP 0-9-1 (Basic.Publish) over a
 * unified topic router, appends batches into CRC32C-verified Kafka RecordBatch v2
 * segments, tracks cluster-wide publish/deliver metrics via CRDT G-Counters + HLC,
 * and replicates topic metadata via Sans-I/O Raft consensus.
 *
 * Zero external dependencies; no -lm required.
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nc_mqtt_wire.h"
#include "nc_nats_wire.h"
#include "nc_amqp_wire.h"
#include "nc_kafka_wire.h"
#include "nc_crdt.h"
#include "nc_raft_core.h"

#ifdef __cplusplus
extern "C" {
#endif

/* --- Bounded compile-time capacities --- */
#ifndef NC_MQ_MAX_SUBS
#define NC_MQ_MAX_SUBS 64u
#endif

#ifndef NC_MQ_MAX_TOPIC_LEN
#define NC_MQ_MAX_TOPIC_LEN 128u
#endif

#ifndef NC_MQ_MAX_CLIENT_ID
#define NC_MQ_MAX_CLIENT_ID 64u
#endif

#ifndef NC_MQ_MAX_PAYLOAD_LEN
#define NC_MQ_MAX_PAYLOAD_LEN 4096u
#endif

#ifndef NC_MQ_MAX_HEADERS_LEN
#define NC_MQ_MAX_HEADERS_LEN 1024u
#endif

#ifndef NC_MQ_MAX_DELIVER_BUF
#define NC_MQ_MAX_DELIVER_BUF 8192u
#endif

#ifndef NC_MQ_MAX_TOPICS
#define NC_MQ_MAX_TOPICS 32u
#endif

#ifndef NC_MQ_MAX_BATCH_RECS
#define NC_MQ_MAX_BATCH_RECS 16u
#endif

#ifndef NC_MQ_MAX_SEG_BYTES
#define NC_MQ_MAX_SEG_BYTES 65536u
#endif

#ifndef NC_MQ_MAX_SEGMENTS
#define NC_MQ_MAX_SEGMENTS 16u
#endif

/* --- Status codes --- */
#define NC_MQ_OK             0
#define NC_MQ_ERR_ARG       (-1)
#define NC_MQ_ERR_FULL      (-2)
#define NC_MQ_ERR_WIRE      (-3)
#define NC_MQ_ERR_TOPIC     (-4)
#define NC_MQ_ERR_NOT_FOUND (-5)
#define NC_MQ_ERR_NOT_LEADER (-6)
#define NC_MQ_ERR_BUF_SMALL (-7)
#define NC_MQ_ERR_CRC       (-8)
#define NC_MQ_ERR_MALFORMED (-9)

/* --- Protocol identifiers --- */
typedef enum {
    NC_MQ_PROTO_MQTT  = 1,
    NC_MQ_PROTO_NATS  = 2,
    NC_MQ_PROTO_AMQP  = 3,
    NC_MQ_PROTO_KAFKA = 4
} nc_mq_proto_t;

typedef struct {
    bool     active;
    char     name[NC_MQ_MAX_TOPIC_LEN];
    size_t   name_len;
    uint32_t partitions;
    uint64_t retention_ms;
    uint64_t created_hlc_ms;
    uint32_t created_hlc_logical;
} nc_mq_topic_meta_t;

typedef struct {
    bool              active;
    nc_mq_proto_t proto;
    char              client_id[NC_MQ_MAX_CLIENT_ID];
    char              filter[NC_MQ_MAX_TOPIC_LEN];
    size_t            filter_len;
    uint8_t           qos;
    uint64_t          delivery_count;
    uint64_t          last_delivery_tag;
    uint8_t           last_frame[NC_MQ_MAX_DELIVER_BUF];
    size_t            last_frame_len;
} nc_mq_sub_t;

typedef struct {
    char     topic[NC_MQ_MAX_TOPIC_LEN];
    size_t   topic_len;
    uint8_t  payload[NC_MQ_MAX_PAYLOAD_LEN];
    size_t   payload_len;
    uint8_t  source_proto;
    uint64_t hlc_ms;
    uint32_t hlc_logical;
    int64_t  offset;
} nc_mq_pending_rec_t;

typedef struct {
    int64_t  base_offset;
    int32_t  record_count;
    uint32_t crc;
    size_t   len;
    uint8_t  data[NC_MQ_MAX_SEG_BYTES];
} nc_mq_kafka_segment_t;

typedef struct {
    uint32_t node_id;
    uint32_t cluster_size;

    /* Distributed clocks & CRDT counters */
    nc_hlc_t      hlc;
    nc_gcounter_t published_cnt;
    nc_gcounter_t delivered_cnt;
    nc_gcounter_t kafka_records_cnt;

    /* Sans-I/O Raft consensus for topic metadata */
    nc_raft_node_t     raft;
    nc_mq_topic_meta_t topics[NC_MQ_MAX_TOPICS];
    size_t                 topic_count;

    /* Unified subscription table across protocols */
    nc_mq_sub_t subs[NC_MQ_MAX_SUBS];
    size_t          sub_count;

    /* Kafka RecordBatch v2 append log */
    nc_mq_pending_rec_t   pending[NC_MQ_MAX_BATCH_RECS];
    size_t                    pending_count;
    int64_t                   next_kafka_offset;
    nc_mq_kafka_segment_t segments[NC_MQ_MAX_SEGMENTS];
    size_t                    segment_count;

    /* Per-protocol ingress stats */
    uint64_t mqtt_in;
    uint64_t nats_in;
    uint64_t amqp_in;
} nc_mq_broker_t;

/* --- Internal helpers --- */
static inline const char *nc_mq_proto_name(nc_mq_proto_t p) {
    switch (p) {
        case NC_MQ_PROTO_MQTT:  return "mqtt5";
        case NC_MQ_PROTO_NATS:  return "nats";
        case NC_MQ_PROTO_AMQP:  return "amqp091";
        case NC_MQ_PROTO_KAFKA: return "kafka";
        default:                    return "unknown";
    }
}

static inline size_t nc_mq_copy_cstr(char *dst, size_t cap, const char *src, size_t src_len) {
    size_t n;
    if (dst == NULL || cap == 0u) return 0u;
    n = (src_len < cap - 1u) ? src_len : (cap - 1u);
    if (n > 0u && src != NULL) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
    return n;
}

/* Convert MQTT slash-separated topic to NATS/AMQP dot-separated subject. */
static inline size_t nc_mq_topic_to_dotted(
    const char *src, size_t src_len,
    char *dst, size_t dst_cap
) {
    size_t i;
    size_t n;
    if (src == NULL || dst == NULL || dst_cap == 0u) return 0u;
    n = (src_len < dst_cap - 1u) ? src_len : (dst_cap - 1u);
    for (i = 0u; i < n; i++) {
        dst[i] = (src[i] == '/') ? '.' : src[i];
    }
    dst[n] = '\0';
    return n;
}

/* Convert NATS/AMQP dot-separated subject to MQTT slash-separated topic. */
static inline size_t nc_mq_topic_to_slashed(
    const char *src, size_t src_len,
    char *dst, size_t dst_cap
) {
    size_t i;
    size_t n;
    if (src == NULL || dst == NULL || dst_cap == 0u) return 0u;
    n = (src_len < dst_cap - 1u) ? src_len : (dst_cap - 1u);
    for (i = 0u; i < n; i++) {
        dst[i] = (src[i] == '.') ? '/' : src[i];
    }
    dst[n] = '\0';
    return n;
}

/*
 * AMQP topic exchange wildcard matching:
 * dot-separated tokens where '*' matches exactly 1 token and '#' matches 0+ tokens.
 */
static inline int nc_mq_amqp_topic_match_impl(
    const char *pat, size_t pat_len,
    const char *key, size_t key_len
) {
    /* Iterative DP over token indices (bounded stack usage). */
    size_t p_starts[32], p_lens[32], p_cnt = 0u;
    size_t k_starts[32], k_lens[32], k_cnt = 0u;
    bool dp[33][33];
    size_t i, j;

    if (pat == NULL || key == NULL) return 0;

    i = 0u;
    while (i < pat_len && p_cnt < 32u) {
        size_t s = i;
        while (i < pat_len && pat[i] != '.') i++;
        p_starts[p_cnt] = s;
        p_lens[p_cnt] = i - s;
        p_cnt++;
        if (i < pat_len && pat[i] == '.') i++;
    }

    i = 0u;
    while (i < key_len && k_cnt < 32u) {
        size_t s = i;
        while (i < key_len && key[i] != '.') i++;
        k_starts[k_cnt] = s;
        k_lens[k_cnt] = i - s;
        k_cnt++;
        if (i < key_len && key[i] == '.') i++;
    }

    memset(dp, 0, sizeof(dp));
    dp[0][0] = true;
    for (i = 1u; i <= p_cnt; i++) {
        bool is_hash = (p_lens[i - 1u] == 1u && pat[p_starts[i - 1u]] == '#');
        if (is_hash) {
            dp[i][0] = dp[i - 1u][0];
        }
        for (j = 1u; j <= k_cnt; j++) {
            bool is_star = (p_lens[i - 1u] == 1u && pat[p_starts[i - 1u]] == '*');
            if (is_hash) {
                dp[i][j] = dp[i - 1u][j] || dp[i][j - 1u];
            } else if (is_star) {
                dp[i][j] = dp[i - 1u][j - 1u];
            } else if (p_lens[i - 1u] == k_lens[j - 1u] &&
                       memcmp(pat + p_starts[i - 1u], key + k_starts[j - 1u], p_lens[i - 1u]) == 0) {
                dp[i][j] = dp[i - 1u][j - 1u];
            }
        }
    }
    return dp[p_cnt][k_cnt] ? 1 : 0;
}

static inline int nc_mq_match_sub(
    const nc_mq_sub_t *sub,
    const char *topic, size_t topic_len
) {
    char norm[NC_MQ_MAX_TOPIC_LEN];
    size_t norm_len;

    if (sub == NULL || !sub->active || topic == NULL || topic_len == 0u) {
        return 0;
    }

    switch (sub->proto) {
        case NC_MQ_PROTO_MQTT:
            /* Preserve exact MQTT 5.0 semantics including [MQTT-4.7.2-1] ($SYS). */
            norm_len = nc_mq_topic_to_slashed(topic, topic_len, norm, sizeof(norm));
            return nc_mqtt_topic_matches(sub->filter, sub->filter_len, norm, norm_len);

        case NC_MQ_PROTO_NATS:
            /* Skip $SYS topics for wildcard-only NATS subscribers too. */
            if (topic[0] == '$' && (sub->filter[0] == '*' || sub->filter[0] == '>')) {
                return 0;
            }
            norm_len = nc_mq_topic_to_dotted(topic, topic_len, norm, sizeof(norm));
            return nc_nats_subject_matches(sub->filter, sub->filter_len, norm, norm_len);

        case NC_MQ_PROTO_AMQP:
            norm_len = nc_mq_topic_to_dotted(topic, topic_len, norm, sizeof(norm));
            return nc_mq_amqp_topic_match_impl(sub->filter, sub->filter_len, norm, norm_len);

        case NC_MQ_PROTO_KAFKA:
            if (sub->filter_len == 1u && sub->filter[0] == '*') {
                return 1;
            }
            return (sub->filter_len == topic_len &&
                    memcmp(sub->filter, topic, topic_len) == 0) ? 1 : 0;

        default:
            return 0;
    }
}

/* --- Initialization --- */
static inline int nc_mq_init(
    nc_mq_broker_t *broker,
    uint32_t node_id,
    uint32_t cluster_size,
    uint64_t wall_ms
) {
    nc_raft_config_t rcfg;
    if (broker == NULL || cluster_size == 0u ||
        cluster_size > NC_CRDT_MAX_NODES ||
        cluster_size > NC_RAFT_MAX_NODES ||
        node_id >= cluster_size) {
        return NC_MQ_ERR_ARG;
    }

    memset(broker, 0, sizeof(*broker));
    broker->node_id = node_id;
    broker->cluster_size = cluster_size;

    (void)nc_hlc_init(&broker->hlc, wall_ms, node_id);
    (void)nc_gcounter_init(&broker->published_cnt);
    (void)nc_gcounter_init(&broker->delivered_cnt);
    (void)nc_gcounter_init(&broker->kafka_records_cnt);

    rcfg.node_id = node_id;
    rcfg.cluster_size = cluster_size;
    rcfg.election_timeout_ticks = 5u + (node_id * 2u);
    rcfg.heartbeat_interval_ticks = 2u;
    if (nc_raft_init(&broker->raft, &rcfg) != NC_RAFT_OK) {
        return NC_MQ_ERR_ARG;
    }

    return NC_MQ_OK;
}

/* --- Subscription Management --- */
static inline int nc_mq_subscribe(
    nc_mq_broker_t *broker,
    nc_mq_proto_t proto,
    const char *client_id,
    const char *filter,
    uint8_t qos,
    size_t *out_sub_id
) {
    size_t i;
    size_t flen;
    if (broker == NULL || client_id == NULL || filter == NULL) {
        return NC_MQ_ERR_ARG;
    }
    flen = strlen(filter);
    if (flen == 0u || flen >= NC_MQ_MAX_TOPIC_LEN) {
        return NC_MQ_ERR_TOPIC;
    }
    if (proto == NC_MQ_PROTO_MQTT &&
        nc_mqtt_validate_topic_filter(filter, flen) != NC_MQTT_OK) {
        return NC_MQ_ERR_TOPIC;
    }
    if (proto == NC_MQ_PROTO_NATS &&
        nc_nats_validate_subject(filter, flen, 1) != NC_NATS_OK) {
        return NC_MQ_ERR_TOPIC;
    }

    for (i = 0u; i < NC_MQ_MAX_SUBS; i++) {
        if (!broker->subs[i].active) {
            nc_mq_sub_t *s = &broker->subs[i];
            memset(s, 0, sizeof(*s));
            s->active = true;
            s->proto = proto;
            (void)nc_mq_copy_cstr(s->client_id, sizeof(s->client_id), client_id, strlen(client_id));
            s->filter_len = nc_mq_copy_cstr(s->filter, sizeof(s->filter), filter, flen);
            s->qos = (qos > 2u) ? 2u : qos;
            broker->sub_count++;
            if (out_sub_id != NULL) *out_sub_id = i;
            return NC_MQ_OK;
        }
    }
    return NC_MQ_ERR_FULL;
}

static inline int nc_mq_unsubscribe(nc_mq_broker_t *broker, size_t sub_id) {
    if (broker == NULL || sub_id >= NC_MQ_MAX_SUBS) {
        return NC_MQ_ERR_ARG;
    }
    if (!broker->subs[sub_id].active) {
        return NC_MQ_ERR_NOT_FOUND;
    }
    broker->subs[sub_id].active = false;
    if (broker->sub_count > 0u) broker->sub_count--;
    return NC_MQ_OK;
}

/* --- Kafka RecordBatch v2 Segment Append & Verify --- */
static inline int nc_mq_verify_kafka_segment(
    const nc_mq_kafka_segment_t *seg,
    nc_kafka_record_batch_t *out_batch
) {
    size_t consumed = 0u;
    int rc;
    if (seg == NULL || out_batch == NULL || seg->len == 0u) {
        return NC_MQ_ERR_ARG;
    }
    rc = nc_kafka_parse_record_batch_v2(seg->data, seg->len, out_batch, &consumed);
    if (rc == NC_KAFKA_ERR_BAD_CRC) {
        return NC_MQ_ERR_CRC;
    }
    if (rc != NC_KAFKA_OK) {
        return NC_MQ_ERR_WIRE;
    }
    return NC_MQ_OK;
}

static inline int nc_mq_flush_kafka_batch(nc_mq_broker_t *broker) {
    nc_kafka_record_input_t inputs[NC_MQ_MAX_BATCH_RECS];
    nc_kafka_record_header_t hdrs[NC_MQ_MAX_BATCH_RECS];
    const char *proto_tags[NC_MQ_MAX_BATCH_RECS];
    nc_mq_kafka_segment_t *seg;
    nc_kafka_record_batch_t parsed;
    int64_t base_ts;
    size_t out_len = 0u;
    size_t i;
    int rc;

    if (broker == NULL) return NC_MQ_ERR_ARG;
    if (broker->pending_count == 0u) return NC_MQ_OK;
    if (broker->segment_count >= NC_MQ_MAX_SEGMENTS) return NC_MQ_ERR_FULL;

    base_ts = (int64_t)broker->pending[0].hlc_ms;
    for (i = 0u; i < broker->pending_count; i++) {
        const nc_mq_pending_rec_t *p = &broker->pending[i];
        proto_tags[i] = nc_mq_proto_name((nc_mq_proto_t)p->source_proto);
        hdrs[i].key = "src_proto";
        hdrs[i].key_len = 9u;
        hdrs[i].value = (const uint8_t *)proto_tags[i];
        hdrs[i].value_len = strlen(proto_tags[i]);
        hdrs[i].value_is_null = false;

        memset(&inputs[i], 0, sizeof(inputs[i]));
        inputs[i].attributes = 0;
        inputs[i].timestamp_delta = (int64_t)p->hlc_ms - base_ts;
        inputs[i].offset_delta = (int32_t)i;
        inputs[i].key = (const uint8_t *)p->topic;
        inputs[i].key_len = p->topic_len;
        inputs[i].key_is_null = false;
        inputs[i].value = p->payload;
        inputs[i].value_len = p->payload_len;
        inputs[i].value_is_null = false;
        inputs[i].headers = &hdrs[i];
        inputs[i].header_count = 1u;
    }

    seg = &broker->segments[broker->segment_count];
    memset(seg, 0, sizeof(*seg));
    seg->base_offset = broker->pending[0].offset;

    rc = nc_kafka_build_record_batch_v2(
        seg->data, sizeof(seg->data), &out_len,
        seg->base_offset,
        0,                  /* partition_leader_epoch */
        0,                  /* attributes (uncompressed) */
        base_ts,
        (int64_t)(broker->node_id + 1u),
        0,                  /* producer_epoch */
        0,                  /* base_sequence */
        inputs,
        broker->pending_count
    );
    if (rc != NC_KAFKA_OK) {
        return NC_MQ_ERR_WIRE;
    }
    seg->len = out_len;

    rc = nc_mq_verify_kafka_segment(seg, &parsed);
    if (rc != NC_MQ_OK) {
        return rc;
    }
    seg->record_count = parsed.records_count;
    seg->crc = parsed.crc;

    (void)nc_gcounter_inc(&broker->kafka_records_cnt, broker->node_id, (uint64_t)broker->pending_count);
    broker->segment_count++;
    broker->pending_count = 0u;
    return NC_MQ_OK;
}

/* --- Cross-Protocol Message Router --- */
static inline int nc_mq_route_message(
    nc_mq_broker_t *broker,
    nc_mq_proto_t source_proto,
    const char *topic, size_t topic_len,
    const uint8_t *headers, size_t headers_len,
    const uint8_t *payload, size_t payload_len,
    uint64_t wall_ms,
    size_t *out_delivered
) {
    size_t i;
    size_t delivered = 0u;
    int rc;

    if (broker == NULL || topic == NULL || topic_len == 0u || topic_len >= NC_MQ_MAX_TOPIC_LEN) {
        return NC_MQ_ERR_ARG;
    }
    if (payload_len > NC_MQ_MAX_PAYLOAD_LEN || (payload_len > 0u && payload == NULL)) {
        return NC_MQ_ERR_ARG;
    }

    (void)nc_hlc_tick(&broker->hlc, wall_ms);
    (void)nc_gcounter_inc(&broker->published_cnt, broker->node_id, 1u);

    switch (source_proto) {
        case NC_MQ_PROTO_MQTT: broker->mqtt_in++; break;
        case NC_MQ_PROTO_NATS: broker->nats_in++; break;
        case NC_MQ_PROTO_AMQP: broker->amqp_in++; break;
        default: break;
    }

    /* Stage message for Kafka RecordBatch v2 segment */
    if (broker->pending_count >= NC_MQ_MAX_BATCH_RECS) {
        rc = nc_mq_flush_kafka_batch(broker);
        if (rc != NC_MQ_OK) return rc;
    }
    {
        nc_mq_pending_rec_t *rec = &broker->pending[broker->pending_count++];
        memset(rec, 0, sizeof(*rec));
        rec->topic_len = nc_mq_copy_cstr(rec->topic, sizeof(rec->topic), topic, topic_len);
        if (payload_len > 0u) {
            memcpy(rec->payload, payload, payload_len);
        }
        rec->payload_len = payload_len;
        rec->source_proto = (uint8_t)source_proto;
        rec->hlc_ms = broker->hlc.physical_ms;
        rec->hlc_logical = broker->hlc.logical;
        rec->offset = broker->next_kafka_offset++;
    }

    /* Fan out and bridge to all matching protocol subscribers */
    for (i = 0u; i < NC_MQ_MAX_SUBS; i++) {
        nc_mq_sub_t *sub = &broker->subs[i];
        char norm[NC_MQ_MAX_TOPIC_LEN];
        size_t norm_len;
        size_t enc_len = 0u;

        if (!sub->active) continue;
        if (!nc_mq_match_sub(sub, topic, topic_len)) continue;

        sub->last_delivery_tag++;
        sub->last_frame_len = 0u;

        if (sub->proto == NC_MQ_PROTO_MQTT) {
            nc_mqtt_publish pub;
            norm_len = nc_mq_topic_to_slashed(topic, topic_len, norm, sizeof(norm));
            memset(&pub, 0, sizeof(pub));
            pub.protocol_level = NC_MQTT_PROTO_50;
            pub.qos = sub->qos;
            pub.topic = norm;
            pub.topic_len = norm_len;
            pub.packet_id = (sub->qos > 0u) ? (uint16_t)((sub->last_delivery_tag & 0xFFFEu) | 1u) : 0u;
            pub.payload = payload;
            pub.payload_len = payload_len;
            rc = nc_mqtt_encode_publish(&pub, sub->last_frame, sizeof(sub->last_frame), &enc_len);
            if (rc == NC_MQTT_OK) {
                sub->last_frame_len = enc_len;
            }
        } else if (sub->proto == NC_MQ_PROTO_NATS) {
            norm_len = nc_mq_topic_to_dotted(topic, topic_len, norm, sizeof(norm));
            if (headers != NULL && headers_len > 0u) {
                rc = nc_nats_encode_hpub(
                    norm, norm_len, NULL, 0u,
                    headers, headers_len,
                    payload, payload_len,
                    sub->last_frame, sizeof(sub->last_frame), &enc_len
                );
            } else {
                rc = nc_nats_encode_pub(
                    norm, norm_len, NULL, 0u,
                    payload, payload_len,
                    sub->last_frame, sizeof(sub->last_frame), &enc_len
                );
            }
            if (rc == NC_NATS_OK) {
                sub->last_frame_len = enc_len;
            }
        } else if (sub->proto == NC_MQ_PROTO_AMQP) {
            nc_amqp_writer_t w;
            nc_amqp_basic_deliver_t deliv;
            nc_amqp_content_header_t chdr;
            norm_len = nc_mq_topic_to_dotted(topic, topic_len, norm, sizeof(norm));
            nc_amqp_writer_init(&w, sub->last_frame, sizeof(sub->last_frame));
            memset(&deliv, 0, sizeof(deliv));
            deliv.consumer_tag = nc_amqp_str_from_cstr(sub->client_id);
            deliv.delivery_tag = sub->last_delivery_tag;
            deliv.redelivered = false;
            deliv.exchange = nc_amqp_str_from_cstr("nc.topic");
            deliv.routing_key.data = (const uint8_t *)norm;
            deliv.routing_key.len = norm_len;
            memset(&chdr, 0, sizeof(chdr));
            chdr.body_size = (uint64_t)payload_len;
            if (nc_amqp_encode_basic_deliver(&w, 1u, &deliv) == NC_AMQP_OK &&
                nc_amqp_encode_content_header_frame(&w, 1u, &chdr) == NC_AMQP_OK &&
                nc_amqp_write_content_body_frame(&w, 1u, payload, (uint32_t)payload_len, 0u) == NC_AMQP_OK) {
                sub->last_frame_len = w.pos;
            }
        } else if (sub->proto == NC_MQ_PROTO_KAFKA) {
            size_t copy_n = (payload_len <= sizeof(sub->last_frame)) ? payload_len : sizeof(sub->last_frame);
            if (copy_n > 0u) memcpy(sub->last_frame, payload, copy_n);
            sub->last_frame_len = copy_n;
        }

        sub->delivery_count++;
        delivered++;
    }

    if (delivered > 0u) {
        (void)nc_gcounter_inc(&broker->delivered_cnt, broker->node_id, (uint64_t)delivered);
    }
    if (out_delivered != NULL) {
        *out_delivered = delivered;
    }
    return NC_MQ_OK;
}

/* --- Protocol Ingress: MQTT 5.0 PUBLISH --- */
static inline int nc_mq_ingest_mqtt(
    nc_mq_broker_t *broker,
    const uint8_t *wire, size_t wire_len,
    uint64_t wall_ms,
    size_t *out_consumed,
    size_t *out_delivered,
    uint8_t *out_puback, size_t out_puback_cap, size_t *out_puback_len
) {
    nc_mqtt_publish pub;
    size_t consumed = 0u;
    int rc;

    if (out_puback_len != NULL) *out_puback_len = 0u;
    if (broker == NULL || wire == NULL || wire_len == 0u) {
        return NC_MQ_ERR_ARG;
    }

    rc = nc_mqtt_decode_publish(wire, wire_len, NC_MQTT_PROTO_50, &pub, &consumed);
    if (rc != NC_MQTT_OK) {
        return NC_MQ_ERR_WIRE;
    }
    if (out_consumed != NULL) *out_consumed = consumed;

    if (pub.qos > 0u && out_puback != NULL && out_puback_len != NULL) {
        nc_mqtt_pub_ack ack;
        memset(&ack, 0, sizeof(ack));
        ack.protocol_level = NC_MQTT_PROTO_50;
        ack.packet_id = pub.packet_id;
        ack.reason_code = 0x00u;
        (void)nc_mqtt_encode_puback(&ack, out_puback, out_puback_cap, out_puback_len);
    }

    return nc_mq_route_message(
        broker, NC_MQ_PROTO_MQTT,
        pub.topic, pub.topic_len,
        NULL, 0u,
        pub.payload, pub.payload_len,
        wall_ms, out_delivered
    );
}

/* --- Protocol Ingress: NATS PUB / HPUB --- */
static inline int nc_mq_ingest_nats(
    nc_mq_broker_t *broker,
    const uint8_t *wire, size_t wire_len,
    uint64_t wall_ms,
    size_t *out_consumed,
    size_t *out_delivered
) {
    const uint8_t *crlf = NULL;
    size_t line_len = 0u;
    size_t i;
    const char *toks[8];
    size_t tok_lens[8];
    size_t ntoks;
    const char *subject;
    size_t subj_len;
    uint64_t hdr_bytes = 0u;
    uint64_t total_bytes = 0u;
    size_t body_start;
    size_t total_frame;
    const uint8_t *headers_ptr = NULL;
    size_t headers_len = 0u;
    const uint8_t *payload_ptr = NULL;
    size_t payload_len = 0u;
    char line_buf[512];

    if (broker == NULL || wire == NULL || wire_len == 0u) {
        return NC_MQ_ERR_ARG;
    }

    for (i = 0u; i + 1u < wire_len; i++) {
        if (wire[i] == '\r' && wire[i + 1u] == '\n') {
            crlf = wire + i;
            line_len = i;
            break;
        }
    }
    if (crlf == NULL || line_len == 0u || line_len >= sizeof(line_buf)) {
        return NC_MQ_ERR_MALFORMED;
    }

    memcpy(line_buf, wire, line_len);
    line_buf[line_len] = '\0';
    ntoks = nc_nats_split_tokens(line_buf, line_len, toks, tok_lens, 8u);
    if (ntoks < 3u) {
        return NC_MQ_ERR_MALFORMED;
    }

    subject = toks[1];
    subj_len = tok_lens[1];
    if (nc_nats_has_injection(subject, subj_len) ||
        nc_nats_validate_subject(subject, subj_len, 0) != NC_NATS_OK) {
        return NC_MQ_ERR_TOPIC;
    }

    body_start = line_len + 2u;

    if (tok_lens[0] == 3u && memcmp(toks[0], "PUB", 3u) == 0) {
        if (ntoks == 3u) {
            if (nc_nats_parse_u64(toks[2], tok_lens[2], &total_bytes) != NC_NATS_OK) {
                return NC_MQ_ERR_MALFORMED;
            }
        } else if (ntoks == 4u) {
            if (nc_nats_parse_u64(toks[3], tok_lens[3], &total_bytes) != NC_NATS_OK) {
                return NC_MQ_ERR_MALFORMED;
            }
        } else {
            return NC_MQ_ERR_MALFORMED;
        }
        payload_len = (size_t)total_bytes;
        total_frame = body_start + payload_len + 2u;
        if (total_frame > wire_len || wire[body_start + payload_len] != '\r' ||
            wire[body_start + payload_len + 1u] != '\n') {
            return NC_MQ_ERR_MALFORMED;
        }
        payload_ptr = wire + body_start;
    } else if (tok_lens[0] == 4u && memcmp(toks[0], "HPUB", 4u) == 0) {
        if (ntoks == 4u) {
            if (nc_nats_parse_u64(toks[2], tok_lens[2], &hdr_bytes) != NC_NATS_OK ||
                nc_nats_parse_u64(toks[3], tok_lens[3], &total_bytes) != NC_NATS_OK) {
                return NC_MQ_ERR_MALFORMED;
            }
        } else if (ntoks == 5u) {
            if (nc_nats_parse_u64(toks[3], tok_lens[3], &hdr_bytes) != NC_NATS_OK ||
                nc_nats_parse_u64(toks[4], tok_lens[4], &total_bytes) != NC_NATS_OK) {
                return NC_MQ_ERR_MALFORMED;
            }
        } else {
            return NC_MQ_ERR_MALFORMED;
        }
        if (hdr_bytes > total_bytes || hdr_bytes > NC_MQ_MAX_HEADERS_LEN) {
            return NC_MQ_ERR_MALFORMED;
        }
        total_frame = body_start + (size_t)total_bytes + 2u;
        if (total_frame > wire_len || wire[body_start + (size_t)total_bytes] != '\r' ||
            wire[body_start + (size_t)total_bytes + 1u] != '\n') {
            return NC_MQ_ERR_MALFORMED;
        }
        headers_ptr = wire + body_start;
        headers_len = (size_t)hdr_bytes;
        if (headers_len > 0u &&
            nc_nats_validate_header_block(headers_ptr, headers_len) != NC_NATS_OK) {
            return NC_MQ_ERR_WIRE;
        }
        payload_ptr = headers_ptr + headers_len;
        payload_len = (size_t)(total_bytes - hdr_bytes);
    } else {
        return NC_MQ_ERR_WIRE;
    }

    if (out_consumed != NULL) *out_consumed = total_frame;
    return nc_mq_route_message(
        broker, NC_MQ_PROTO_NATS,
        subject, subj_len,
        headers_ptr, headers_len,
        payload_ptr, payload_len,
        wall_ms, out_delivered
    );
}

/* --- Protocol Ingress: AMQP 0-9-1 Basic.Publish (Method + Header + Body) --- */
static inline int nc_mq_ingest_amqp(
    nc_mq_broker_t *broker,
    const uint8_t *wire, size_t wire_len,
    uint64_t wall_ms,
    size_t *out_consumed,
    size_t *out_delivered
) {
    nc_amqp_reader_t r;
    nc_amqp_frame_t f_method, f_hdr, f_body;
    nc_amqp_basic_publish_t pub;
    nc_amqp_content_header_t chdr;
    uint8_t body_acc[NC_MQ_MAX_PAYLOAD_LEN];
    size_t body_pos = 0u;
    int rc;

    if (broker == NULL || wire == NULL || wire_len == 0u) {
        return NC_MQ_ERR_ARG;
    }

    nc_amqp_reader_init(&r, wire, wire_len);

    rc = nc_amqp_read_frame(&r, &f_method, 0u);
    if (rc != NC_AMQP_OK || f_method.type != NC_AMQP_FRAME_METHOD) {
        return NC_MQ_ERR_WIRE;
    }
    rc = nc_amqp_decode_basic_publish(f_method.payload, (size_t)f_method.size, &pub);
    if (rc != NC_AMQP_OK) {
        return NC_MQ_ERR_WIRE;
    }

    rc = nc_amqp_read_frame(&r, &f_hdr, 0u);
    if (rc != NC_AMQP_OK || f_hdr.type != NC_AMQP_FRAME_HEADER) {
        return NC_MQ_ERR_WIRE;
    }
    rc = nc_amqp_decode_content_header(f_hdr.payload, (size_t)f_hdr.size, &chdr);
    if (rc != NC_AMQP_OK) {
        return NC_MQ_ERR_WIRE;
    }
    if (chdr.body_size > NC_MQ_MAX_PAYLOAD_LEN) {
        return NC_MQ_ERR_BUF_SMALL;
    }

    while (body_pos < (size_t)chdr.body_size) {
        rc = nc_amqp_read_frame(&r, &f_body, 0u);
        if (rc != NC_AMQP_OK || f_body.type != NC_AMQP_FRAME_BODY) {
            return NC_MQ_ERR_WIRE;
        }
        if (body_pos + (size_t)f_body.size > (size_t)chdr.body_size) {
            return NC_MQ_ERR_MALFORMED;
        }
        if (f_body.size > 0u) {
            memcpy(body_acc + body_pos, f_body.payload, (size_t)f_body.size);
            body_pos += (size_t)f_body.size;
        }
    }

    if (out_consumed != NULL) *out_consumed = r.pos;
    return nc_mq_route_message(
        broker, NC_MQ_PROTO_AMQP,
        (const char *)pub.routing_key.data, pub.routing_key.len,
        NULL, 0u,
        body_acc, body_pos,
        wall_ms, out_delivered
    );
}

/* --- CRDT Counter Merge + HLC Synchronization --- */
static inline int nc_mq_merge_counters(
    nc_mq_broker_t *dst,
    const nc_mq_broker_t *src,
    uint64_t wall_ms
) {
    if (dst == NULL || src == NULL) return NC_MQ_ERR_ARG;
    (void)nc_gcounter_merge(&dst->published_cnt, &src->published_cnt);
    (void)nc_gcounter_merge(&dst->delivered_cnt, &src->delivered_cnt);
    (void)nc_gcounter_merge(&dst->kafka_records_cnt, &src->kafka_records_cnt);
    (void)nc_hlc_receive(&dst->hlc, &src->hlc, wall_ms);
    return NC_MQ_OK;
}

/* --- Raft Topic Metadata Replication --- */
static inline int nc_mq_propose_topic(
    nc_mq_broker_t *broker,
    const char *topic_name,
    uint32_t partitions,
    uint64_t retention_ms,
    uint64_t *out_log_index
) {
    char cmd[NC_RAFT_MAX_CMD_SIZE];
    int n;
    nc_raft_status_t rrc;

    if (broker == NULL || topic_name == NULL || topic_name[0] == '\0') {
        return NC_MQ_ERR_ARG;
    }
    if (broker->raft.role != NC_RAFT_LEADER) {
        return NC_MQ_ERR_NOT_LEADER;
    }

    n = snprintf(cmd, sizeof(cmd), "TOPIC|%s|%u|%llu",
                 topic_name,
                 (unsigned)partitions,
                 (unsigned long long)retention_ms);
    if (n <= 0 || (size_t)n >= sizeof(cmd)) {
        return NC_MQ_ERR_BUF_SMALL;
    }

    rrc = nc_raft_propose(&broker->raft, (const uint8_t *)cmd, (uint32_t)n, out_log_index);
    return (rrc == NC_RAFT_OK) ? NC_MQ_OK : NC_MQ_ERR_FULL;
}

static inline size_t nc_mq_apply_committed_raft(nc_mq_broker_t *broker) {
    nc_raft_entry_t entry;
    size_t applied = 0u;

    if (broker == NULL) return 0u;

    while (nc_raft_next_applied(&broker->raft, &entry)) {
        char buf[NC_RAFT_MAX_CMD_SIZE + 1u];
        char *p1, *p2, *p3;
        char name[NC_MQ_MAX_TOPIC_LEN];
        uint32_t parts = 1u;
        uint64_t ret = 0u;
        size_t i;
        bool updated = false;

        if (entry.cmd_len == 0u || entry.cmd_len > NC_RAFT_MAX_CMD_SIZE) continue;
        memcpy(buf, entry.cmd_data, entry.cmd_len);
        buf[entry.cmd_len] = '\0';

        if (strncmp(buf, "TOPIC|", 6u) != 0) continue;
        p1 = buf + 6u;
        p2 = strchr(p1, '|');
        if (p2 == NULL) continue;
        *p2++ = '\0';
        p3 = strchr(p2, '|');
        if (p3 == NULL) continue;
        *p3++ = '\0';

        (void)nc_mq_copy_cstr(name, sizeof(name), p1, strlen(p1));
        parts = (uint32_t)strtoul(p2, NULL, 10);
        ret = (uint64_t)strtoull(p3, NULL, 10);

        for (i = 0u; i < NC_MQ_MAX_TOPICS; i++) {
            if (broker->topics[i].active && strcmp(broker->topics[i].name, name) == 0) {
                broker->topics[i].partitions = parts;
                broker->topics[i].retention_ms = ret;
                updated = true;
                break;
            }
        }
        if (!updated && broker->topic_count < NC_MQ_MAX_TOPICS) {
            for (i = 0u; i < NC_MQ_MAX_TOPICS; i++) {
                if (!broker->topics[i].active) {
                    nc_mq_topic_meta_t *t = &broker->topics[i];
                    memset(t, 0, sizeof(*t));
                    t->active = true;
                    t->name_len = nc_mq_copy_cstr(t->name, sizeof(t->name), name, strlen(name));
                    t->partitions = parts;
                    t->retention_ms = ret;
                    t->created_hlc_ms = broker->hlc.physical_ms;
                    t->created_hlc_logical = broker->hlc.logical;
                    broker->topic_count++;
                    break;
                }
            }
        }
        applied++;
    }
    return applied;
}

static inline size_t nc_mq_raft_pump_cluster(nc_mq_broker_t *brokers, size_t count) {
    size_t moved = 0u;
    size_t i;
    nc_raft_msg_t msg;

    if (brokers == NULL || count == 0u) return 0u;

    for (i = 0u; i < count; i++) {
        while (nc_raft_outbox_pop(&brokers[i].raft, &msg) == NC_RAFT_OK) {
            if (msg.to_id < count) {
                (void)nc_raft_step(&brokers[msg.to_id].raft, &msg);
                moved++;
            }
        }
    }
    for (i = 0u; i < count; i++) {
        (void)nc_mq_apply_committed_raft(&brokers[i]);
    }
    return moved;
}

static inline const nc_mq_topic_meta_t *nc_mq_find_topic(
    const nc_mq_broker_t *broker,
    const char *name
) {
    size_t i;
    if (broker == NULL || name == NULL) return NULL;
    for (i = 0u; i < NC_MQ_MAX_TOPICS; i++) {
        if (broker->topics[i].active && strcmp(broker->topics[i].name, name) == 0) {
            return &broker->topics[i];
        }
    }
    return NULL;
}

#ifdef __cplusplus
}
#endif

#endif /* NC_MQ_BROKER_H */
