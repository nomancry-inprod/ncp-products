/* nc-searchd — Hybrid Full-Text BM25 + Geospatial Discovery HTTP Server & CLI.
 *
 * Usage:
 *   nc-searchd --self-test
 *   nc-searchd --port <N> [--data-dir <path>]
 *
 * Endpoints (when running with --port <N>):
 *   GET    /health
 *   GET    /search?q=...&mode=or|and&fuzzy=1&facets=category,tag&lat=...&lon=...&radius_m=...&limit=...&subject=...&region=...
 *   POST   /docs       {"doc_id":1,"title":"...","body":"...","category":"...","tags":"a,b","lat":13.75,"lon":100.50}
 *   DELETE /docs/<id>
 *   GET    /flags/eval?subject=...&region=...
 *
 * Strict ISO C99, zero external dependencies, NO -lm required.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include "searchd_core.h"

#define SEARCHD_MAX_REQ_BUF  65536u
#define SEARCHD_MAX_RESP_BUF 131072u

static volatile sig_atomic_t g_stop = 0;

static void handle_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

/* ============================================================================
 * Minimal query-string & URL-decoding helpers
 * ============================================================================ */
static int hex_digit_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static size_t url_decode(const char* src, size_t src_len, char* dst, size_t dst_cap) {
    size_t i = 0u, o = 0u;
    if (!dst || dst_cap == 0u) return 0u;
    while (i < src_len && o + 1u < dst_cap) {
        if (src[i] == '+') {
            dst[o++] = ' ';
            i++;
        } else if (src[i] == '%' && i + 2u < src_len) {
            int hi = hex_digit_val(src[i + 1u]);
            int lo = hex_digit_val(src[i + 2u]);
            if (hi >= 0 && lo >= 0) {
                dst[o++] = (char)((hi << 4) | lo);
                i += 3u;
            } else {
                dst[o++] = src[i++];
            }
        } else {
            dst[o++] = src[i++];
        }
    }
    dst[o] = '\0';
    return o;
}

static bool query_get_param(
    const char* qs,
    const char* key,
    char* out,
    size_t out_cap
) {
    size_t klen;
    const char* p = qs;
    if (!qs || !key || !out || out_cap == 0u) return false;
    klen = strlen(key);
    while (*p != '\0') {
        const char* eq = NULL;
        const char* amp = p;
        while (*amp != '\0' && *amp != '&') {
            if (*amp == '=' && !eq) eq = amp;
            amp++;
        }
        if (eq && (size_t)(eq - p) == klen && strncmp(p, key, klen) == 0) {
            (void)url_decode(eq + 1, (size_t)(amp - (eq + 1)), out, out_cap);
            return true;
        }
        p = (*amp == '&') ? (amp + 1) : amp;
    }
    return false;
}

static bool parse_strict_double(const char* s, double* out) {
    char* endp = NULL;
    double v;
    if (!s || s[0] == '\0' || !out) return false;
    errno = 0;
    v = strtod(s, &endp);
    if (errno != 0 || endp == s || *endp != '\0') return false;
    *out = v;
    return true;
}

static bool parse_strict_u64(const char* s, uint64_t* out) {
    char* endp = NULL;
    unsigned long long v;
    if (!s || s[0] == '\0' || s[0] == '-' || !out) return false;
    errno = 0;
    v = strtoull(s, &endp, 10);
    if (errno != 0 || endp == s || *endp != '\0') return false;
    *out = (uint64_t)v;
    return true;
}

/* ============================================================================
 * HTTP response writer
 * ============================================================================ */
static void send_all(int fd, const char* data, size_t len) {
    size_t sent = 0u;
    while (sent < len) {
        ssize_t n = send(fd, data + sent, len - sent, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        sent += (size_t)n;
    }
}

static void send_http(int fd, int status, const char* reason, const char* content_type, const char* body, size_t body_len) {
    char hdr[512];
    int hlen = snprintf(
        hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "X-Powered-By: nc-searchd\r\n"
        "\r\n",
        status, reason, content_type, body_len);
    if (hlen > 0) {
        send_all(fd, hdr, (size_t)hlen);
        if (body_len > 0u) {
            send_all(fd, body, body_len);
        }
    }
}

static void send_problem(int fd, int status, const char* reason, const char* type_uri, const char* title, const char* detail, const char* instance) {
    char buf[NC_SEARCHD_PROBLEM_BUF_SIZE];
    size_t len = 0u;
    (void)nc_searchd_format_problem_json(
        status, type_uri, title, detail, instance, buf, sizeof(buf), &len);
    send_http(fd, status, reason, NC_JSP_PROBLEM_MEDIA_TYPE, buf, strlen(buf));
}

/* ============================================================================
 * Request dispatcher
 * ============================================================================ */
static void handle_client(int fd, nc_searchd_t* sd, const char* data_dir) {
    char* req = (char*)calloc(1u, SEARCHD_MAX_REQ_BUF + 1u);
    char* resp = NULL;
    size_t total_read = 0u;
    const char* hdr_end = NULL;
    size_t content_len = 0u;
    char method[16];
    char target[2048];
    char path[1024];
    const char* qs = "";
    const char* body = "";

    if (!req) {
        close(fd);
        return;
    }

    while (total_read < SEARCHD_MAX_REQ_BUF) {
        ssize_t n = recv(fd, req + total_read, SEARCHD_MAX_REQ_BUF - total_read, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        total_read += (size_t)n;
        req[total_read] = '\0';
        hdr_end = strstr(req, "\r\n\r\n");
        if (hdr_end) {
            const char* cl = strstr(req, "Content-Length:");
            if (!cl) cl = strstr(req, "content-length:");
            if (cl && cl < hdr_end) {
                content_len = (size_t)strtoul(cl + 15, NULL, 10);
            }
            if (total_read >= (size_t)((hdr_end + 4) - req) + content_len) {
                break;
            }
        }
    }

    if (total_read == 0u || !hdr_end) {
        send_problem(fd, 400, "Bad Request", "urn:nc:searchd:malformed-http",
                     "Malformed HTTP Request", "Could not parse HTTP request headers.", "/");
        free(req);
        close(fd);
        return;
    }

    method[0] = '\0';
    target[0] = '\0';
    if (sscanf(req, "%15s %2047s", method, target) != 2) {
        send_problem(fd, 400, "Bad Request", "urn:nc:searchd:malformed-http",
                     "Malformed Request Line", "Expected METHOD TARGET HTTP/1.1.", "/");
        free(req);
        close(fd);
        return;
    }

    if (nc_http_path_has_traversal(target)) {
        send_problem(fd, 400, "Bad Request", "urn:nc:searchd:invalid-path",
                     "Invalid Path", "Path traversal sequences are not permitted.", target);
        free(req);
        close(fd);
        return;
    }

    {
        const char* qmark = strchr(target, '?');
        if (qmark) {
            size_t plen = (size_t)(qmark - target);
            if (plen >= sizeof(path)) plen = sizeof(path) - 1u;
            memcpy(path, target, plen);
            path[plen] = '\0';
            qs = qmark + 1;
        } else {
            nc_searchd__str_copy(path, sizeof(path), target);
        }
    }
    body = hdr_end + 4;

    resp = (char*)calloc(1u, SEARCHD_MAX_RESP_BUF);
    if (!resp) {
        send_problem(fd, 500, "Internal Server Error", "urn:nc:searchd:oom",
                     "Out of Memory", "Server failed to allocate response buffer.", path);
        free(req);
        close(fd);
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/health") == 0) {
        int n = snprintf(resp, SEARCHD_MAX_RESP_BUF,
                         "{\"status\":\"ok\",\"service\":\"nc-searchd\","
                         "\"docs\":%zu,\"geohash_precision\":%d}",
                         nc_searchd_count(sd), sd->geohash_precision);
        if (n > 0) send_http(fd, 200, "OK", "application/json", resp, (size_t)n);
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/flags/eval") == 0) {
        char subject[NC_FF_MAX_ID] = "anon";
        char region[NC_FF_MAX_VAL] = "";
        char tier[NC_FF_MAX_VAL] = "";
        nc_searchd_weights_t w;
        int n;
        (void)query_get_param(qs, "subject", subject, sizeof(subject));
        (void)query_get_param(qs, "region", region, sizeof(region));
        (void)query_get_param(qs, "tier", tier, sizeof(tier));
        nc_searchd_resolve_weights(sd, subject, region, tier, NULL, &w);
        n = snprintf(resp, SEARCHD_MAX_RESP_BUF,
                     "{\"flag\":\"%s\",\"subject\":\"%s\",\"variant\":\"%s\","
                     "\"reason\":\"%s\",\"bucket_bps\":%u,"
                     "\"text_weight\":%.4f,\"geo_weight\":%.4f,\"decay_scale_m\":%.2f}",
                     NC_SEARCHD_FLAG_KEY, subject, w.variant,
                     nc_ff_reason_name(w.reason), (unsigned)w.bucket_bps,
                     w.text_weight, w.geo_weight, w.decay_scale_m);
        if (n > 0) send_http(fd, 200, "OK", "application/json", resp, (size_t)n);
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/search") == 0) {
        char qbuf[512] = "";
        char modebuf[16] = "or";
        char fuzzybuf[16] = "";
        char facetsbuf[64] = "";
        char latbuf[64] = "";
        char lonbuf[64] = "";
        char radbuf[64] = "";
        char limbuf[32] = "";
        char subject[NC_FF_MAX_ID] = "anon";
        char region[NC_FF_MAX_VAL] = "";
        char tier[NC_FF_MAX_VAL] = "";
        char appver[NC_FF_MAX_VAL] = "";
        char prob[NC_SEARCHD_PROBLEM_BUF_SIZE];
        nc_searchd_query_t q;
        nc_searchd_weights_t weights;
        nc_searchd_facets_t facets;
        nc_searchd_hit_t* hits = NULL;
        size_t total = 0u, max_hits;
        int n;

        memset(&q, 0, sizeof(q));
        memset(&facets, 0, sizeof(facets));
        (void)query_get_param(qs, "q", qbuf, sizeof(qbuf));
        (void)query_get_param(qs, "mode", modebuf, sizeof(modebuf));
        (void)query_get_param(qs, "fuzzy", fuzzybuf, sizeof(fuzzybuf));
        (void)query_get_param(qs, "facets", facetsbuf, sizeof(facetsbuf));
        (void)query_get_param(qs, "subject", subject, sizeof(subject));
        (void)query_get_param(qs, "region", region, sizeof(region));
        (void)query_get_param(qs, "tier", tier, sizeof(tier));
        (void)query_get_param(qs, "app_version", appver, sizeof(appver));

        q.query = qbuf;
        q.mode = (strcmp(modebuf, "and") == 0 || strcmp(modebuf, "AND") == 0)
                     ? NC_BM25_MODE_AND : NC_BM25_MODE_OR;
        q.fuzzy = (strcmp(fuzzybuf, "1") == 0 || strcmp(fuzzybuf, "true") == 0);
        q.facets = facetsbuf[0] != '\0' ? facetsbuf : NULL;
        q.subject_key = subject;
        q.region = region;
        q.tier = tier;
        q.app_version = appver;
        q.limit = 20u;

        if (query_get_param(qs, "limit", limbuf, sizeof(limbuf))) {
            uint64_t lim = 20u;
            if (parse_strict_u64(limbuf, &lim) && lim > 0u) {
                q.limit = (size_t)(lim > 200u ? 200u : lim);
            }
        }

        {
            bool has_lat = query_get_param(qs, "lat", latbuf, sizeof(latbuf));
            bool has_lon = query_get_param(qs, "lon", lonbuf, sizeof(lonbuf));
            bool has_rad = query_get_param(qs, "radius_m", radbuf, sizeof(radbuf));
            if (has_lat || has_lon || has_rad) {
                double lat = 0.0, lon = 0.0, rad = 5000.0;
                if (!has_lat || !has_lon ||
                    !parse_strict_double(latbuf, &lat) ||
                    !parse_strict_double(lonbuf, &lon)) {
                    send_problem(fd, 400, "Bad Request",
                                 "urn:nc:searchd:invalid-coordinates",
                                 "Invalid Coordinates",
                                 "Both lat and lon must be valid decimal numbers.",
                                 path);
                    goto done;
                }
                if (has_rad && !parse_strict_double(radbuf, &rad)) {
                    send_problem(fd, 400, "Bad Request",
                                 "urn:nc:searchd:invalid-radius",
                                 "Invalid Radius",
                                 "radius_m must be a valid decimal number.",
                                 path);
                    goto done;
                }
                q.has_geo = true;
                q.lat = lat;
                q.lon = lon;
                q.radius_m = rad;
            }
        }

        max_hits = q.limit;
        hits = (nc_searchd_hit_t*)calloc(max_hits, sizeof(nc_searchd_hit_t));
        if (!hits) {
            send_problem(fd, 500, "Internal Server Error", "urn:nc:searchd:oom",
                         "Out of Memory", "Failed to allocate hits buffer.", path);
            goto done;
        }

        n = nc_searchd_search_ex(sd, &q, hits, max_hits, &total, &weights,
                                     q.facets ? &facets : NULL, prob, sizeof(prob));
        if (n < 0) {
            free(hits);
            send_http(fd, 400, "Bad Request", NC_JSP_PROBLEM_MEDIA_TYPE, prob, strlen(prob));
            goto done;
        }

        {
            size_t out_len = 0u;
            int frc = nc_searchd_format_results_json_ex(
                &q, &weights, q.facets ? &facets : NULL,
                hits, (size_t)n, total, resp, SEARCHD_MAX_RESP_BUF, &out_len);
            free(hits);
            if (frc != NC_SEARCHD_OK) {
                send_problem(fd, 500, "Internal Server Error",
                             "urn:nc:searchd:response-overflow",
                             "Response Too Large", "Search response exceeded buffer.", path);
            } else {
                send_http(fd, 200, "OK", "application/json", resp, strlen(resp));
            }
        }
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/docs") == 0) {
        nc_jsp_value_t* root = NULL;
        nc_jsp_parse_error_t perr;
        nc_jsp_status_t pst = nc_jsp_parse(body, &root, &perr);
        if (pst != NC_JSP_OK || !root || root->type != NC_JSP_OBJECT) {
            if (root) nc_jsp_value_free(root);
            send_problem(fd, 400, "Bad Request", "urn:nc:searchd:invalid-json",
                         "Invalid JSON", "Expected a JSON object describing the document.", path);
            goto done;
        }
        {
            nc_jsp_value_t* v_id = nc_jsp_object_get(root, "doc_id");
            nc_jsp_value_t* v_title = nc_jsp_object_get(root, "title");
            nc_jsp_value_t* v_body = nc_jsp_object_get(root, "body");
            nc_jsp_value_t* v_cat = nc_jsp_object_get(root, "category");
            nc_jsp_value_t* v_tags = nc_jsp_object_get(root, "tags");
            nc_jsp_value_t* v_lat = nc_jsp_object_get(root, "lat");
            nc_jsp_value_t* v_lon = nc_jsp_object_get(root, "lon");
            const char* cat_s = (v_cat && v_cat->type == NC_JSP_STRING) ? v_cat->as.string.data : "";
            const char* tags_s = (v_tags && v_tags->type == NC_JSP_STRING) ? v_tags->as.string.data : "";
            uint64_t doc_id;
            double lat, lon;
            int rc;
            const nc_searchd_doc_t* saved;

            if (!v_id || v_id->type != NC_JSP_NUMBER || !v_id->as.number.is_int_repr ||
                v_id->as.number.int_value < 0 ||
                !v_title || v_title->type != NC_JSP_STRING ||
                !v_body || v_body->type != NC_JSP_STRING ||
                !v_lat || v_lat->type != NC_JSP_NUMBER ||
                !v_lon || v_lon->type != NC_JSP_NUMBER) {
                nc_jsp_value_free(root);
                send_problem(fd, 400, "Bad Request", "urn:nc:searchd:invalid-document",
                             "Invalid Document",
                             "Required fields: doc_id (uint), title (string), body (string), lat (number), lon (number).",
                             path);
                goto done;
            }
            doc_id = (uint64_t)v_id->as.number.int_value;
            lat = v_lat->as.number.value;
            lon = v_lon->as.number.value;
            rc = nc_searchd_upsert_ex(sd, doc_id, v_title->as.string.data,
                                          v_body->as.string.data, cat_s, tags_s, lat, lon);
            nc_jsp_value_free(root);
            if (rc == NC_SEARCHD_ERR_BAD_GEO) {
                send_problem(fd, 400, "Bad Request",
                             "urn:nc:searchd:invalid-coordinates",
                             "Invalid Coordinates",
                             "Latitude must be in [-90, 90] and longitude must be in [-180, 180].",
                             path);
                goto done;
            }
            if (rc != NC_SEARCHD_OK) {
                send_problem(fd, 500, "Internal Server Error", "urn:nc:searchd:index-error",
                             "Indexing Error", "Failed to index document.", path);
                goto done;
            }
            if (data_dir && data_dir[0] != '\0') {
                (void)nc_searchd_snapshot_save(sd, data_dir);
            }
            saved = nc_searchd_get(sd, doc_id);
            {
                int n = snprintf(resp, SEARCHD_MAX_RESP_BUF,
                                 "{\"status\":\"indexed\",\"doc_id\":%llu,\"geohash\":\"%s\"}",
                                 (unsigned long long)doc_id, saved ? saved->geohash : "");
                if (n > 0) send_http(fd, 201, "Created", "application/json", resp, (size_t)n);
            }
        }
    } else if (strcmp(method, "DELETE") == 0 && strncmp(path, "/docs/", 6u) == 0) {
        uint64_t doc_id = 0u;
        if (!parse_strict_u64(path + 6, &doc_id)) {
            send_problem(fd, 400, "Bad Request", "urn:nc:searchd:invalid-doc-id",
                         "Invalid Document ID", "Expected numeric doc_id in /docs/<id>.", path);
        } else if (nc_searchd_remove(sd, doc_id) == NC_SEARCHD_ERR_NOTFOUND) {
            send_problem(fd, 404, "Not Found", "urn:nc:searchd:not-found",
                         "Document Not Found", "No active document matches the requested doc_id.", path);
        } else {
            int n;
            if (data_dir && data_dir[0] != '\0') {
                (void)nc_searchd_snapshot_save(sd, data_dir);
            }
            n = snprintf(resp, SEARCHD_MAX_RESP_BUF,
                         "{\"status\":\"deleted\",\"doc_id\":%llu}",
                         (unsigned long long)doc_id);
            if (n > 0) send_http(fd, 200, "OK", "application/json", resp, (size_t)n);
        }
    } else {
        send_problem(fd, 404, "Not Found", "urn:nc:searchd:route-not-found",
                     "Not Found", "Unknown endpoint.", path);
    }

done:
    free(resp);
    free(req);
    close(fd);
}

/* ============================================================================
 * Self-test mode (--self-test)
 * ============================================================================ */
static int run_self_test(void) {
    nc_searchd_t sd;
    nc_searchd_query_t q;
    nc_searchd_hit_t hits[16];
    nc_searchd_weights_t w;
    char prob[NC_SEARCHD_PROBLEM_BUF_SIZE];
    char json[16384];
    size_t total = 0u, jlen = 0u;
    int n;

    if (nc_searchd_init(&sd, 7) != NC_SEARCHD_OK) {
        fprintf(stderr, "FAIL: init\n");
        return 1;
    }
    if (nc_searchd_load_demo_data(&sd) != NC_SEARCHD_OK) {
        fprintf(stderr, "FAIL: load_demo_data\n");
        nc_searchd_free(&sd);
        return 1;
    }

    /* 1. Hybrid BM25 + Geo search near Ari, Bangkok */
    memset(&q, 0, sizeof(q));
    q.query = "espresso";
    q.mode = NC_BM25_MODE_OR;
    q.has_geo = true;
    q.lat = 13.7796;
    q.lon = 100.5446;
    q.radius_m = 6000.0;
    q.limit = 5u;
    q.subject_key = "selftest-user";

    n = nc_searchd_search(&sd, &q, hits, 16u, &total, &w, prob, sizeof(prob));
    if (n <= 0 || hits[0].doc_id != 101u) {
        fprintf(stderr, "FAIL: expected Ari Espresso Bar (101) first, got n=%d\n", n);
        nc_searchd_free(&sd);
        return 1;
    }
    /* Shibuya (108) must be excluded by 6km radius filter */
    {
        int i;
        for (i = 0; i < n; i++) {
            if (hits[i].doc_id == 108u) {
                fprintf(stderr, "FAIL: out-of-radius doc 108 leaked\n");
                nc_searchd_free(&sd);
                return 1;
            }
        }
    }

    if (nc_searchd_format_results_json(&q, &w, hits, (size_t)n, total,
                                           json, sizeof(json), &jlen) != NC_SEARCHD_OK) {
        fprintf(stderr, "FAIL: format_results_json\n");
        nc_searchd_free(&sd);
        return 1;
    }
    {
        nc_jsp_value_t* parsed = NULL;
        nc_jsp_parse_error_t err;
        if (nc_jsp_parse(json, &parsed, &err) != NC_JSP_OK || !parsed) {
            fprintf(stderr, "FAIL: emitted JSON failed strict parse\n");
            nc_searchd_free(&sd);
            return 1;
        }
        nc_jsp_value_free(parsed);
    }

    /* 2. Bad coordinates must return RFC 9457 Problem Details */
    q.lat = 123.45;
    n = nc_searchd_search(&sd, &q, hits, 16u, &total, &w, prob, sizeof(prob));
    if (n != NC_SEARCHD_ERR_BAD_GEO || strstr(prob, "\"status\":400") == NULL) {
        fprintf(stderr, "FAIL: bad geo did not return RFC 9457 400 problem\n");
        nc_searchd_free(&sd);
        return 1;
    }

    printf("nc-searchd self-test PASS (docs=%zu, variant=%s, top_hit=%llu, geohash=%s, dist_m=%.1f)\n",
           nc_searchd_count(&sd), w.variant,
           (unsigned long long)hits[0].doc_id, hits[0].geohash, hits[0].distance_m);

    nc_searchd_free(&sd);
    return 0;
}

/* ============================================================================
 * Server loop
 * ============================================================================ */
static int run_server(int port, const char* data_dir) {
    nc_searchd_t sd;
    int srv_fd, opt = 1;
    struct sockaddr_in addr;

    if (port <= 0 || port > 65535) {
        fprintf(stderr, "Invalid port: %d\n", port);
        return 1;
    }

    if (nc_searchd_init(&sd, 7) != NC_SEARCHD_OK) {
        fprintf(stderr, "Failed to initialize nc-searchd\n");
        return 1;
    }

    if (data_dir && data_dir[0] != '\0') {
        int lrc = nc_searchd_snapshot_load(&sd, data_dir);
        if (lrc == NC_SEARCHD_ERR_NOTFOUND) {
            if (nc_searchd_load_demo_data(&sd) != NC_SEARCHD_OK ||
                nc_searchd_snapshot_save(&sd, data_dir) != NC_SEARCHD_OK) {
                fprintf(stderr, "Failed to seed and persist initial snapshot\n");
                nc_searchd_free(&sd);
                return 1;
            }
        } else if (lrc != NC_SEARCHD_OK) {
            fprintf(stderr, "Failed to load snapshot from %s (err=%d)\n", data_dir, lrc);
            nc_searchd_free(&sd);
            return 1;
        }
    } else if (nc_searchd_load_demo_data(&sd) != NC_SEARCHD_OK) {
        fprintf(stderr, "Failed to load demo data\n");
        nc_searchd_free(&sd);
        return 1;
    }

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    srv_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (srv_fd < 0) {
        perror("socket");
        nc_searchd_free(&sd);
        return 1;
    }
    (void)setsockopt(srv_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    if (bind(srv_fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(srv_fd);
        nc_searchd_free(&sd);
        return 1;
    }
    if (listen(srv_fd, 64) < 0) {
        perror("listen");
        close(srv_fd);
        nc_searchd_free(&sd);
        return 1;
    }

    printf("nc-searchd listening on http://127.0.0.1:%d (docs=%zu%s%s)\n",
           port, nc_searchd_count(&sd),
           data_dir ? ", data_dir=" : "",
           data_dir ? data_dir : "");
    fflush(stdout);

    while (!g_stop) {
        int cfd = accept(srv_fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        handle_client(cfd, &sd, data_dir);
    }

    if (data_dir && data_dir[0] != '\0') {
        (void)nc_searchd_snapshot_save(&sd, data_dir);
    }
    close(srv_fd);
    nc_searchd_free(&sd);
    return 0;
}

int main(int argc, char** argv) {
    int i;
    int port = 8080;
    const char* data_dir = NULL;
    bool self_test = false;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--self-test") == 0) {
            self_test = true;
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--data-dir") == 0 && i + 1 < argc) {
            data_dir = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: %s [--self-test] [--port <N>] [--data-dir <path>]\n", argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            return 1;
        }
    }

    if (self_test) {
        return run_self_test();
    }
    return run_server(port, data_dir);
}
