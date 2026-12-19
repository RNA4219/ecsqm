/*
 * SPDX-License-Identifier: LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 R_N_A (Original developer: RNA4219)
 *
 * Stage 5 & Unified CLI (C11 Native):
 *   - Zero-Dependency Native Winsock2 / POSIX Socket HTTP/1.1 Local LLM Batch Runner (`local-batch`)
 *     with C11 WAL Resumable Checkpointing, Context Safety Floor, Safe Leading `<think>` Stripper,
 *     and Genuine Bidirectional A/B & B/A Position-Swap Neutralization
 *   - Canonical `ecsqm.report.v1` JSON Envelope Emitter & All 15 CLI Subcommands
 */
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <netdb.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#include "ecsqm.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double monotonic_ms(void) {
#ifdef _WIN32
    LARGE_INTEGER freq, now;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&now);
    return ((double)now.QuadPart * 1000.0) / (double)freq.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1.0e6;
#endif
}

/* ---------------- Native Zero-Dependency HTTP/1.1 POST Client ---------------- */

static bool parse_http_url(const char *url, char *host, size_t hcap, char *port, size_t pcap, char *path_pref, size_t path_cap) {
    if (!url || !*url) return false;
    const char *p = url;
    if (strncmp(p, "http://", 7) == 0) p += 7;
    const char *slash = strchr(p, '/');
    size_t hostport_len = slash ? (size_t)(slash - p) : strlen(p);
    if (hostport_len == 0) return false;

    if (p[0] == '[') {
        const char *rb = memchr(p, ']', hostport_len);
        if (!rb) return false;
        size_t hl = (size_t)(rb - (p + 1));
        if (hl == 0 || hl >= hcap) return false;
        memcpy(host, p + 1, hl); host[hl] = '\0';
        if ((size_t)(rb + 1 - p) < hostport_len && rb[1] == ':') {
            size_t pl = hostport_len - (size_t)(rb + 2 - p);
            if (pl == 0 || pl >= pcap) return false;
            memcpy(port, rb + 2, pl); port[pl] = '\0';
        } else {
            snprintf(port, pcap, "80");
        }
    } else {
        const char *colon = memchr(p, ':', hostport_len);
        if (colon) {
            size_t hl = (size_t)(colon - p);
            size_t pl = hostport_len - hl - 1;
            if (hl == 0 || hl >= hcap || pl == 0 || pl >= pcap) return false;
            memcpy(host, p, hl); host[hl] = '\0';
            memcpy(port, colon + 1, pl); port[pl] = '\0';
        } else {
            if (hostport_len >= hcap) return false;
            memcpy(host, p, hostport_len); host[hostport_len] = '\0';
            snprintf(port, pcap, "80");
        }
    }
    if (slash) {
        int rc = snprintf(path_pref, path_cap, "%s", slash);
        if (rc < 0 || (size_t)rc >= path_cap) return false;
        size_t l = strlen(path_pref);
        while (l > 0 && path_pref[l - 1] == '/') path_pref[--l] = '\0';
    } else {
        snprintf(path_pref, path_cap, "/v1");
    }
    return true;
}

static bool header_has_chunked_te(const char *hdr_start, const char *hdr_end) {
    const char *p = hdr_start;
    while (p < hdr_end) {
        const char *eol = strstr(p, "\r\n");
        if (!eol || eol > hdr_end) eol = hdr_end;
        size_t llen = (size_t)(eol - p);
        if (llen >= 18) {
            bool match_te = true;
            const char *te = "transfer-encoding:";
            for (size_t i = 0; i < 18; ++i) {
                if (tolower((unsigned char)p[i]) != te[i]) { match_te = false; break; }
            }
            if (match_te) {
                for (size_t i = 18; i + 7 <= llen; ++i) {
                    const char *ck = "chunked";
                    bool m = true;
                    for (size_t k = 0; k < 7; ++k) {
                        if (tolower((unsigned char)p[i + k]) != ck[k]) { m = false; break; }
                    }
                    if (m) return true;
                }
            }
        }
        p = (eol < hdr_end) ? (eol + 2) : hdr_end;
    }
    return false;
}

static int native_http_post_json(
    const char *base_url,
    const char *subpath,
    const char *json_body,
    size_t body_len,
    ecsqm_buf_t *resp_body,
    double *out_latency_ms
) {
    char host[128], port[16], prefix[256];
    if (!parse_http_url(base_url, host, sizeof(host), port, sizeof(port), prefix, sizeof(prefix))) return -1;

#ifdef _WIN32
    static bool wsa_ready = false;
    if (!wsa_ready) {
        WSADATA wd;
        if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) return -1;
        wsa_ready = true;
    }
#endif

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) return -1;

    double t0 = monotonic_ms();
#ifdef _WIN32
    SOCKET sock = INVALID_SOCKET;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        SOCKET s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        DWORD tv_ms = 120000;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv_ms, sizeof(tv_ms));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv_ms, sizeof(tv_ms));
        if (connect(s, ai->ai_addr, (int)ai->ai_addrlen) == 0) { sock = s; break; }
        closesocket(s);
    }
    freeaddrinfo(res);
    if (sock == INVALID_SOCKET) return -1;
#else
    int sock = -1;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        int s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s < 0) continue;
        struct timeval tv = { 120, 0 };
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#ifdef SO_NOSIGPIPE
        int one = 1;
        setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
        if (connect(s, ai->ai_addr, ai->ai_addrlen) == 0) { sock = s; break; }
        close(s);
    }
    freeaddrinfo(res);
    if (sock < 0) return -1;
#endif

    ecsqm_buf_t req;
    ecsqm_buf_init(&req);
    ecsqm_buf_printf(&req,
        "POST %s%s HTTP/1.1\r\n"
        "Host: %s:%s\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n\r\n",
        prefix, subpath, host, port, body_len);
    if (!ecsqm_buf_append(&req, json_body, body_len)) {
        ecsqm_buf_free(&req);
#ifdef _WIN32
        closesocket(sock);
#else
        close(sock);
#endif
        return -1;
    }

    size_t sent = 0;
    while (sent < req.len) {
        size_t chunk = req.len - sent;
#ifdef _WIN32
        if (chunk > (size_t)INT_MAX) chunk = (size_t)INT_MAX;
        int n = send(sock, req.data + sent, (int)chunk, 0);
#else
        int sflags = 0;
#ifdef MSG_NOSIGNAL
        sflags |= MSG_NOSIGNAL;
#endif
        ssize_t n = send(sock, req.data + sent, chunk, sflags);
        if (n < 0 && errno == EINTR) continue;
#endif
        if (n <= 0) break;
        sent += (size_t)n;
    }
    bool full_sent = (sent == req.len);
    ecsqm_buf_free(&req);
    if (!full_sent) {
#ifdef _WIN32
        closesocket(sock);
#else
        close(sock);
#endif
        return -1;
    }

    ecsqm_buf_t raw;
    ecsqm_buf_init(&raw);
    char rbuf[4096];
    while (true) {
#ifdef _WIN32
        int n = recv(sock, rbuf, sizeof(rbuf), 0);
#else
        ssize_t n = recv(sock, rbuf, sizeof(rbuf), 0);
        if (n < 0 && errno == EINTR) continue;
#endif
        if (n <= 0) break;
        if (!ecsqm_buf_append(&raw, rbuf, (size_t)n)) {
            ecsqm_buf_free(&raw);
#ifdef _WIN32
            closesocket(sock);
#else
            close(sock);
#endif
            return -1;
        }
    }
#ifdef _WIN32
    closesocket(sock);
#else
    close(sock);
#endif
    if (out_latency_ms) *out_latency_ms = monotonic_ms() - t0;

    if (!raw.data || raw.len < 12 || strncmp(raw.data, "HTTP/1.", 7) != 0 || memchr(raw.data, '\0', raw.len) != NULL) {
        ecsqm_buf_free(&raw);
        return -1;
    }
    const char *resp_start = raw.data;
    int status_code = atoi(resp_start + 9);
    const char *hdr_end = strstr(resp_start, "\r\n\r\n");
    if (!hdr_end) { ecsqm_buf_free(&raw); return -1; }
    /* Handle interim HTTP/1.1 100 Continue headers cleanly */
    while (status_code == 100 && strncmp(hdr_end + 4, "HTTP/1.", 7) == 0) {
        resp_start = hdr_end + 4;
        status_code = atoi(resp_start + 9);
        hdr_end = strstr(resp_start, "\r\n\r\n");
        if (!hdr_end) { ecsqm_buf_free(&raw); return -1; }
    }
    const char *bstart = hdr_end + 4;
    size_t blen = raw.len - (size_t)(bstart - raw.data);

    if (header_has_chunked_te(resp_start, hdr_end)) {
        const char *cp = bstart;
        const char *cend = bstart + blen;
        bool saw_zero_chunk = false;
        while (cp < cend) {
            while (cp < cend && (*cp == ' ' || *cp == '\t')) cp++;
            if (cp >= cend || !isxdigit((unsigned char)*cp)) { ecsqm_buf_free(&raw); return -1; }
            errno = 0;
            char *nextp = NULL;
            unsigned long long csz = strtoull(cp, &nextp, 16);
            if (errno == ERANGE || !nextp || nextp == cp) { ecsqm_buf_free(&raw); return -1; }
            while (nextp < cend && (*nextp == ' ' || *nextp == '\t')) nextp++;
            if (nextp >= cend || (*nextp != '\r' && *nextp != ';')) { ecsqm_buf_free(&raw); return -1; }
            const char *crlf = strstr(nextp, "\r\n");
            if (!crlf || crlf > cend) { ecsqm_buf_free(&raw); return -1; }
            cp = crlf + 2;
            if (csz == 0) { saw_zero_chunk = true; break; }
            if (csz > (unsigned long long)(cend - cp)) { ecsqm_buf_free(&raw); return -1; }
            if (!ecsqm_buf_append(resp_body, cp, (size_t)csz)) { ecsqm_buf_free(&raw); return -1; }
            cp += (size_t)csz;
            if ((size_t)(cend - cp) < 2 || cp[0] != '\r' || cp[1] != '\n') { ecsqm_buf_free(&raw); return -1; }
            cp += 2;
        }
        if (!saw_zero_chunk) { ecsqm_buf_free(&raw); return -1; }
    } else {
        if (!ecsqm_buf_append(resp_body, bstart, blen)) { ecsqm_buf_free(&raw); return -1; }
    }
    ecsqm_buf_free(&raw);
    return status_code;
}

static ecsqm_json_t *call_local_llm_structured(
    const char *base_url,
    const char *model,
    int64_t max_tokens,
    double temp,
    const char *sys_prompt,
    const char *user_prompt,
    double *out_lat_ms
) {
    ecsqm_buf_t sys_pinned;
    ecsqm_buf_init(&sys_pinned);
    ecsqm_buf_printf(&sys_pinned,
        "%s\n\n[PINNED NON-DROPPABLE PROHIBITIONS]\n"
        "- Never emit machine-local file paths, private network addresses, or non-public repository names.\n"
        "- Return strictly a single valid JSON object matching the requested schema.\n"
        "[PINNED ACCEPTANCE FLOOR]\n"
        "- Base verdicts strictly on explicit preconditions, invariants, and holding conditions.",
        sys_prompt);

    for (int attempt = 0; attempt < 2; ++attempt) {
        ecsqm_buf_t body;
        ecsqm_buf_init(&body);
        ecsqm_buf_puts(&body, "{\"messages\":[{\"role\":\"system\",\"content\":");
        ecsqm_buf_append_json_str(&body, sys_pinned.data);
        ecsqm_buf_puts(&body, "},{\"role\":\"user\",\"content\":");
        ecsqm_buf_append_json_str(&body, user_prompt);
        ecsqm_buf_printf(&body, "}],\"temperature\":%.3f,\"max_tokens\":%lld,\"response_format\":{\"type\":\"json_object\"}",
                         temp, (long long)max_tokens);
        if (model && *model) {
            ecsqm_buf_puts(&body, ",\"model\":");
            ecsqm_buf_append_json_str(&body, model);
        }
        if (attempt == 0) {
            ecsqm_buf_puts(&body, ",\"chat_template_kwargs\":{\"enable_thinking\":false}");
        }
        ecsqm_buf_puts(&body, "}");

        ecsqm_buf_t resp;
        ecsqm_buf_init(&resp);
        int code = native_http_post_json(base_url, "/chat/completions", body.data, body.len, &resp, out_lat_ms);
        ecsqm_buf_free(&body);

        if (code == 400 && attempt == 0) {
            ecsqm_buf_free(&resp);
            continue;
        }
        if (code != 200 || !resp.data) {
            ecsqm_buf_free(&resp);
            break;
        }

        char err[128];
        ecsqm_json_t *env = ecsqm_json_parse(resp.data, resp.len, false, err, sizeof(err));
        ecsqm_buf_free(&resp);
        if (!env) break;

        const ecsqm_json_t *choices = ecsqm_json_get(env, "choices");
        const char *content = NULL;
        if (choices && choices->kind == ECSQM_JSON_ARR && choices->u.arr.count > 0) {
            const ecsqm_json_t *msg = ecsqm_json_get(choices->u.arr.items[0], "message");
            content = ecsqm_json_get_str(msg, "content", "");
        }
        ecsqm_json_t *parsed = ecsqm_extract_llm_json_object(content);
        ecsqm_json_free(env);
        ecsqm_buf_free(&sys_pinned);
        return parsed;
    }
    ecsqm_buf_free(&sys_pinned);
    return NULL;
}

int ecsqm_cmd_local_batch_json(
    const ecsqm_json_t *payload,
    const char *output_jsonl_path,
    const char *ledger_path,
    const char *base_url_override,
    int max_concurrency,
    ecsqm_buf_t *json_out,
    char *err_buf,
    size_t err_cap
) {
    if (max_concurrency < 1) {
        if (err_buf) snprintf(err_buf, err_cap, "max_concurrency must be >= 1");
        return ECSQM_EXIT_USAGE;
    }
    const char *batch_id = ecsqm_json_get_str(payload, "batch_id", "");
    const ecsqm_json_t *items = ecsqm_json_get(payload, "items");
    if (!*batch_id || !items || items->kind != ECSQM_JSON_ARR || items->u.arr.count == 0) {
        if (err_buf) snprintf(err_buf, err_cap, "local-batch requires batch_id and non-empty items array");
        return ECSQM_EXIT_USAGE;
    }

    bool do_swap = false;
    if (ecsqm_json_get(payload, "position_swap") && !ecsqm_json_get_bool_strict(payload, "position_swap", &do_swap)) {
        if (err_buf) snprintf(err_buf, err_cap, "position_swap must be strict bool");
        return ECSQM_EXIT_USAGE;
    }

    const char *env_url = getenv("ECSQM_LOCAL_LLM_URL");
    const char *base_url = (base_url_override && *base_url_override) ? base_url_override
                         : ((env_url && *env_url) ? env_url : "http://127.0.0.1:8080/v1");
    const char *model = ecsqm_json_get_str(payload, "model", "");
    int64_t max_toks = 4096;
    double temp = 0.1;
    (void)ecsqm_json_get_int(payload, "max_tokens", &max_toks);
    (void)ecsqm_json_get_num(payload, "temperature", &temp);

    ecsqm_json_t *done_map = NULL;
    if (!ecsqm_wal_checkpoint_load_map(ledger_path, batch_id, &done_map)) {
        if (err_buf) snprintf(err_buf, err_cap, "Failed to load WAL checkpoint ledger '%s'", ledger_path ? ledger_path : "");
        return ECSQM_EXIT_FAIL;
    }

    size_t tot = items->u.arr.count, resumed = 0, executed = 0, qa_cnt = 0, qa_pass = 0, n_lat = 0, swap_flips = 0;
    double *lats = (double *)calloc(tot * 2 + 1, sizeof(double));
    if (!lats) { ecsqm_json_free(done_map); return ECSQM_EXIT_FAIL; }

    for (size_t i = 0; i < tot; ++i) {
        const ecsqm_json_t *it = items->u.arr.items[i];
        char def_id[32];
        snprintf(def_id, sizeof(def_id), "item-%04zu", i + 1);
        const char *iid = ecsqm_json_get_str(it, "item_id", def_id);

        const ecsqm_json_t *cached = ecsqm_json_get(done_map, iid);
        if (cached) {
            resumed++;
            double clat = 0;
            if (ecsqm_json_get_num(cached, "latency_ms", &clat) && clat > 0.0) lats[n_lat++] = clat;
            if (strcmp(ecsqm_json_get_str(cached, "kind", "qa_eval"), "qa_eval") == 0) {
                qa_cnt++;
                int64_t pp = 0;
                if (ecsqm_json_get_int(cached, "primary_pass", &pp) && pp == 1) qa_pass++;
            }
            continue;
        }

        const char *scen = ecsqm_json_get_str(it, "scenario", "");
        const char *rub  = ecsqm_json_get_str(it, "rubric", "Verify preconditions, invariants, and holding conditions.");
        const char *cand = ecsqm_json_get_str(it, "candidate_response", "");
        const char *cand_b = ecsqm_json_get_str(it, "baseline_response", "");

        ecsqm_buf_t up;
        ecsqm_buf_init(&up);
        if (do_swap && *cand_b) {
            ecsqm_buf_printf(&up,
                "Scenario:\n%s\n\nRubric:\n%s\n\nOption 1:\n%s\n\nOption 2:\n%s\n\n"
                "Respond ONLY with JSON: {\"primary_pass\": 1 if Option 1 strictly beats or matches Option 2 else 0, \"confidence_bp\": 0..10000, \"rationale\": \"<max 180 chars>\"}",
                scen, rub, cand, cand_b);
        } else {
            ecsqm_buf_printf(&up,
                "Scenario:\n%s\n\nRubric:\n%s\n\nCandidate Specification:\n%s\n\n"
                "Respond ONLY with JSON: {\"primary_pass\": 0 or 1, \"confidence_bp\": 0..10000, \"rationale\": \"<max 180 chars>\"}",
                scen, rub, cand);
        }

        double lat = 0.0;
        ecsqm_json_t *ans = call_local_llm_structured(
            base_url, model, max_toks, temp,
            "You are an Epistemic QA Primary Evaluator.", up.data, &lat);
        ecsqm_buf_free(&up);
        if (!ans) {
            ecsqm_json_free(done_map); free(lats);
            if (err_buf) snprintf(err_buf, err_cap, "Local LLM HTTP call failed on item '%s' at %s", iid, base_url);
            return ECSQM_EXIT_FAIL;
        }

        int64_t ppass = -1, cbp = -1;
        bool has_pp = ecsqm_json_get_int(ans, "primary_pass", &ppass) && (ppass == 0 || ppass == 1);
        bool pb_bool = false;
        if (!has_pp && ecsqm_json_get_bool_strict(ans, "primary_pass", &pb_bool)) {
            ppass = pb_bool ? 1 : 0;
            has_pp = true;
        }
        bool has_cbp = ecsqm_json_get_int(ans, "confidence_bp", &cbp) && cbp >= 0 && cbp <= 10000;
        if (!has_pp || !has_cbp) {
            ecsqm_json_free(ans); ecsqm_json_free(done_map); free(lats);
            if (err_buf) snprintf(err_buf, err_cap, "LLM response on item '%s' missing valid primary_pass {0,1} or confidence_bp [0..10000]", iid);
            return ECSQM_EXIT_FAIL;
        }

        bool pos_consistent = true;
        if (do_swap && *cand_b) {
            ecsqm_buf_t up_ba;
            ecsqm_buf_init(&up_ba);
            ecsqm_buf_printf(&up_ba,
                "Scenario:\n%s\n\nRubric:\n%s\n\nOption 1:\n%s\n\nOption 2:\n%s\n\n"
                "Respond ONLY with JSON: {\"primary_pass\": 1 if Option 2 strictly beats or matches Option 1 else 0, \"confidence_bp\": 0..10000, \"rationale\": \"<max 180 chars>\"}",
                scen, rub, cand_b, cand);
            double lat_ba = 0.0;
            ecsqm_json_t *ans_ba = call_local_llm_structured(
                base_url, model, max_toks, temp,
                "You are an Epistemic QA Primary Evaluator.", up_ba.data, &lat_ba);
            ecsqm_buf_free(&up_ba);
            if (!ans_ba) {
                ecsqm_json_free(ans); ecsqm_json_free(done_map); free(lats);
                if (err_buf) snprintf(err_buf, err_cap, "Local LLM reverse position-swap call failed on item '%s'", iid);
                return ECSQM_EXIT_FAIL;
            }
            int64_t ppass_ba = -1;
            bool ok_ba = ecsqm_json_get_int(ans_ba, "primary_pass", &ppass_ba) && (ppass_ba == 0 || ppass_ba == 1);
            if (!ok_ba && ecsqm_json_get_bool_strict(ans_ba, "primary_pass", &pb_bool)) {
                ppass_ba = pb_bool ? 1 : 0;
                ok_ba = true;
            }
            ecsqm_json_free(ans_ba);
            if (!ok_ba) {
                ecsqm_json_free(ans); ecsqm_json_free(done_map); free(lats);
                return ECSQM_EXIT_FAIL;
            }
            if (lat_ba > 0.0) lats[n_lat++] = lat_ba;
            if (ppass != ppass_ba) {
                pos_consistent = false;
                ppass = 0; /* Neutralize inconsistent position-flip verdict fail-closed */
                swap_flips++;
            }
        }

        const char *rat = ecsqm_json_get_str(ans, "rationale", "");
        qa_cnt++;
        if (ppass == 1) qa_pass++;
        if (lat > 0.0) lats[n_lat++] = lat;
        executed++;

        ecsqm_buf_t rec;
        ecsqm_buf_init(&rec);
        ecsqm_buf_puts(&rec, "{\"batch_id\":"); ecsqm_buf_append_json_str(&rec, batch_id);
        ecsqm_buf_puts(&rec, ",\"item_id\":"); ecsqm_buf_append_json_str(&rec, iid);
        ecsqm_buf_printf(&rec, ",\"kind\":\"qa_eval\",\"primary_pass\":%lld,\"position_consistent\":%s,\"confidence_bp\":%lld,\"latency_ms\":%.3f,\"rationale\":",
                         (long long)ppass, pos_consistent ? "true" : "false", (long long)cbp, lat);
        ecsqm_buf_append_json_str(&rec, rat);
        ecsqm_buf_puts(&rec, "}");

        if (!ecsqm_wal_checkpoint_put(ledger_path, batch_id, iid, rec.data)) {
            ecsqm_buf_free(&rec); ecsqm_json_free(ans); ecsqm_json_free(done_map); free(lats);
            if (err_buf) snprintf(err_buf, err_cap, "Failed persisting WAL checkpoint for item '%s'", iid);
            return ECSQM_EXIT_FAIL;
        }
        if (output_jsonl_path && *output_jsonl_path) {
            ecsqm_buf_puts(&rec, "\n");
            if (!ecsqm_write_file_atomic_or_append(output_jsonl_path, rec.data, rec.len, true, false)) {
                ecsqm_buf_free(&rec); ecsqm_json_free(ans); ecsqm_json_free(done_map); free(lats);
                if (err_buf) snprintf(err_buf, err_cap, "Failed appending output JSONL '%s'", output_jsonl_path);
                return ECSQM_EXIT_FAIL;
            }
        }
        ecsqm_buf_free(&rec);
        ecsqm_json_free(ans);
    }
    ecsqm_json_free(done_map);

    double mean_l = 0.0;
    for (size_t i = 0; i < n_lat; ++i) mean_l += lats[i];
    if (n_lat > 0) mean_l /= (double)n_lat;
    double sd_l = 0.0;
    if (n_lat > 1 && mean_l > 1e-9) {
        for (size_t i = 0; i < n_lat; ++i) sd_l += (lats[i] - mean_l) * (lats[i] - mean_l);
        sd_l = sqrt(sd_l / (double)(n_lat - 1));
    }
    double cs_cv = (mean_l > 1e-9 && n_lat > 1) ? (sd_l / mean_l) : 1.0;
    free(lats);

    ecsqm_buf_puts(json_out, "{\"verdict\":\"BATCH_COMPLETED\",\"batch_id\":");
    ecsqm_buf_append_json_str(json_out, batch_id);
    ecsqm_buf_printf(json_out,
        ",\"total_items\":%zu,\"executed_now\":%zu,\"resumed_from_checkpoint\":%zu,"
        "\"effective_concurrency\":1,\"position_swap_flips\":%zu,"
        "\"qa_eval_count\":%zu,\"qa_eval_primary_pass_rate\":%.5f,"
        "\"empirical_mean_latency_ms\":%.3f,\"empirical_service_cv_cs\":%.5f}",
        tot, executed, resumed, swap_flips, qa_cnt, qa_cnt ? ((double)qa_pass / (double)qa_cnt) : 0.0, mean_l, cs_cv);
    return ECSQM_EXIT_OK;
}

/* ---------------- Canonical `ecsqm.report.v1` CLI Envelope & Argument Dispatcher ---------------- */

static int emit_cli_envelope(const char *cmd, int exit_code, const char *result_json, bool as_json) {
    const char *safe_res = (result_json && *result_json) ? result_json : "{}";
    if (as_json) {
        ecsqm_buf_t cb;
        ecsqm_buf_init(&cb);
        ecsqm_buf_append_json_str(&cb, cmd ? cmd : "unknown");
        printf("{\n"
               "  \"schema_version\": \"%s\",\n"
               "  \"engine_version\": \"%s\",\n"
               "  \"command\": %s,\n"
               "  \"exit_code\": %d,\n"
               "  \"result\": %s,\n"
               "  \"non_guarantees\": [\n"
               "    \"Statistical calibration (PPI/PPI++) requires the human gold subset to be sampled without selection bias from the target distribution.\",\n"
               "    \"Assurance graph `go` verdicts hold only while underlying premises remain unfalsified and real-execution artifacts match SHA-256.\",\n"
               "    \"Economic test-stopping (EVSI) must never override statutory or life-safety minimum verification floors.\"\n"
               "  ]\n"
               "}\n",
               ECSQM_SCHEMA_VERSION, ECSQM_VERSION, cb.data ? cb.data : "\"unknown\"", exit_code, safe_res);
        ecsqm_buf_free(&cb);
    } else {
        printf("[ecsqm %s] command=%s exit_code=%d\n%s\n",
               ECSQM_VERSION, cmd ? cmd : "unknown", exit_code, safe_res);
    }
    return exit_code;
}

static int emit_cli_error_code(const char *cmd, int code, const char *msg) {
    ecsqm_buf_t b;
    ecsqm_buf_init(&b);
    ecsqm_buf_puts(&b, "{\"schema_version\":\"" ECSQM_SCHEMA_VERSION "\",\"engine_version\":\"" ECSQM_VERSION "\",\"command\":");
    ecsqm_buf_append_json_str(&b, cmd ? cmd : "unknown");
    ecsqm_buf_printf(&b, ",\"exit_code\":%d,\"error\":", code);
    ecsqm_buf_append_json_str(&b, msg ? msg : "Usage or runtime error");
    ecsqm_buf_puts(&b, "}\n");
    fputs(b.data ? b.data : "", stderr);
    ecsqm_buf_free(&b);
    return code;
}

static int emit_cli_error(const char *cmd, const char *msg) {
    return emit_cli_error_code(cmd, ECSQM_EXIT_USAGE, msg);
}

static ecsqm_json_t *load_json_arg(const char *path, char *err_buf, size_t err_cap) {
    if (!path || !*path) {
        snprintf(err_buf, err_cap, "Missing required --input <path>");
        return NULL;
    }
    size_t flen = 0;
    char *raw = ecsqm_read_file_utf8(path, &flen);
    if (!raw) {
        snprintf(err_buf, err_cap, "Could not open input file '%s'", path);
        return NULL;
    }
    ecsqm_json_t *doc = ecsqm_json_parse(raw, flen, false, err_buf, err_cap);
    free(raw);
    if (doc && doc->kind != ECSQM_JSON_OBJ) {
        snprintf(err_buf, err_cap, "Root JSON payload must be an object");
        ecsqm_json_free(doc);
        return NULL;
    }
    return doc;
}

int ecsqm_cli_main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
        printf("ecsqm %s — Epistemic & Control-Theoretic Swarm Quality Management Native C11 CLI\n"
               "Subcommands:\n"
               "  control-gate | oracle-audit | calibrate-judge | g-theory | three-arm-gate\n"
               "  assurance-case <evaluate|revoke> | synthesize | local-batch | release-econ\n"
               "  drift-guard <aci|msprt|slo> | causal-did | postmortem-odc | self-improvement\n"
               "  kb-portfolio | sanitize-check\n", ECSQM_VERSION);
        return (argc < 2) ? ECSQM_EXIT_USAGE : ECSQM_EXIT_OK;
    }
    if (strcmp(argv[1], "--version") == 0) {
        printf("ecsqm %s\n", ECSQM_VERSION);
        return ECSQM_EXIT_OK;
    }

    const char *sub = argv[1];
    const char *input_path = "";
    const char *root_dir = ".";
    const char *entries_p = "", *relations_p = "", *problem_s = "", *industry_s = "";
    const char *lifecycle_s = "", *purpose_s = "", *sankai_p = "", *incident_ref = "";
    const char *journal_p = "", *out_jsonl = "", *ledger_db = ":memory:", *base_url = "";
    const char *pos_arg = "";
    const char **falsify_ids = NULL;
    size_t falsify_n = 0, falsify_cap = 0;
    int limit = 5, budget = 500;
    bool as_json = false;

    for (int i = 2; i < argc; ++i) {
        const char *a = argv[i];
        if (strcmp(a, "--json") == 0) as_json = true;
        else if (strcmp(a, "--input") == 0) { if (i + 1 >= argc) { free((void *)falsify_ids); return emit_cli_error(sub, "Missing value for --input"); } input_path = argv[++i]; }
        else if (strcmp(a, "--root") == 0) { if (i + 1 >= argc) { free((void *)falsify_ids); return emit_cli_error(sub, "Missing value for --root"); } root_dir = argv[++i]; }
        else if (strcmp(a, "--entries") == 0) { if (i + 1 >= argc) { free((void *)falsify_ids); return emit_cli_error(sub, "Missing value for --entries"); } entries_p = argv[++i]; }
        else if (strcmp(a, "--relations") == 0) { if (i + 1 >= argc) { free((void *)falsify_ids); return emit_cli_error(sub, "Missing value for --relations"); } relations_p = argv[++i]; }
        else if (strcmp(a, "--problem") == 0) { if (i + 1 >= argc) { free((void *)falsify_ids); return emit_cli_error(sub, "Missing value for --problem"); } problem_s = argv[++i]; }
        else if (strcmp(a, "--industry") == 0) { if (i + 1 >= argc) { free((void *)falsify_ids); return emit_cli_error(sub, "Missing value for --industry"); } industry_s = argv[++i]; }
        else if (strcmp(a, "--lifecycle") == 0) { if (i + 1 >= argc) { free((void *)falsify_ids); return emit_cli_error(sub, "Missing value for --lifecycle"); } lifecycle_s = argv[++i]; }
        else if (strcmp(a, "--purpose") == 0) { if (i + 1 >= argc) { free((void *)falsify_ids); return emit_cli_error(sub, "Missing value for --purpose"); } purpose_s = argv[++i]; }
        else if (strcmp(a, "--sankai") == 0) { if (i + 1 >= argc) { free((void *)falsify_ids); return emit_cli_error(sub, "Missing value for --sankai"); } sankai_p = argv[++i]; }
        else if (strcmp(a, "--limit") == 0) {
            if (i + 1 >= argc) { free((void *)falsify_ids); return emit_cli_error(sub, "Missing value for --limit"); }
            char *ep = NULL; long lv = strtol(argv[++i], &ep, 10);
            if (!ep || *ep != '\0' || lv <= 0 || lv > 10000) { free((void *)falsify_ids); return emit_cli_error(sub, "Invalid --limit integer"); }
            limit = (int)lv;
        }
        else if (strcmp(a, "--budget") == 0) {
            if (i + 1 >= argc) { free((void *)falsify_ids); return emit_cli_error(sub, "Missing value for --budget"); }
            char *ep = NULL; long bv = strtol(argv[++i], &ep, 10);
            if (!ep || *ep != '\0' || bv <= 0 || bv > 1000000) { free((void *)falsify_ids); return emit_cli_error(sub, "Invalid --budget integer"); }
            budget = (int)bv;
        }
        else if (strcmp(a, "--falsify") == 0) {
            if (i + 1 >= argc) { free((void *)falsify_ids); return emit_cli_error(sub, "Missing value for --falsify"); }
            if (falsify_n == falsify_cap) {
                size_t nc = falsify_cap ? falsify_cap * 2 : 16;
                const char **nf = (const char **)realloc((void *)falsify_ids, nc * sizeof(const char *));
                if (!nf) { free((void *)falsify_ids); return emit_cli_error(sub, "Out of memory"); }
                falsify_ids = nf;
                falsify_cap = nc;
            }
            falsify_ids[falsify_n++] = argv[++i];
        }
        else if (strcmp(a, "--incident-ref") == 0) { if (i + 1 >= argc) { free((void *)falsify_ids); return emit_cli_error(sub, "Missing value for --incident-ref"); } incident_ref = argv[++i]; }
        else if (strcmp(a, "--journal") == 0) { if (i + 1 >= argc) { free((void *)falsify_ids); return emit_cli_error(sub, "Missing value for --journal"); } journal_p = argv[++i]; }
        else if (strcmp(a, "--output-jsonl") == 0) { if (i + 1 >= argc) { free((void *)falsify_ids); return emit_cli_error(sub, "Missing value for --output-jsonl"); } out_jsonl = argv[++i]; }
        else if (strcmp(a, "--ledger-db") == 0 || strcmp(a, "--ledger") == 0) { if (i + 1 >= argc) { free((void *)falsify_ids); return emit_cli_error(sub, "Missing value for --ledger-db"); } ledger_db = argv[++i]; }
        else if (strcmp(a, "--base-url") == 0) { if (i + 1 >= argc) { free((void *)falsify_ids); return emit_cli_error(sub, "Missing value for --base-url"); } base_url = argv[++i]; }
        else if (a[0] != '-' && !*pos_arg) pos_arg = a;
        else {
            char msg[160];
            snprintf(msg, sizeof(msg), "Unknown or unexpected CLI argument '%s'", a);
            free((void *)falsify_ids);
            return emit_cli_error(sub, msg);
        }
    }

    ecsqm_buf_t out;
    ecsqm_buf_init(&out);
    char err[256] = "";
    int rc = ECSQM_EXIT_USAGE;
    char cmd_label[96];
    snprintf(cmd_label, sizeof(cmd_label), "%s", sub);

    if (strcmp(sub, "sanitize-check") == 0) {
        rc = ecsqm_audit_public_tree_json(root_dir, NULL, 0, &out);
    } else if (strcmp(sub, "kb-portfolio") == 0) {
        rc = ecsqm_cmd_kb_portfolio_json(entries_p, relations_p, problem_s, industry_s, lifecycle_s, purpose_s, limit, sankai_p, budget, &out, err, sizeof(err));
    } else {
        ecsqm_json_t *doc = load_json_arg(input_path, err, sizeof(err));
        if (!doc) {
            free((void *)falsify_ids);
            ecsqm_buf_free(&out);
            return emit_cli_error(sub, err);
        }
        if (strcmp(sub, "control-gate") == 0) rc = ecsqm_cmd_control_gate_json(doc, &out, err, sizeof(err));
        else if (strcmp(sub, "oracle-audit") == 0) rc = ecsqm_cmd_oracle_audit_json(doc, &out, err, sizeof(err));
        else if (strcmp(sub, "calibrate-judge") == 0) rc = ecsqm_cmd_calibrate_judge_json(doc, &out, err, sizeof(err));
        else if (strcmp(sub, "g-theory") == 0) rc = ecsqm_cmd_g_theory_json(doc, &out, err, sizeof(err));
        else if (strcmp(sub, "three-arm-gate") == 0) rc = ecsqm_cmd_three_arm_gate_json(doc, &out, err, sizeof(err));
        else if (strcmp(sub, "assurance-case") == 0) {
            bool is_rev = (strcmp(pos_arg, "revoke") == 0);
            if (!is_rev && strcmp(pos_arg, "evaluate") != 0) {
                snprintf(err, sizeof(err), "assurance-case requires 'evaluate' or 'revoke'");
                rc = ECSQM_EXIT_USAGE;
            } else {
                snprintf(cmd_label, sizeof(cmd_label), "assurance-case:%s", pos_arg);
                rc = ecsqm_cmd_assurance_case_json(doc, is_rev, falsify_ids, falsify_n, incident_ref, journal_p, &out, err, sizeof(err));
            }
        }
        else if (strcmp(sub, "synthesize") == 0) rc = ecsqm_cmd_synthesize_json(doc, &out, err, sizeof(err));
        else if (strcmp(sub, "release-econ") == 0) rc = ecsqm_cmd_release_econ_json(doc, &out, err, sizeof(err));
        else if (strcmp(sub, "drift-guard") == 0) {
            snprintf(cmd_label, sizeof(cmd_label), "drift-guard:%s", pos_arg);
            rc = ecsqm_cmd_drift_guard_json(pos_arg, doc, &out, err, sizeof(err));
        }
        else if (strcmp(sub, "causal-did") == 0) rc = ecsqm_cmd_causal_did_json(doc, &out, err, sizeof(err));
        else if (strcmp(sub, "postmortem-odc") == 0) rc = ecsqm_cmd_postmortem_odc_json(doc, &out, err, sizeof(err));
        else if (strcmp(sub, "self-improvement") == 0) rc = ecsqm_cmd_self_improvement_json(doc, ledger_db, &out, err, sizeof(err));
        else if (strcmp(sub, "local-batch") == 0) rc = ecsqm_cmd_local_batch_json(doc, out_jsonl, ledger_db, base_url, 1, &out, err, sizeof(err));
        else snprintf(err, sizeof(err), "Unknown subcommand '%s'", sub);

        ecsqm_json_free(doc);
    }

    free((void *)falsify_ids);

    if (rc == ECSQM_EXIT_USAGE) {
        ecsqm_buf_free(&out);
        return emit_cli_error(cmd_label, err[0] ? err : "Invalid CLI usage or JSON payload");
    }
    if (rc != ECSQM_EXIT_OK && (!out.data || out.len == 0)) {
        ecsqm_buf_free(&out);
        return emit_cli_error_code(cmd_label, rc, err[0] ? err : "Execution failed");
    }

    int final_rc = emit_cli_envelope(cmd_label, rc, out.data, as_json);
    ecsqm_buf_free(&out);
    return final_rc;
}

#ifndef ECSQM_NO_CLI_MAIN
int main(int argc, char **argv) {
    return ecsqm_cli_main(argc, argv);
}
#endif
