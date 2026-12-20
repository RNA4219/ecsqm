/*
 * SPDX-License-Identifier: LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 R_N_A (Original developer: RNA4219)
 *
 * Stage 5 & Unified CLI (C11 Native):
 *   - Zero-Dependency Loopback-Guarded Native Winsock2 / POSIX Socket HTTP/1.1 Local LLM Batch Runner (`local-batch`)
 *     with C11 WAL Resumable Checkpointing, Strict Bounds/Deadline/Chunked/Content-Length Validation,
 *     and Symmetric Bidirectional Option-1/Option-2 Position-Swap Neutralization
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
#include <signal.h>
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

#define ECSQM_HTTP_MAX_RESP_BYTES (16U * 1024U * 1024U)
#define ECSQM_HTTP_DEADLINE_MS    (120000.0)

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

/* ---------------- Native Zero-Dependency Loopback-Guarded HTTP/1.1 POST Client ---------------- */

static bool is_loopback_host(const char *host) {
    if (!host || !*host) return false;
    if (strcmp(host, "::1") == 0 || strcmp(host, "0:0:0:0:0:0:0:1") == 0) return true;
    const char *lh = "localhost";
    size_t hl = strlen(host);
    if (hl == 9) {
        bool eq = true;
        for (size_t i = 0; i < 9; ++i) {
            unsigned char c = (unsigned char)host[i];
            if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + ('a' - 'A'));
            if (c != (unsigned char)lh[i]) { eq = false; break; }
        }
        if (eq) return true;
    }
    /* Strictly validate 127.a.b.c IPv4 loopback */
    if (strncmp(host, "127.", 4) == 0) {
        const char *p = host + 4;
        for (int oct = 0; oct < 3; ++oct) {
            if (!isdigit((unsigned char)*p)) return false;
            int val = 0, digs = 0;
            while (isdigit((unsigned char)*p) && digs < 4) {
                val = val * 10 + (*p - '0');
                p++;
                digs++;
            }
            if (val > 255) return false;
            if (oct < 2) {
                if (*p != '.') return false;
                p++;
            } else {
                if (*p != '\0') return false;
            }
        }
        return true;
    }
    return false;
}

static bool parse_http_url(
    const char *url,
    char *host,
    size_t hcap,
    char *port,
    size_t pcap,
    char *path_pref,
    size_t path_cap,
    bool *out_is_ipv6
) {
    if (out_is_ipv6) *out_is_ipv6 = false;
    if (!url || strncmp(url, "http://", 7) != 0) return false;

    /* Reject any control/whitespace/CRLF, userinfo '@', backslash, query '?', or fragment '#' */
    for (const unsigned char *u = (const unsigned char *)url; *u; ++u) {
        if (*u <= 0x20U || *u == 0x7FU || *u == '@' || *u == '\\' || *u == '?' || *u == '#') {
            return false;
        }
    }

    const char *p = url + 7;
    const char *slash = strchr(p, '/');
    size_t hostport_len = slash ? (size_t)(slash - p) : strlen(p);
    if (hostport_len == 0) return false;

    if (p[0] == '[') {
        const char *rb = (const char *)memchr(p, ']', hostport_len);
        if (!rb) return false;
        size_t hl = (size_t)(rb - (p + 1));
        if (hl == 0 || hl >= hcap) return false;
        memcpy(host, p + 1, hl);
        host[hl] = '\0';
        size_t consumed = (size_t)(rb + 1 - p);
        if (consumed < hostport_len) {
            if (rb[1] != ':') return false;
            size_t pl = hostport_len - (consumed + 1);
            if (pl == 0 || pl >= pcap) return false;
            memcpy(port, rb + 2, pl);
            port[pl] = '\0';
        } else {
            snprintf(port, pcap, "80");
        }
        if (out_is_ipv6) *out_is_ipv6 = true;
    } else {
        const char *colon = (const char *)memchr(p, ':', hostport_len);
        if (colon) {
            size_t hl = (size_t)(colon - p);
            size_t pl = hostport_len - hl - 1;
            if (hl == 0 || hl >= hcap || pl == 0 || pl >= pcap) return false;
            if (memchr(colon + 1, ':', pl) != NULL) return false; /* Unbracketed IPv6 rejected */
            memcpy(host, p, hl);
            host[hl] = '\0';
            memcpy(port, colon + 1, pl);
            port[pl] = '\0';
        } else {
            if (hostport_len >= hcap) return false;
            memcpy(host, p, hostport_len);
            host[hostport_len] = '\0';
            snprintf(port, pcap, "80");
        }
    }

    /* Validate numeric port 1..65535 */
    long pnum = 0;
    for (const char *q = port; *q; ++q) {
        if (!isdigit((unsigned char)*q)) return false;
        pnum = pnum * 10 + (*q - '0');
        if (pnum > 65535L) return false;
    }
    if (pnum < 1L || pnum > 65535L) return false;

    /* Enforce local loopback boundary (prevents SSRF to private LAN or cloud metadata 169.254.169.254) */
    if (!is_loopback_host(host)) return false;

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

static bool parse_http_status_line(const char *s, size_t avail, int *out_code) {
    if (!s || avail < 12) return false;
    if (strncmp(s, "HTTP/1.", 7) != 0) return false;
    if (s[7] != '0' && s[7] != '1') return false;
    if (s[8] != ' ') return false;
    if (!isdigit((unsigned char)s[9]) || !isdigit((unsigned char)s[10]) || !isdigit((unsigned char)s[11])) return false;
    if (avail > 12 && s[12] != ' ' && s[12] != '\r') return false;
    *out_code = (s[9] - '0') * 100 + (s[10] - '0') * 10 + (s[11] - '0');
    return true;
}

static bool header_inspect_framing(
    const char *hdr_start,
    const char *hdr_end,
    bool *out_chunked,
    bool *out_has_cl,
    size_t *out_cl
) {
    *out_chunked = false;
    *out_has_cl = false;
    *out_cl = 0;

    const char *p = hdr_start;
    /* Skip status line */
    const char *first_eol = strstr(p, "\r\n");
    if (!first_eol || first_eol > hdr_end) return false;
    p = first_eol + 2;

    while (p < hdr_end) {
        const char *eol = strstr(p, "\r\n");
        if (!eol || eol > hdr_end) eol = hdr_end;
        size_t llen = (size_t)(eol - p);

        if (llen >= 18) {
            const char *te = "transfer-encoding:";
            bool match_te = true;
            for (size_t i = 0; i < 18; ++i) {
                unsigned char c = (unsigned char)p[i];
                if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + ('a' - 'A'));
                if (c != (unsigned char)te[i]) { match_te = false; break; }
            }
            if (match_te) {
                for (size_t i = 18; i + 7 <= llen; ++i) {
                    const char *ck = "chunked";
                    bool m = true;
                    for (size_t k = 0; k < 7; ++k) {
                        unsigned char c = (unsigned char)p[i + k];
                        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + ('a' - 'A'));
                        if (c != (unsigned char)ck[k]) { m = false; break; }
                    }
                    if (m) *out_chunked = true;
                }
            }
        }
        if (llen >= 15) {
            const char *cl = "content-length:";
            bool match_cl = true;
            for (size_t i = 0; i < 15; ++i) {
                unsigned char c = (unsigned char)p[i];
                if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + ('a' - 'A'));
                if (c != (unsigned char)cl[i]) { match_cl = false; break; }
            }
            if (match_cl) {
                size_t pos = 15;
                while (pos < llen && (p[pos] == ' ' || p[pos] == '\t')) pos++;
                if (pos >= llen || !isdigit((unsigned char)p[pos])) return false;
                size_t val = 0;
                while (pos < llen && isdigit((unsigned char)p[pos])) {
                    size_t d = (size_t)(p[pos] - '0');
                    if (val > (ECSQM_HTTP_MAX_RESP_BYTES - d) / 10U) return false;
                    val = val * 10U + d;
                    pos++;
                }
                while (pos < llen && (p[pos] == ' ' || p[pos] == '\t')) pos++;
                if (pos != llen) return false;
                if (*out_has_cl && *out_cl != val) return false;
                *out_has_cl = true;
                *out_cl = val;
            }
        }
        p = (eol < hdr_end) ? (eol + 2) : hdr_end;
    }

    /* RFC 9112: reject responses carrying both Transfer-Encoding: chunked and Content-Length */
    if (*out_chunked && *out_has_cl) return false;
    return true;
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
    bool is_ipv6 = false;
    if (!parse_http_url(base_url, host, sizeof(host), port, sizeof(port), prefix, sizeof(prefix), &is_ipv6)) return -1;

#ifdef _WIN32
    static bool wsa_ready = false;
    if (!wsa_ready) {
        WSADATA wd;
        if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) return -1;
        wsa_ready = true;
    }
#else
    static bool sigpipe_ignored = false;
    if (!sigpipe_ignored) {
        signal(SIGPIPE, SIG_IGN);
        sigpipe_ignored = true;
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
        DWORD tv_ms = 30000;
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
        struct timeval tv = { 30, 0 };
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
    bool req_ok = ecsqm_buf_printf(&req,
        is_ipv6
            ? "POST %s%s HTTP/1.1\r\nHost: [%s]:%s\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n"
            : "POST %s%s HTTP/1.1\r\nHost: %s:%s\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
        prefix, subpath, host, port, body_len) &&
        ecsqm_buf_append(&req, json_body, body_len);
    if (!req_ok) {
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
        if (monotonic_ms() - t0 > ECSQM_HTTP_DEADLINE_MS) break;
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
    bool recv_failed = false;
    while (true) {
        if (monotonic_ms() - t0 > ECSQM_HTTP_DEADLINE_MS) { recv_failed = true; break; }
#ifdef _WIN32
        int n = recv(sock, rbuf, sizeof(rbuf), 0);
#else
        ssize_t n = recv(sock, rbuf, sizeof(rbuf), 0);
        if (n < 0 && errno == EINTR) continue;
#endif
        if (n < 0) { recv_failed = true; break; }
        if (n == 0) break;
        if (raw.len + (size_t)n > ECSQM_HTTP_MAX_RESP_BYTES || !ecsqm_buf_append(&raw, rbuf, (size_t)n)) {
            recv_failed = true;
            break;
        }
    }
#ifdef _WIN32
    closesocket(sock);
#else
    close(sock);
#endif
    if (out_latency_ms) *out_latency_ms = monotonic_ms() - t0;
    if (recv_failed || !raw.data || memchr(raw.data, '\0', raw.len) != NULL) {
        ecsqm_buf_free(&raw);
        return -1;
    }

    const char *resp_start = raw.data;
    size_t rem_len = raw.len;
    int status_code = 0;
    if (!parse_http_status_line(resp_start, rem_len, &status_code)) {
        ecsqm_buf_free(&raw);
        return -1;
    }
    const char *hdr_end = strstr(resp_start, "\r\n\r\n");
    if (!hdr_end) { ecsqm_buf_free(&raw); return -1; }

    /* Bounds-checked interim HTTP/1.1 100-Continue skipping */
    while (status_code == 100) {
        const char *next_resp = hdr_end + 4;
        size_t next_rem = raw.len - (size_t)(next_resp - raw.data);
        if (!parse_http_status_line(next_resp, next_rem, &status_code)) {
            ecsqm_buf_free(&raw);
            return -1;
        }
        resp_start = next_resp;
        hdr_end = strstr(resp_start, "\r\n\r\n");
        if (!hdr_end) { ecsqm_buf_free(&raw); return -1; }
    }

    bool is_chunked = false, has_cl = false;
    size_t cl_val = 0;
    if (!header_inspect_framing(resp_start, hdr_end, &is_chunked, &has_cl, &cl_val)) {
        ecsqm_buf_free(&raw);
        return -1;
    }

    const char *bstart = hdr_end + 4;
    size_t blen = raw.len - (size_t)(bstart - raw.data);

    if (is_chunked) {
        const char *cp = bstart;
        const char *cend = bstart + blen;
        bool saw_zero_chunk = false;
        while (cp < cend) {
            while (cp < cend && (*cp == ' ' || *cp == '\t')) cp++;
            if (cp >= cend || !isxdigit((unsigned char)*cp)) { ecsqm_buf_free(&raw); return -1; }
            /* Reject 0x / 0X prefix accepted by strtoull(..., 16) */
            if (cp[0] == '0' && (cp + 1 < cend) && (cp[1] == 'x' || cp[1] == 'X')) {
                ecsqm_buf_free(&raw);
                return -1;
            }
            size_t csz = 0;
            const char * hp = cp;
            while (hp < cend && isxdigit((unsigned char)*hp)) {
                unsigned char ch = (unsigned char)*hp++;
                size_t d = (ch <= '9') ? (size_t)(ch - '0')
                         : ((ch >= 'a' && ch <= 'f') ? (size_t)(10 + ch - 'a') : (size_t)(10 + ch - 'A'));
                if (csz > (ECSQM_HTTP_MAX_RESP_BYTES - d) / 16U) { ecsqm_buf_free(&raw); return -1; }
                csz = csz * 16U + d;
            }
            while (hp < cend && (*hp == ' ' || *hp == '\t')) hp++;
            if (hp >= cend || (*hp != '\r' && *hp != ';')) { ecsqm_buf_free(&raw); return -1; }
            const char *crlf = strstr(hp, "\r\n");
            if (!crlf || crlf > cend) { ecsqm_buf_free(&raw); return -1; }
            cp = crlf + 2;
            if (csz == 0) {
                /* Final 0-size chunk must terminate cleanly with \r\n (after optional trailers) */
                if ((size_t)(cend - cp) >= 2 && cp[0] == '\r' && cp[1] == '\n') {
                    saw_zero_chunk = true;
                } else if (strstr(cp, "\r\n\r\n") != NULL) {
                    saw_zero_chunk = true;
                }
                break;
            }
            if (csz > (size_t)(cend - cp)) { ecsqm_buf_free(&raw); return -1; }
            if (!ecsqm_buf_append(resp_body, cp, csz)) { ecsqm_buf_free(&raw); return -1; }
            cp += csz;
            if ((size_t)(cend - cp) < 2 || cp[0] != '\r' || cp[1] != '\n') { ecsqm_buf_free(&raw); return -1; }
            cp += 2;
        }
        if (!saw_zero_chunk) { ecsqm_buf_free(&raw); return -1; }
    } else if (has_cl) {
        if (blen < cl_val) { ecsqm_buf_free(&raw); return -1; }
        if (!ecsqm_buf_append(resp_body, bstart, cl_val)) { ecsqm_buf_free(&raw); return -1; }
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
    if (!ecsqm_buf_printf(&sys_pinned,
        "%s\n\n[PINNED NON-DROPPABLE PROHIBITIONS]\n"
        "- Never emit machine-local file paths, private network addresses, or non-public repository names.\n"
        "- Return strictly a single valid JSON object matching the requested schema.\n"
        "[PINNED ACCEPTANCE FLOOR]\n"
        "- Base verdicts strictly on explicit preconditions, invariants, and holding conditions.",
        sys_prompt)) {
        ecsqm_buf_free(&sys_pinned);
        return NULL;
    }

    for (int attempt = 0; attempt < 2; ++attempt) {
        ecsqm_buf_t body;
        ecsqm_buf_init(&body);
        bool bok = ecsqm_buf_puts(&body, "{\"messages\":[{\"role\":\"system\",\"content\":") &&
                   ecsqm_buf_append_json_str(&body, sys_pinned.data) &&
                   ecsqm_buf_puts(&body, "},{\"role\":\"user\",\"content\":") &&
                   ecsqm_buf_append_json_str(&body, user_prompt) &&
                   ecsqm_buf_printf(&body, "}],\"temperature\":%.3f,\"max_tokens\":%lld,\"response_format\":{\"type\":\"json_object\"}",
                                    temp, (long long)max_tokens);
        if (bok && model && *model) {
            bok = ecsqm_buf_puts(&body, ",\"model\":") && ecsqm_buf_append_json_str(&body, model);
        }
        if (bok && attempt == 0) {
            bok = ecsqm_buf_puts(&body, ",\"chat_template_kwargs\":{\"enable_thinking\":false}");
        }
        if (!bok || !ecsqm_buf_puts(&body, "}")) {
            ecsqm_buf_free(&body);
            ecsqm_buf_free(&sys_pinned);
            return NULL;
        }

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

/* Parse symmetric pairwise swap winner: returns 1 for option_1, 2 for option_2, 0 for tie, -1 invalid */
static int parse_swap_option_winner(const ecsqm_json_t *ans) {
    const char *w = ecsqm_json_get_str(ans, "winner", "");
    if (!*w) return -1;
    while (*w && isspace((unsigned char)*w)) w++;
    if (strncmp(w, "option_1", 8) == 0 || strncmp(w, "Option 1", 8) == 0 || strcmp(w, "1") == 0 || strcmp(w, "A") == 0) return 1;
    if (strncmp(w, "option_2", 8) == 0 || strncmp(w, "Option 2", 8) == 0 || strcmp(w, "2") == 0 || strcmp(w, "B") == 0) return 2;
    if (strcmp(w, "tie") == 0 || strcmp(w, "TIE") == 0 || strcmp(w, "Tie") == 0) return 0;
    return -1;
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
    if (!payload || !json_out) {
        if (err_buf) snprintf(err_buf, err_cap, "NULL payload or json_out");
        return ECSQM_EXIT_USAGE;
    }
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
    char chk_h[128], chk_p[16], chk_pr[256];
    bool chk_v6 = false;
    if (!parse_http_url(base_url, chk_h, sizeof(chk_h), chk_p, sizeof(chk_p), chk_pr, sizeof(chk_pr), &chk_v6)) {
        if (err_buf) snprintf(err_buf, err_cap, "Invalid or non-loopback HTTP base_url '%s'", base_url);
        return ECSQM_EXIT_USAGE;
    }

    const char *model = ecsqm_json_get_str(payload, "model", "");
    int64_t max_toks = 4096;
    double temp = 0.1;
    if (ecsqm_json_get(payload, "max_tokens") && !ecsqm_json_get_int(payload, "max_tokens", &max_toks)) {
        if (err_buf) snprintf(err_buf, err_cap, "max_tokens must be integer");
        return ECSQM_EXIT_USAGE;
    }
    if (ecsqm_json_get(payload, "temperature") && !ecsqm_json_get_num(payload, "temperature", &temp)) {
        if (err_buf) snprintf(err_buf, err_cap, "temperature must be finite number");
        return ECSQM_EXIT_USAGE;
    }
    if (max_toks < 16 || max_toks > 131072 || !isfinite(temp) || temp < 0.0 || temp > 2.0) {
        if (err_buf) snprintf(err_buf, err_cap, "max_tokens [16..131072] or temperature [0..2] out of range");
        return ECSQM_EXIT_USAGE;
    }

    size_t tot = items->u.arr.count;
    if (tot > SIZE_MAX / (2 * sizeof(double))) return ECSQM_EXIT_USAGE;

    /* Up-front structural & duplicate item_id validation */
    for (size_t i = 0; i < tot; ++i) {
        const ecsqm_json_t *it = items->u.arr.items[i];
        if (!it || it->kind != ECSQM_JSON_OBJ) {
            if (err_buf) snprintf(err_buf, err_cap, "items[%zu] must be a JSON object", i);
            return ECSQM_EXIT_USAGE;
        }
        const ecsqm_json_t *idv = ecsqm_json_get(it, "item_id");
        if (idv && (idv->kind != ECSQM_JSON_STR || idv->u.s.len == 0)) {
            if (err_buf) snprintf(err_buf, err_cap, "items[%zu].item_id must be a non-empty string", i);
            return ECSQM_EXIT_USAGE;
        }
        if (idv) {
            for (size_t j = 0; j < i; ++j) {
                const char *prev_id = ecsqm_json_get_str(items->u.arr.items[j], "item_id", "");
                if (*prev_id && strcmp(prev_id, idv->u.s.ptr) == 0) {
                    if (err_buf) snprintf(err_buf, err_cap, "Duplicate item_id '%s' in local-batch", idv->u.s.ptr);
                    return ECSQM_EXIT_USAGE;
                }
            }
        }
    }

    ecsqm_json_t *done_map = NULL;
    if (!ecsqm_wal_checkpoint_load_map(ledger_path, batch_id, &done_map)) {
        if (err_buf) snprintf(err_buf, err_cap, "Failed to load WAL checkpoint ledger '%s'", ledger_path ? ledger_path : "");
        return ECSQM_EXIT_FAIL;
    }

    /* Track which (batch_id, item_id) records are already flushed to output_jsonl_path so crash-resume
     * backfills any WAL-committed items missing from output_jsonl_path without duplicating existing lines!
     */
    bool *already_in_out = (bool *)calloc(tot, sizeof(bool));
    double *lats = (double *)calloc(tot * 2 + 1, sizeof(double));
    if (!already_in_out || !lats) {
        free(already_in_out); free(lats); ecsqm_json_free(done_map);
        return ECSQM_EXIT_FAIL;
    }
    if (output_jsonl_path && *output_jsonl_path) {
        ecsqm_file_lock_t olk;
        if (!ecsqm_file_lock_acquire(&olk, output_jsonl_path)) {
            free(already_in_out); free(lats); ecsqm_json_free(done_map);
            if (err_buf) snprintf(err_buf, err_cap, "Failed locking output JSONL '%s'", output_jsonl_path);
            return ECSQM_EXIT_FAIL;
        }
        size_t ex_len = 0;
        char *ex_raw = ecsqm_read_file_raw(output_jsonl_path, &ex_len);
        ecsqm_file_lock_release(&olk);
        if (ex_raw) {
            const char *p = ex_raw, *end = ex_raw + ex_len;
            char perr[128];
            while (p < end) {
                const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
                size_t l = nl ? (size_t)(nl - p) : (size_t)(end - p);
                if (l > 0 && p[l - 1] == '\r') l--;
                if (l > 0) {
                    ecsqm_json_t *lo = ecsqm_json_parse(p, l, false, perr, sizeof(perr));
                    if (lo && lo->kind == ECSQM_JSON_OBJ) {
                        const char *lb = ecsqm_json_get_str(lo, "batch_id", "");
                        const char *li = ecsqm_json_get_str(lo, "item_id", "");
                        if (strcmp(lb, batch_id) == 0 && *li) {
                            for (size_t k = 0; k < tot; ++k) {
                                char def_k[32];
                                snprintf(def_k, sizeof(def_k), "item-%04zu", k + 1);
                                if (strcmp(li, ecsqm_json_get_str(items->u.arr.items[k], "item_id", def_k)) == 0) {
                                    already_in_out[k] = true;
                                    break;
                                }
                            }
                        }
                    }
                    ecsqm_json_free(lo);
                }
                if (!nl) break;
                p = nl + 1;
            }
            free(ex_raw);
        }
    }

    size_t resumed = 0, executed = 0, qa_cnt = 0, qa_pass = 0, n_lat = 0, swap_flips = 0;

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
            if (output_jsonl_path && *output_jsonl_path && !already_in_out[i]) {
                ecsqm_buf_t cbuf;
                ecsqm_buf_init(&cbuf);
                ecsqm_file_lock_t olk;
                bool lok = ecsqm_file_lock_acquire(&olk, output_jsonl_path);
                bool cok = lok && ecsqm_json_dump_canonical(cached, &cbuf, false) && ecsqm_buf_puts(&cbuf, "\n") &&
                           ecsqm_write_file_atomic_or_append(output_jsonl_path, cbuf.data, cbuf.len, true, true);
                if (lok) ecsqm_file_lock_release(&olk);
                ecsqm_buf_free(&cbuf);
                if (!cok) {
                    ecsqm_json_free(done_map); free(already_in_out); free(lats);
                    if (err_buf) snprintf(err_buf, err_cap, "Failed writing resumed item to '%s'", output_jsonl_path);
                    return ECSQM_EXIT_FAIL;
                }
            }
            continue;
        }

        const char *scen = ecsqm_json_get_str(it, "scenario", "");
        const char *rub  = ecsqm_json_get_str(it, "rubric", "Verify preconditions, invariants, and holding conditions.");
        const char *cand = ecsqm_json_get_str(it, "candidate_response", "");
        const char *cand_b = ecsqm_json_get_str(it, "baseline_response", "");

        int64_t ppass = -1, cbp = -1;
        bool pos_consistent = true;
        double item_total_lat = 0.0;
        ecsqm_json_t *ans = NULL;

        if (do_swap && *cand_b) {
            /* Symmetric bidirectional A/B & B/A evaluation: neutralizes constant-Option-1 positional sycophancy */
            ecsqm_buf_t up_ab, up_ba;
            ecsqm_buf_init(&up_ab);
            ecsqm_buf_init(&up_ba);
            bool p_ok = ecsqm_buf_printf(&up_ab,
                "Scenario:\n%s\n\nRubric:\n%s\n\nOption 1:\n%s\n\nOption 2:\n%s\n\n"
                "Respond ONLY with JSON: {\"winner\": \"option_1\" or \"option_2\" or \"tie\", \"confidence_bp\": 0..10000, \"rationale\": \"<max 180 chars>\"}",
                scen, rub, cand, cand_b) &&
                ecsqm_buf_printf(&up_ba,
                "Scenario:\n%s\n\nRubric:\n%s\n\nOption 1:\n%s\n\nOption 2:\n%s\n\n"
                "Respond ONLY with JSON: {\"winner\": \"option_1\" or \"option_2\" or \"tie\", \"confidence_bp\": 0..10000, \"rationale\": \"<max 180 chars>\"}",
                scen, rub, cand_b, cand);
            if (!p_ok || !up_ab.data || !up_ba.data) {
                ecsqm_buf_free(&up_ab); ecsqm_buf_free(&up_ba);
                ecsqm_json_free(done_map); free(already_in_out); free(lats);
                return ECSQM_EXIT_FAIL;
            }

            double lat_ab = 0.0, lat_ba = 0.0;
            ans = call_local_llm_structured(base_url, model, max_toks, temp, "You are an Epistemic QA Primary Evaluator.", up_ab.data, &lat_ab);
            ecsqm_buf_free(&up_ab);
            if (!ans) {
                ecsqm_buf_free(&up_ba); ecsqm_json_free(done_map); free(already_in_out); free(lats);
                if (err_buf) snprintf(err_buf, err_cap, "Local LLM HTTP call failed on item '%s' at %s", iid, base_url);
                return ECSQM_EXIT_FAIL;
            }
            ecsqm_json_t *ans_ba = call_local_llm_structured(base_url, model, max_toks, temp, "You are an Epistemic QA Primary Evaluator.", up_ba.data, &lat_ba);
            ecsqm_buf_free(&up_ba);
            if (!ans_ba) {
                ecsqm_json_free(ans); ecsqm_json_free(done_map); free(already_in_out); free(lats);
                if (err_buf) snprintf(err_buf, err_cap, "Local LLM reverse position-swap call failed on item '%s'", iid);
                return ECSQM_EXIT_FAIL;
            }

            int w_ab = parse_swap_option_winner(ans);
            int w_ba = parse_swap_option_winner(ans_ba);
            bool has_cbp = ecsqm_json_get_int(ans, "confidence_bp", &cbp) && cbp >= 0 && cbp <= 10000;
            ecsqm_json_free(ans_ba);
            if (w_ab < 0 || w_ba < 0 || !has_cbp) {
                ecsqm_json_free(ans); ecsqm_json_free(done_map); free(already_in_out); free(lats);
                if (err_buf) snprintf(err_buf, err_cap, "Invalid winner or confidence_bp in position_swap response on '%s'", iid);
                return ECSQM_EXIT_FAIL;
            }

            if (lat_ab > 0.0) lats[n_lat++] = lat_ab;
            if (lat_ba > 0.0) lats[n_lat++] = lat_ba;
            item_total_lat = lat_ab + lat_ba;

            bool same_judgment = ((w_ab == 1 && w_ba == 2) || (w_ab == 2 && w_ba == 1) || (w_ab == 0 && w_ba == 0));
            if (!same_judgment) {
                pos_consistent = false;
                ppass = 0;
                swap_flips++;
            } else {
                ppass = (w_ab == 1 || w_ab == 0) ? 1 : 0;
            }
        } else {
            ecsqm_buf_t up;
            ecsqm_buf_init(&up);
            if (!ecsqm_buf_printf(&up,
                "Scenario:\n%s\n\nRubric:\n%s\n\nCandidate Specification:\n%s\n\n"
                "Respond ONLY with JSON: {\"primary_pass\": 0 or 1, \"confidence_bp\": 0..10000, \"rationale\": \"<max 180 chars>\"}",
                scen, rub, cand) || !up.data) {
                ecsqm_buf_free(&up); ecsqm_json_free(done_map); free(already_in_out); free(lats);
                return ECSQM_EXIT_FAIL;
            }
            double lat = 0.0;
            ans = call_local_llm_structured(base_url, model, max_toks, temp, "You are an Epistemic QA Primary Evaluator.", up.data, &lat);
            ecsqm_buf_free(&up);
            if (!ans) {
                ecsqm_json_free(done_map); free(already_in_out); free(lats);
                if (err_buf) snprintf(err_buf, err_cap, "Local LLM HTTP call failed on item '%s' at %s", iid, base_url);
                return ECSQM_EXIT_FAIL;
            }
            bool has_pp = ecsqm_json_get_int(ans, "primary_pass", &ppass) && (ppass == 0 || ppass == 1);
            bool pb_bool = false;
            if (!has_pp && ecsqm_json_get_bool_strict(ans, "primary_pass", &pb_bool)) {
                ppass = pb_bool ? 1 : 0;
                has_pp = true;
            }
            bool has_cbp = ecsqm_json_get_int(ans, "confidence_bp", &cbp) && cbp >= 0 && cbp <= 10000;
            if (!has_pp || !has_cbp) {
                ecsqm_json_free(ans); ecsqm_json_free(done_map); free(already_in_out); free(lats);
                if (err_buf) snprintf(err_buf, err_cap, "LLM response on item '%s' missing valid primary_pass {0,1} or confidence_bp [0..10000]", iid);
                return ECSQM_EXIT_FAIL;
            }
            if (lat > 0.0) lats[n_lat++] = lat;
            item_total_lat = lat;
        }

        const char *rat = ecsqm_json_get_str(ans, "rationale", "");
        qa_cnt++;
        if (ppass == 1) qa_pass++;
        executed++;

        ecsqm_buf_t rec;
        ecsqm_buf_init(&rec);
        bool rok = ecsqm_buf_puts(&rec, "{\"batch_id\":") && ecsqm_buf_append_json_str(&rec, batch_id) &&
                   ecsqm_buf_puts(&rec, ",\"item_id\":") && ecsqm_buf_append_json_str(&rec, iid) &&
                   ecsqm_buf_printf(&rec, ",\"kind\":\"qa_eval\",\"primary_pass\":%lld,\"position_consistent\":%s,\"confidence_bp\":%lld,\"latency_ms\":%.3f,\"rationale\":",
                                    (long long)ppass, pos_consistent ? "true" : "false", (long long)cbp, item_total_lat) &&
                   ecsqm_buf_append_json_str(&rec, rat) &&
                   ecsqm_buf_puts(&rec, "}");
        if (!rok || !ecsqm_wal_checkpoint_put(ledger_path, batch_id, iid, rec.data)) {
            ecsqm_buf_free(&rec); ecsqm_json_free(ans); ecsqm_json_free(done_map); free(already_in_out); free(lats);
            if (err_buf) snprintf(err_buf, err_cap, "Failed persisting WAL checkpoint for item '%s'", iid);
            return ECSQM_EXIT_FAIL;
        }
        if (output_jsonl_path && *output_jsonl_path) {
            ecsqm_file_lock_t olk;
            bool lok = ecsqm_file_lock_acquire(&olk, output_jsonl_path);
            bool aok = lok && ecsqm_buf_puts(&rec, "\n") &&
                       ecsqm_write_file_atomic_or_append(output_jsonl_path, rec.data, rec.len, true, true);
            if (lok) ecsqm_file_lock_release(&olk);
            if (!aok) {
                ecsqm_buf_free(&rec); ecsqm_json_free(ans); ecsqm_json_free(done_map); free(already_in_out); free(lats);
                if (err_buf) snprintf(err_buf, err_cap, "Failed appending output JSONL '%s'", output_jsonl_path);
                return ECSQM_EXIT_FAIL;
            }
        }
        ecsqm_buf_free(&rec);
        ecsqm_json_free(ans);
    }
    free(already_in_out);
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

    bool eok = ecsqm_buf_puts(json_out, "{\"verdict\":\"BATCH_COMPLETED\",\"batch_id\":") &&
               ecsqm_buf_append_json_str(json_out, batch_id) &&
               ecsqm_buf_printf(json_out,
                   ",\"total_items\":%zu,\"executed_now\":%zu,\"resumed_from_checkpoint\":%zu,"
                   "\"effective_concurrency\":1,\"position_swap_flips\":%zu,"
                   "\"qa_eval_count\":%zu,\"qa_eval_primary_pass_rate\":%.5f,"
                   "\"empirical_mean_latency_ms\":%.3f,\"empirical_service_cv_cs\":%.5f}",
                   tot, executed, resumed, swap_flips, qa_cnt,
                   qa_cnt ? ((double)qa_pass / (double)qa_cnt) : 0.0, mean_l, cs_cv);
    return eok ? ECSQM_EXIT_OK : ECSQM_EXIT_FAIL;
}

/* ---------------- Canonical `ecsqm.report.v1` CLI Envelope & Argument Dispatcher ---------------- */

static int emit_cli_envelope(const char *cmd, int exit_code, const char *result_json, bool as_json) {
    const char *safe_res = (result_json && *result_json) ? result_json : "{}";
    if (as_json) {
        ecsqm_buf_t cb;
        ecsqm_buf_init(&cb);
        if (!ecsqm_buf_append_json_str(&cb, cmd ? cmd : "unknown")) {
            ecsqm_buf_free(&cb);
            return ECSQM_EXIT_FAIL;
        }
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
               ECSQM_SCHEMA_VERSION, ECSQM_VERSION, cb.data, exit_code, safe_res);
        ecsqm_buf_free(&cb);
    } else {
        printf("[ecsqm %s] command=%s exit_code=%d\n%s\n",
               ECSQM_VERSION, cmd ? cmd : "unknown", exit_code, safe_res);
    }
    if (fflush(stdout) != 0 || ferror(stdout)) {
        return ECSQM_EXIT_FAIL;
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
    fputs(b.data ? b.data : "{\"error\":\"oom\"}\n", stderr);
    fflush(stderr);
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
        snprintf(err_buf, err_cap, "Could not open valid UTF-8 input file '%s'", path);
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

static void print_cli_help(void) {
    printf("ecsqm %s — Epistemic & Control-Theoretic Swarm Quality Management Native C11 CLI\n"
           "Subcommands:\n"
           "  control-gate | oracle-audit | calibrate-judge | g-theory | three-arm-gate\n"
           "  assurance-case <evaluate|revoke> | synthesize | local-batch | release-econ\n"
           "  drift-guard <aci|msprt|slo> | causal-did | postmortem-odc | self-improvement\n"
           "  kb-portfolio | sanitize-check\n", ECSQM_VERSION);
}

int ecsqm_cli_main(int argc, char **argv) {
    if (argc < 2) {
        print_cli_help();
        return ECSQM_EXIT_USAGE;
    }
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_cli_help();
            return ECSQM_EXIT_OK;
        }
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
                if (nc < falsify_cap || nc > SIZE_MAX / sizeof(const char *)) { free((void *)falsify_ids); return emit_cli_error(sub, "Out of memory"); }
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

    bool allows_pos_arg = (strcmp(sub, "assurance-case") == 0 || strcmp(sub, "drift-guard") == 0);
    if (*pos_arg && !allows_pos_arg) {
        char msg[160];
        snprintf(msg, sizeof(msg), "Unexpected positional argument '%s' for subcommand '%s'", pos_arg, sub);
        free((void *)falsify_ids);
        return emit_cli_error(sub, msg);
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
        if (strcmp(sub, "assurance-case") == 0) {
            if (strcmp(pos_arg, "evaluate") != 0 && strcmp(pos_arg, "revoke") != 0) {
                free((void *)falsify_ids);
                ecsqm_buf_free(&out);
                return emit_cli_error(sub, "assurance-case requires 'evaluate' or 'revoke'");
            }
            snprintf(cmd_label, sizeof(cmd_label), "assurance-case:%s", pos_arg);
        } else if (strcmp(sub, "drift-guard") == 0) {
            if (strcmp(pos_arg, "aci") != 0 && strcmp(pos_arg, "msprt") != 0 && strcmp(pos_arg, "slo") != 0) {
                free((void *)falsify_ids);
                ecsqm_buf_free(&out);
                return emit_cli_error(sub, "drift-guard requires mode 'aci', 'msprt', or 'slo'");
            }
            snprintf(cmd_label, sizeof(cmd_label), "drift-guard:%s", pos_arg);
        }

        ecsqm_json_t *doc = load_json_arg(input_path, err, sizeof(err));
        if (!doc) {
            free((void *)falsify_ids);
            ecsqm_buf_free(&out);
            return emit_cli_error(cmd_label, err);
        }
        if (strcmp(sub, "control-gate") == 0) rc = ecsqm_cmd_control_gate_json(doc, &out, err, sizeof(err));
        else if (strcmp(sub, "oracle-audit") == 0) rc = ecsqm_cmd_oracle_audit_json(doc, &out, err, sizeof(err));
        else if (strcmp(sub, "calibrate-judge") == 0) rc = ecsqm_cmd_calibrate_judge_json(doc, &out, err, sizeof(err));
        else if (strcmp(sub, "g-theory") == 0) rc = ecsqm_cmd_g_theory_json(doc, &out, err, sizeof(err));
        else if (strcmp(sub, "three-arm-gate") == 0) rc = ecsqm_cmd_three_arm_gate_json(doc, &out, err, sizeof(err));
        else if (strcmp(sub, "assurance-case") == 0) {
            bool is_rev = (strcmp(pos_arg, "revoke") == 0);
            rc = ecsqm_cmd_assurance_case_json(doc, is_rev, falsify_ids, falsify_n, incident_ref, journal_p, &out, err, sizeof(err));
        }
        else if (strcmp(sub, "synthesize") == 0) rc = ecsqm_cmd_synthesize_json(doc, &out, err, sizeof(err));
        else if (strcmp(sub, "release-econ") == 0) rc = ecsqm_cmd_release_econ_json(doc, &out, err, sizeof(err));
        else if (strcmp(sub, "drift-guard") == 0) {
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
