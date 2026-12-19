/*
 * SPDX-License-Identifier: LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 R_N_A (Original developer: RNA4219)
 *
 * Stage 0 (P0-4 Optimized): High-Speed C11 Zero-Leak Sanitizer
 * Features:
 *   - 65,536-slot open-addressing memoization cache for sub-token SHA-256 digest checks
 *   - Arbitrary-length dynamic sub-token decomposition (eliminating 32-subtoken prefix padding bypass)
 *   - UTF-8 zero-width format stripper (U+200B..U+200F, U+2060, U+FEFF) & fullwidth ASCII normalizer
 *   - Single-pass C structural scanner for Windows/UNC/POSIX paths, RFC1918 (10/8, 172.16/12, 192.168/16),
 *     CGNAT (100.64/10), IPv6 ULA (/7 block), mesh VPN domains, internal tags, secrets, and symlinks.
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "ecsqm.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <dirent.h>
#include <sys/stat.h>
#endif

static const char *const DENIED_SHA256_PREFIXES[25] = {
    "14b2eb0def3f0535", "19f9a210cd6876fc", "2377f7647799a913", "37ae452068515df4", "4bae42fd642bfbea",
    "58cb9acf4c6fba71", "5ca5d5fc76f2d786", "675853b3b760aa60", "6a3150e88d3c687f", "6ad5f82088f3fad0",
    "749269f91d740f63", "74bbbe656f5cff87", "7d6c8e25a1d3d7ee", "8445b045eaec1b23", "8585d4adc48ee243",
    "99d5e1d28082a818", "9b4ff74c5acd9c21", "a457563f215e3e4d", "b4e267dab24f656d", "b83c78d1163325fa",
    "c9a0392d166812d1", "cb3fc5da8136ecd6", "d2131e22c359d10e", "e44cfdf7bdce4403", "eec5de725ed34826"
};

static int ascii_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        int ca = tolower((unsigned char)a[i]);
        int cb = tolower((unsigned char)b[i]);
        if (ca != cb || ca == 0) return ca - cb;
    }
    return 0;
}

static int ascii_strcasecmp(const char *a, const char *b) {
    while (*a && *b) {
        int ca = tolower((unsigned char)*a++);
        int cb = tolower((unsigned char)*b++);
        if (ca != cb) return ca - cb;
    }
    return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

/* Strip UTF-8 zero-width chars (ZWSP..RLM E2 80 8B..8F, WJ E2 81 A0, BOM EF BB BF) & fold fullwidth ASCII EF BC 81..EF BD 9E */
static size_t normalize_line_nfkc_lite(const char *in, size_t in_len, char *out, size_t out_cap) {
    size_t w = 0;
    for (size_t i = 0; i < in_len && w + 1 < out_cap; ) {
        unsigned char b0 = (unsigned char)in[i];
        if (b0 == 0xE2U && i + 2 < in_len) {
            unsigned char b1 = (unsigned char)in[i + 1];
            unsigned char b2 = (unsigned char)in[i + 2];
            if ((b1 == 0x80U && b2 >= 0x8BU && b2 <= 0x8FU) || (b1 == 0x81U && b2 == 0xA0U)) {
                i += 3;
                continue;
            }
        } else if (b0 == 0xEFU && i + 2 < in_len) {
            unsigned char b1 = (unsigned char)in[i + 1];
            unsigned char b2 = (unsigned char)in[i + 2];
            if (b1 == 0xBBU && b2 == 0xBFU) {
                i += 3;
                continue;
            }
            /* Fullwidth ASCII U+FF01 (EF BC 81) .. U+FF5E (EF BD 9E) */
            if (b1 == 0xBCU && b2 >= 0x81U && b2 <= 0xBFU) {
                out[w++] = (char)(0x21 + (b2 - 0x81U));
                i += 3;
                continue;
            }
            if (b1 == 0xBDU && b2 >= 0x80U && b2 <= 0x9EU) {
                out[w++] = (char)(0x60 + (b2 - 0x80U));
                i += 3;
                continue;
            }
        }
        out[w++] = in[i++];
    }
    out[w] = '\0';
    return w;
}

static void compute_digest16_span(const char *token, size_t raw_len, char out17[17]) {
    if (!out17) return;
    size_t start = 0;
    while (start < raw_len && isspace((unsigned char)token[start])) start++;
    while (raw_len > start && isspace((unsigned char)token[raw_len - 1])) raw_len--;
    size_t slen = raw_len - start;

    char stack_norm[512];
    char *heap_norm = NULL;
    char *norm = stack_norm;
    size_t cap = sizeof(stack_norm);
    if (slen + 4 > cap) {
        cap = slen + 8;
        heap_norm = (char *)malloc(cap);
        if (!heap_norm) {
            memset(out17, '0', 16);
            out17[16] = '\0';
            return;
        }
        norm = heap_norm;
    }

    const char *src = token ? (token + start) : "";
    size_t n = normalize_line_nfkc_lite(src, slen, norm, cap);
    for (size_t i = 0; i < n; ++i) {
        norm[i] = (char)tolower((unsigned char)norm[i]);
    }
    char hex65[65];
    ecsqm_sha256_hex(norm, n, hex65);
    memcpy(out17, hex65, 16);
    out17[16] = '\0';
    free(heap_norm);
}

void ecsqm_sanitize_compute_digest16(const char *token, char out17[17]) {
    compute_digest16_span(token ? token : "", token ? strlen(token) : 0, out17);
}

static bool digest16_is_denied(const char dig16[17], const char **extra, size_t extra_n) {
    for (size_t i = 0; i < 25; ++i) {
        if (memcmp(dig16, DENIED_SHA256_PREFIXES[i], 16) == 0) return true;
    }
    if (extra) {
        for (size_t i = 0; i < extra_n; ++i) {
            if (extra[i] && strlen(extra[i]) >= 16 && ascii_strncasecmp(dig16, extra[i], 16) == 0) return true;
        }
    }
    return false;
}

/* Per-scan 65,536-slot open-addressing memoization cache */
#define TOKEN_CACHE_SLOTS 65536U
typedef struct {
    uint64_t hash;
    char     tok[96];
    uint8_t  state; /* 0=empty, 1=clean, 2=denied */
} tok_cache_entry_t;

typedef struct {
    size_t off;
    size_t len;
} subtok_span_t;

typedef struct {
    subtok_span_t  stack_buf[64];
    subtok_span_t *items;
    size_t         cnt;
    size_t         cap;
} span_vec_t;

static void span_vec_init(span_vec_t *v) {
    v->items = v->stack_buf;
    v->cnt = 0;
    v->cap = 64;
}

static void span_vec_free(span_vec_t *v) {
    if (v->items != v->stack_buf) {
        free(v->items);
        v->items = v->stack_buf;
    }
    v->cnt = 0;
    v->cap = 64;
}

static bool span_vec_push(span_vec_t *v, size_t off, size_t len) {
    if (len == 0) return true;
    if (v->cnt == v->cap) {
        if (v->cap > SIZE_MAX / (2 * sizeof(subtok_span_t))) return false;
        size_t nc = v->cap * 2;
        subtok_span_t *ni = NULL;
        if (v->items == v->stack_buf) {
            ni = (subtok_span_t *)malloc(nc * sizeof(subtok_span_t));
            if (!ni) return false;
            memcpy(ni, v->stack_buf, v->cnt * sizeof(subtok_span_t));
        } else {
            ni = (subtok_span_t *)realloc(v->items, nc * sizeof(subtok_span_t));
            if (!ni) return false;
        }
        v->items = ni;
        v->cap = nc;
    }
    v->items[v->cnt].off = off;
    v->items[v->cnt].len = len;
    v->cnt++;
    return true;
}

static bool check_token_and_subtokens_denied(
    tok_cache_entry_t *cache,
    const char *tok,
    size_t tlen,
    const char **extra,
    size_t extra_n
) {
    bool use_cache = (cache != NULL && tlen > 0 && tlen < sizeof(cache[0].tok));
    uint64_t h = 0;
    size_t slot = 0;
    if (use_cache) {
        h = ecsqm_fnv1a64(tok, tlen);
        if (h == 0) h = 1;
        slot = (size_t)(h & (TOKEN_CACHE_SLOTS - 1U));
        for (size_t probe = 0; probe < 8; ++probe) {
            size_t idx = (slot + probe) & (TOKEN_CACHE_SLOTS - 1U);
            if (cache[idx].state == 0) {
                slot = idx;
                break;
            }
            if (cache[idx].hash == h && strcmp(cache[idx].tok, tok) == 0) {
                return cache[idx].state == 2;
            }
        }
    }

    char dig[17];
    compute_digest16_span(tok, tlen, dig);
    if (digest16_is_denied(dig, extra, extra_n)) {
        if (use_cache) {
            cache[slot].hash = h;
            memcpy(cache[slot].tok, tok, tlen + 1);
            cache[slot].state = 2U;
        }
        return true;
    }

    /* Unbounded zero-copy span decomposition across '_', '-', camelCase, and alpha<->digit boundaries */
    span_vec_t sv;
    span_vec_init(&sv);

    size_t cur_off = 0, cur_len = 0;
    for (size_t i = 0; i < tlen; ++i) {
        char c = tok[i];
        if (c == '_' || c == '-') {
            if (cur_len > 0) {
                if (!span_vec_push(&sv, cur_off, cur_len)) {
                    span_vec_free(&sv);
                    return true; /* Fail closed on OOM */
                }
                cur_len = 0;
            }
            continue;
        }
        bool camel_break = (cur_len > 0 && isupper((unsigned char)c) &&
                            (islower((unsigned char)tok[i - 1]) || isdigit((unsigned char)tok[i - 1]) ||
                             (i + 1 < tlen && islower((unsigned char)tok[i + 1]))));
        bool digit_break = (cur_len > 0 && (isalpha((unsigned char)c) != 0) != (isalpha((unsigned char)tok[i - 1]) != 0));
        if (camel_break || digit_break) {
            if (!span_vec_push(&sv, cur_off, cur_len)) {
                span_vec_free(&sv);
                return true;
            }
            cur_off = i;
            cur_len = 0;
        }
        if (cur_len == 0) cur_off = i;
        cur_len++;
    }
    if (cur_len > 0) {
        if (!span_vec_push(&sv, cur_off, cur_len)) {
            span_vec_free(&sv);
            return true;
        }
    }

    const subtok_span_t *spans = sv.items;
    size_t pcount = sv.cnt;

    bool denied = false;
    for (size_t i = 0; i < pcount && !denied; ++i) {
        if (spans[i].len >= 3) {
            compute_digest16_span(tok + spans[i].off, spans[i].len, dig);
            if (digest16_is_denied(dig, extra, extra_n)) denied = true;
        }
    }

    ecsqm_buf_t joined;
    ecsqm_buf_init(&joined);
    for (size_t width = 2; width <= 4 && !denied; ++width) {
        if (pcount < width) continue;
        for (size_t i = 0; i + width <= pcount && !denied; ++i) {
            const char seps[3] = { '-', '_', '\0' };
            for (int si = 0; si < 3 && !denied; ++si) {
                ecsqm_buf_clear(&joined);
                for (size_t k = 0; k < width; ++k) {
                    if (k > 0 && seps[si] != '\0') {
                        if (!ecsqm_buf_append(&joined, &seps[si], 1)) { denied = true; break; }
                    }
                    if (!ecsqm_buf_append(&joined, tok + spans[i + k].off, spans[i + k].len)) { denied = true; break; }
                }
                if (!denied && joined.data) {
                    compute_digest16_span(joined.data, joined.len, dig);
                    if (digest16_is_denied(dig, extra, extra_n)) denied = true;
                }
            }
        }
    }
    ecsqm_buf_free(&joined);
    span_vec_free(&sv);

    if (use_cache) {
        cache[slot].hash = h;
        memcpy(cache[slot].tok, tok, tlen + 1);
        cache[slot].state = (uint8_t)(denied ? 2U : 1U);
    }
    return denied;
}

static bool is_ident_char(char c) {
    return isalnum((unsigned char)c) || c == '_' || c == '-';
}

static void record_violation(
    ecsqm_violation_t *out,
    size_t max_n,
    size_t *stored_cnt,
    size_t *total_cnt,
    const char *src_label,
    size_t lineno,
    const char *rule,
    const char *snippet
) {
    (*total_cnt)++;
    if (!out || !stored_cnt || *stored_cnt >= max_n) return;
    size_t idx = (*stored_cnt)++;
    const char *lbl = src_label ? src_label : "<memory>";
    snprintf(out[idx].file, sizeof(out[idx].file), "%.*s", (int)(sizeof(out[idx].file) - 1), lbl);
    out[idx].line = lineno;
    snprintf(out[idx].rule, sizeof(out[idx].rule), "%.*s", (int)(sizeof(out[idx].rule) - 1), rule ? rule : "unknown");
    snprintf(out[idx].redacted, sizeof(out[idx].redacted), "%.12s***", snippet ? snippet : "");
}

/* Parse IPv4 octet at `p`, advancing `*end` if valid 0..255 */
static int parse_octet(const char *p, const char **end) {
    if (!isdigit((unsigned char)*p)) return -1;
    int v = 0, digits = 0;
    while (isdigit((unsigned char)*p) && digits < 4) {
        v = v * 10 + (*p - '0');
        p++;
        digits++;
    }
    if (v > 255) return -1;
    *end = p;
    return v;
}

static void scan_single_line(
    tok_cache_entry_t *cache,
    const char *raw_line,
    size_t raw_len,
    size_t lineno,
    const char *source_label,
    const char **extra_hashes,
    size_t extra_n,
    ecsqm_violation_t *out_findings,
    size_t max_findings,
    size_t *stored_count,
    size_t *total_count
) {
    if (raw_len > SIZE_MAX - 64) {
        record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "oversized_line_hazard", "overflow");
        return;
    }
    char stack_buf[4096];
    char *heap_buf = NULL;
    char *line = stack_buf;
    size_t cap = sizeof(stack_buf);
    if (raw_len + 16 > cap) {
        cap = raw_len + 32;
        heap_buf = (char *)malloc(cap);
        if (!heap_buf) {
            record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "sanitizer_oom_fail_closed", "oom");
            return;
        }
        line = heap_buf;
    }
    size_t len = normalize_line_nfkc_lite(raw_line, raw_len, line, cap);

    /* 1) Windows drive-letter local paths and UNC network shares */
    for (size_t i = 0; i < len; ++i) {
        char c = line[i];
        if (isalpha((unsigned char)c) && i + 2 < len && line[i + 1] == ':' &&
            (i == 0 || !isalnum((unsigned char)line[i - 1])) &&
            (line[i + 2] == '\\' || line[i + 2] == '/')) {
            size_t sep_end = i + 3;
            if (line[i + 2] == '\\' && sep_end < len && line[sep_end] == '\\') sep_end++;
            if (sep_end < len && (isalnum((unsigned char)line[sep_end]) || line[sep_end] == '.' || line[sep_end] == '_')) {
                record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "windows_drive_or_unc_path", line + i);
                break;
            }
        }
        if (c == '\\' && i + 3 < len && line[i + 1] == '\\' &&
            (isalnum((unsigned char)line[i + 2]) || line[i + 2] == '?' || line[i + 2] == '.')) {
            const char *next_slash = strchr(line + i + 2, '\\');
            if (next_slash && (isalnum((unsigned char)next_slash[1]) || next_slash[1] == '_')) {
                record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "windows_drive_or_unc_path", line + i);
                break;
            }
        }
    }

    /* 2) Windows local drive file URIs */
    for (size_t i = 0; i + 10 < len; ++i) {
        if ((line[i] == 'f' || line[i] == 'F') && ascii_strncasecmp(line + i, "file:///", 8) == 0 &&
            isalpha((unsigned char)line[i + 8]) &&
            (line[i + 9] == ':' || ascii_strncasecmp(line + i + 9, "%3a", 3) == 0)) {
            record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "windows_file_uri", line + i);
            break;
        }
    }

    /* 3) POSIX user home directory prefixes (including dotfiles and underscore users) */
    for (size_t i = 0; i + 6 < len; ++i) {
        if (line[i] == '/' && (i == 0 || !isalnum((unsigned char)line[i - 1]))) {
            if ((strncmp(line + i, "/Users/", 7) == 0 && (isalnum((unsigned char)line[i + 7]) || line[i + 7] == '.' || line[i + 7] == '_')) ||
                (strncmp(line + i, "/home/", 6) == 0 && (isalnum((unsigned char)line[i + 6]) || line[i + 6] == '.' || line[i + 6] == '_')) ||
                (strncmp(line + i, "/root/", 6) == 0 && (isalnum((unsigned char)line[i + 6]) || line[i + 6] == '.' || line[i + 6] == '_'))) {
                record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "posix_user_home_path", line + i);
                break;
            }
        }
    }

    /* 4) Private RFC1918 (10/8, 172.16-31/12, 192.168/16), CGNAT (100.64-127/10), & IPv6 ULA (/7 block) */
    for (size_t i = 0; i < len; ++i) {
        if (isdigit((unsigned char)line[i]) && (i == 0 || (!isalnum((unsigned char)line[i - 1]) && line[i - 1] != '.'))) {
            const char *p = line + i, *e1 = NULL, *e2 = NULL, *e3 = NULL, *e4 = NULL;
            int o1 = parse_octet(p, &e1);
            if (o1 >= 0 && *e1 == '.') {
                int o2 = parse_octet(e1 + 1, &e2);
                if (o2 >= 0 && *e2 == '.') {
                    int o3 = parse_octet(e2 + 1, &e3);
                    if (o3 >= 0 && *e3 == '.') {
                        int o4 = parse_octet(e3 + 1, &e4);
                        if (o4 >= 0 && !isalnum((unsigned char)*e4)) {
                            bool priv = (o1 == 10) ||
                                        (o1 == 192 && o2 == 168) ||
                                        (o1 == 172 && o2 >= 16 && o2 <= 31) ||
                                        (o1 == 100 && o2 >= 64 && o2 <= 127);
                            if (priv) {
                                record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "private_rfc1918_cgnat_or_ula_ip", line + i);
                                break;
                            }
                        }
                    }
                }
            }
        }
        /* IPv6 ULA fcXX:... or fdXX:... */
        if ((line[i] == 'f' || line[i] == 'F') && i + 6 < len && (i == 0 || !isalnum((unsigned char)line[i - 1]))) {
            char c1 = (char)tolower((unsigned char)line[i + 1]);
            if ((c1 == 'c' || c1 == 'd') && isxdigit((unsigned char)line[i + 2]) &&
                isxdigit((unsigned char)line[i + 3]) && line[i + 4] == ':' &&
                (line[i + 5] == ':' || isxdigit((unsigned char)line[i + 5]))) {
                record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "private_rfc1918_cgnat_or_ula_ip", line + i);
                break;
            }
        }
    }

    /* 5) Mesh VPN hostnames (case-insensitive), private keys, and API secret tokens */
    const char *vpn_sfx = ".ts."
                          "net";
    for (size_t i = 0; i + 7 <= len; ++i) {
        if (line[i] == '.' && ascii_strncasecmp(line + i, vpn_sfx, 7) == 0 &&
            i >= 2 && isalnum((unsigned char)line[i - 1]) && !isalnum((unsigned char)line[i + 7])) {
            record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "tailscale_ts_net_host", "vpn-host");
            break;
        }
    }
    const char *pem_hdr_a = "BEGIN ";
    const char *pem_hdr_b = "PRIVATE KEY";
    if (strstr(line, pem_hdr_b) && strstr(line, pem_hdr_a)) {
        record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "pem_private_key", "pem-key");
    }
    static const char *const PAT_PFXS[2] = { "ghp_", "github_pat_" };
    bool pat_found = false;
    for (size_t pi = 0; pi < 2 && !pat_found; ++pi) {
        const char *scan_p = line;
        while ((scan_p = strstr(scan_p, PAT_PFXS[pi])) != NULL) {
            size_t aln = 0;
            while (scan_p[aln] && (isalnum((unsigned char)scan_p[aln]) || scan_p[aln] == '_')) aln++;
            if (aln >= 24) {
                record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "github_pat_secret", scan_p);
                pat_found = true;
                break;
            }
            scan_p += strlen(PAT_PFXS[pi]);
        }
    }
    const char *sk_live = "sk-"
                          "live-";
    const char *sk_proj = "sk-"
                          "proj-";
    if (strstr(line, sk_live) || strstr(line, sk_proj)) {
        record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "openai_or_api_secret", "api-key");
    }

    /* 6) Tokenize identifier runs for internal requirement tags AND SHA-256 subtoken digest denylist */
    for (size_t i = 0; i < len; ) {
        if (!isalnum((unsigned char)line[i])) {
            i++;
            continue;
        }
        size_t start = i;
        while (i < len && is_ident_char(line[i])) i++;
        size_t tlen = i - start;
        if (tlen < 3) continue;

        const char *tk = line + start;
        bool is_tag4 = (tlen >= 6 && tlen <= 7 && tk[3] == '-' &&
                        ((tk[0] == 'S' && tk[1] == 'W' && tk[2] == 'R') ||
                         (tk[0] == 'N' && tk[1] == 'F' && tk[2] == 'R')) &&
                        isdigit((unsigned char)tk[4]) && isdigit((unsigned char)tk[5]));
        bool is_tag3 = (tlen >= 5 && tlen <= 6 && tk[0] == 'M' && tk[1] == 'C' && tk[2] == '-' &&
                        isdigit((unsigned char)tk[3]) && isdigit((unsigned char)tk[4]));
        if (is_tag4 || is_tag3) {
            record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "internal_req_id_tag", tk);
        }

        char stack_tok[256];
        char *heap_tok = NULL;
        char *tok_ptr = stack_tok;
        if (tlen >= sizeof(stack_tok)) {
            heap_tok = (char *)malloc(tlen + 1);
            if (!heap_tok) {
                record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "sanitizer_oom_fail_closed", "oom");
                continue;
            }
            tok_ptr = heap_tok;
        }
        memcpy(tok_ptr, line + start, tlen);
        tok_ptr[tlen] = '\0';

        if (check_token_and_subtokens_denied(cache, tok_ptr, tlen, extra_hashes, extra_n)) {
            record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "denied_identifier_digest", tok_ptr);
        }
        free(heap_tok);
    }

    free(heap_buf);
}

static size_t sanitize_scan_bytes_with_cache(
    tok_cache_entry_t *cache,
    const char *data,
    size_t data_len,
    const char *source_label,
    const char **extra_denied_hashes16,
    size_t extra_hash_count,
    ecsqm_violation_t *out_findings,
    size_t max_findings,
    size_t *inout_stored
) {
    if (!data || data_len == 0) return 0;
    size_t total = 0;
    size_t local_stored = 0;
    size_t *stored_ptr = inout_stored ? inout_stored : &local_stored;
    size_t lineno = 1;
    size_t offset = 0;
    while (offset < data_len) {
        const char *p = data + offset;
        size_t rem = data_len - offset;
        const char *nl = (const char *)memchr(p, '\n', rem);
        size_t len = nl ? (size_t)(nl - p) : rem;
        size_t step = nl ? (len + 1) : rem;
        if (len > 0 && p[len - 1] == '\r') len--;
        scan_single_line(cache, p, len, lineno, source_label, extra_denied_hashes16, extra_hash_count,
                         out_findings, max_findings, stored_ptr, &total);
        offset += step;
        lineno++;
    }
    return total;
}

size_t ecsqm_sanitize_scan_text(
    const char *text,
    const char *source_label,
    const char **extra_denied_hashes16,
    size_t extra_hash_count,
    ecsqm_violation_t *out_findings,
    size_t max_findings
) {
    if (!text) return 0;
    tok_cache_entry_t *cache = (tok_cache_entry_t *)calloc(TOKEN_CACHE_SLOTS, sizeof(tok_cache_entry_t));
    size_t n = sanitize_scan_bytes_with_cache(cache, text, strlen(text), source_label,
                                              extra_denied_hashes16, extra_hash_count,
                                              out_findings, max_findings, NULL);
    free(cache);
    return n;
}

static bool should_skip_dir_name(const char *name) {
    static const char *const SKIPS[] = {
        ".", "..", ".git", "__pycache__", ".pytest_cache", ".venv", "venv", "build", "dist", ".ecsqm"
    };
    for (size_t i = 0; i < sizeof(SKIPS) / sizeof(SKIPS[0]); ++i) {
        if (strcmp(name, SKIPS[i]) == 0) return true;
    }
    size_t n = strlen(name);
    if (n > 9 && strcmp(name + n - 9, ".egg-info") == 0) return true;
    return false;
}

static bool has_known_binary_suffix(const char *name) {
    static const char *const BINS[] = {
        ".pyc", ".pyo", ".pyd", ".so", ".dll", ".dylib", ".exe", ".o", ".obj", ".a", ".lib",
        ".whl", ".gz", ".tar", ".zip", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".sqlite3", ".db"
    };
    const char *dot = strrchr(name, '.');
    if (!dot) return false;
    for (size_t i = 0; i < sizeof(BINS) / sizeof(BINS[0]); ++i) {
        if (ascii_strcasecmp(dot, BINS[i]) == 0) return true;
    }
    return false;
}

typedef struct {
    size_t             scanned_files;
    size_t             stored_findings;
    size_t             total_violations;
    size_t             io_errors;
    ecsqm_violation_t  findings[128];
    const char       **extra_hashes;
    size_t             extra_n;
    tok_cache_entry_t *cache;
} tree_walk_ctx_t;

static void inspect_file_entry(tree_walk_ctx_t *ctx, const char *full_path, const char *rel_path) {
    size_t flen = 0;
    char *raw = ecsqm_read_file_utf8(full_path, &flen);
    if (!raw) {
        ctx->io_errors++;
        record_violation(ctx->findings, 128, &ctx->stored_findings, &ctx->total_violations, rel_path, 1, "unreadable_file_fail_closed", "io-err");
        return;
    }
    /* Probe entire file buffer for binary NUL bytes before scanning full length */
    if (flen > 0 && memchr(raw, '\0', flen) != NULL) {
        free(raw);
        return;
    }
    ctx->scanned_files++;
    size_t n = sanitize_scan_bytes_with_cache(
        ctx->cache, raw, flen, rel_path, ctx->extra_hashes, ctx->extra_n,
        ctx->findings, 128, &ctx->stored_findings
    );
    ctx->total_violations += n;
    free(raw);
}

static void walk_tree_recursive(tree_walk_ctx_t *ctx, const char *dir_path, const char *rel_prefix) {
#ifdef _WIN32
    size_t dlen = strlen(dir_path);
    while (dlen > 1 && (dir_path[dlen - 1] == '\\' || dir_path[dlen - 1] == '/')) dlen--;
    char clean_dir[1024];
    if (dlen >= sizeof(clean_dir) - 4) { ctx->io_errors++; return; }
    memcpy(clean_dir, dir_path, dlen);
    clean_dir[dlen] = '\0';

    wchar_t wpat[1028];
    char pat_u8[1028];
    int pn = snprintf(pat_u8, sizeof(pat_u8), "%s\\*", clean_dir);
    if (pn < 0 || (size_t)pn >= sizeof(pat_u8) ||
        MultiByteToWideChar(CP_UTF8, 0, pat_u8, -1, wpat, 1028) == 0) {
        ctx->io_errors++;
        return;
    }
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(wpat, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        ctx->io_errors++;
        return;
    }
    do {
        char fname[512];
        if (WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, fname, sizeof(fname), NULL, NULL) == 0) {
            ctx->io_errors++;
            continue;
        }
        if (should_skip_dir_name(fname)) continue;
        char full[1024], rel[1024];
        int fn = snprintf(full, sizeof(full), "%s\\%s", clean_dir, fname);
        int rn = rel_prefix[0] ? snprintf(rel, sizeof(rel), "%s/%s", rel_prefix, fname)
                               : snprintf(rel, sizeof(rel), "%s", fname);
        if (fn < 0 || (size_t)fn >= sizeof(full) || rn < 0 || (size_t)rn >= sizeof(rel)) {
            ctx->io_errors++;
            continue;
        }
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            record_violation(ctx->findings, 128, &ctx->stored_findings, &ctx->total_violations, rel, 1, "disallowed_symlink_in_public_tree", "reparse");
            continue;
        }
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            walk_tree_recursive(ctx, full, rel);
        } else if (!has_known_binary_suffix(fname)) {
            inspect_file_entry(ctx, full, rel);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
#else
    DIR *d = opendir(dir_path);
    if (!d) {
        ctx->io_errors++;
        return;
    }
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (should_skip_dir_name(ent->d_name)) continue;
        char full[1024], rel[1024];
        int fn = snprintf(full, sizeof(full), "%s/%s", dir_path, ent->d_name);
        int rn = rel_prefix[0] ? snprintf(rel, sizeof(rel), "%s/%s", rel_prefix, ent->d_name)
                               : snprintf(rel, sizeof(rel), "%s", ent->d_name);
        if (fn < 0 || (size_t)fn >= sizeof(full) || rn < 0 || (size_t)rn >= sizeof(rel)) {
            ctx->io_errors++;
            continue;
        }
        struct stat st;
        if (lstat(full, &st) != 0) {
            ctx->io_errors++;
            continue;
        }
        if (S_ISLNK(st.st_mode)) {
            record_violation(ctx->findings, 128, &ctx->stored_findings, &ctx->total_violations, rel, 1, "disallowed_symlink_in_public_tree", "symlink");
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            walk_tree_recursive(ctx, full, rel);
        } else if (S_ISREG(st.st_mode) && !has_known_binary_suffix(ent->d_name)) {
            inspect_file_entry(ctx, full, rel);
        }
    }
    closedir(d);
#endif
}

int ecsqm_audit_public_tree_json(
    const char *root_dir,
    const char **extra_denied_hashes16,
    size_t extra_hash_count,
    ecsqm_buf_t *json_out
) {
    if (!json_out) return ECSQM_EXIT_USAGE;
    tree_walk_ctx_t *ctx = (tree_walk_ctx_t *)calloc(1, sizeof(tree_walk_ctx_t));
    if (!ctx) return ECSQM_EXIT_USAGE;
    ctx->extra_hashes = extra_denied_hashes16;
    ctx->extra_n = extra_hash_count;
    ctx->cache = (tok_cache_entry_t *)calloc(TOKEN_CACHE_SLOTS, sizeof(tok_cache_entry_t));
    if (!ctx->cache) { free(ctx); return ECSQM_EXIT_USAGE; }

    walk_tree_recursive(ctx, (root_dir && *root_dir) ? root_dir : ".", "");

    bool clean = (ctx->total_violations == 0 && ctx->io_errors == 0 && ctx->scanned_files > 0);
    ecsqm_buf_printf(json_out, "{\"clean\":%s,\"scanned_files\":%zu,\"io_error_count\":%zu,\"violation_count\":%zu,\"findings\":[",
                     clean ? "true" : "false", ctx->scanned_files, ctx->io_errors, ctx->total_violations);
    for (size_t i = 0; i < ctx->stored_findings; ++i) {
        if (i > 0) ecsqm_buf_puts(json_out, ",");
        ecsqm_buf_puts(json_out, "{\"file\":");
        ecsqm_buf_append_json_str(json_out, ctx->findings[i].file);
        ecsqm_buf_printf(json_out, ",\"line\":%zu,\"rule\":", ctx->findings[i].line);
        ecsqm_buf_append_json_str(json_out, ctx->findings[i].rule);
        ecsqm_buf_puts(json_out, ",\"matched_redacted\":");
        ecsqm_buf_append_json_str(json_out, ctx->findings[i].redacted);
        ecsqm_buf_puts(json_out, "}");
    }
    ecsqm_buf_puts(json_out, "]}");

    int rc = clean ? ECSQM_EXIT_OK : ECSQM_EXIT_HOLD;
    free(ctx->cache);
    free(ctx);
    return rc;
}
