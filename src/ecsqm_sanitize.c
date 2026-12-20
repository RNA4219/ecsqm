/*
 * SPDX-License-Identifier: LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 R_N_A (Original developer: RNA4219)
 *
 * Stage 0 (P0-4 Hardened): High-Speed C11 Zero-Leak Sanitizer
 * Features:
 *   - Adaptive memoization cache (256-slot stack cache for short strings, 65,536-slot heap cache for large trees)
 *   - Arbitrary-length dynamic sub-token & contiguous slice decomposition (catching digit-bearing & padded compounds)
 *   - Extended UTF-8 invisible format stripper (ZWSP..RLM, SHY, CGJ, Bidi, Variation Selectors, BOM) & fullwidth normalizer
 *   - Zero-leak SHA-256 witness redaction (never echoing raw secrets/IPs/usernames in violation reports)
 *   - Embedded-NUL / UTF-16 detection (magic-header binary check vs unexpected NUL in text files)
 *   - Bounded directory recursion depth (<= 64) with symlink & mid-stream I/O error fail-closed checks
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#endif
#endif

#include "ecsqm.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define ECSQM_MAX_TREE_DEPTH 64
#define TOKEN_CACHE_SLOTS 65536U
#define SMALL_CACHE_SLOTS 256U

static const char *const DENIED_SHA256_PREFIXES[25] = {
    "14b2eb0def3f0535", "19f9a210cd6876fc", "2377f7647799a913", "37ae452068515df4", "4bae42fd642bfbea",
    "58cb9acf4c6fba71", "5ca5d5fc76f2d786", "675853b3b760aa60", "6a3150e88d3c687f", "6ad5f82088f3fad0",
    "749269f91d740f63", "74bbbe656f5cff87", "7d6c8e25a1d3d7ee", "8445b045eaec1b23", "8585d4adc48ee243",
    "99d5e1d28082a818", "9b4ff74c5acd9c21", "a457563f215e3e4d", "b4e267dab24f656d", "b83c78d1163325fa",
    "c9a0392d166812d1", "cb3fc5da8136ecd6", "d2131e22c359d10e", "e44cfdf7bdce4403", "eec5de725ed34826"
};

static unsigned char ascii_lc_u8(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + ('a' - 'A')) : c;
}

static int ascii_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        int ca = (int)ascii_lc_u8((unsigned char)a[i]);
        int cb = (int)ascii_lc_u8((unsigned char)b[i]);
        if (ca != cb || ca == 0) return ca - cb;
    }
    return 0;
}

static int ascii_strcasecmp(const char *a, const char *b) {
    while (*a && *b) {
        int ca = (int)ascii_lc_u8((unsigned char)*a++);
        int cb = (int)ascii_lc_u8((unsigned char)*b++);
        if (ca != cb) return ca - cb;
    }
    return (int)ascii_lc_u8((unsigned char)*a) - (int)ascii_lc_u8((unsigned char)*b);
}

/* Strip invisible UTF-8 format chars & fold fullwidth ASCII U+FF01..U+FF5E */
static size_t normalize_line_nfkc_lite(const char *in, size_t in_len, char *out, size_t out_cap) {
    size_t w = 0;
    for (size_t i = 0; i < in_len && w + 1 < out_cap; ) {
        unsigned char b0 = (unsigned char)in[i];
        /* 2-byte invisible format characters: U+00AD (C2 AD), U+034F (CD 8F), and NBSP U+00A0 (C2 A0) -> ' ' */
        if (i + 1 < in_len) {
            unsigned char b1 = (unsigned char)in[i + 1];
            if (b0 == 0xC2U && b1 == 0xA0U) {
                out[w++] = ' ';
                i += 2;
                continue;
            }
            if ((b0 == 0xC2U && b1 == 0xADU) || (b0 == 0xCDU && b1 == 0x8FU)) {
                i += 2;
                continue;
            }
        }
        /* 3-byte invisible format characters, Unicode spaces, & fullwidth ASCII */
        if (i + 2 < in_len) {
            unsigned char b1 = (unsigned char)in[i + 1];
            unsigned char b2 = (unsigned char)in[i + 2];
            if (b0 == 0xE1U && b1 == 0xA0U && b2 == 0x8EU) { /* U+180E */
                i += 3;
                continue;
            }
            if (b0 == 0xE3U && b1 == 0x80U && b2 == 0x80U) { /* U+3000 Ideographic Fullwidth Space */
                out[w++] = ' ';
                i += 3;
                continue;
            }
            if (b0 == 0xE2U) {
                if (b1 == 0x80U && b2 >= 0x80U && b2 <= 0x8AU) { /* U+2000..U+200A Unicode spaces */
                    out[w++] = ' ';
                    i += 3;
                    continue;
                }
                /* U+200B..U+200F (80 8B..8F), U+202A..U+202E (80 AA..AE), U+2060..U+206F (81 A0..AF) */
                if ((b1 == 0x80U && ((b2 >= 0x8BU && b2 <= 0x8FU) || (b2 >= 0xAAU && b2 <= 0xAEU))) ||
                    (b1 == 0x81U && b2 >= 0xA0U && b2 <= 0xAFU)) {
                    i += 3;
                    continue;
                }
            } else if (b0 == 0xEFU) {
                /* U+FE00..U+FE0F Variation Selectors (B8 80..8F) & U+FEFF BOM (BB BF) */
                if ((b1 == 0xB8U && b2 >= 0x80U && b2 <= 0x8FU) || (b1 == 0xBBU && b2 == 0xBFU)) {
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
        }
        out[w++] = in[i++];
    }
    out[w] = '\0';
    return w;
}

static bool compute_digest16_span(const char *token, size_t raw_len, char out17[17]) {
    if (!out17) return false;
    if (raw_len > SIZE_MAX - 16) return false;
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
            out17[0] = '\0';
            return false; /* Fail closed on OOM! */
        }
        norm = heap_norm;
    }

    const char *src = token ? (token + start) : "";
    size_t n = normalize_line_nfkc_lite(src, slen, norm, cap);
    for (size_t i = 0; i < n; ++i) {
        norm[i] = (char)ascii_lc_u8((unsigned char)norm[i]);
    }
    char hex65[65];
    ecsqm_sha256_hex(norm, n, hex65);
    memcpy(out17, hex65, 16);
    out17[16] = '\0';
    free(heap_norm);
    return true;
}

void ecsqm_sanitize_compute_digest16(const char *token, char out17[17]) {
    if (!compute_digest16_span(token ? token : "", token ? strlen(token) : 0, out17) && out17) {
        memset(out17, 'f', 16);
        out17[16] = '\0';
    }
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

static bool check_span_digest_denied(const char *s, size_t len, const char **extra, size_t extra_n) {
    char dig[17];
    if (!compute_digest16_span(s, len, dig)) return true; /* Fail closed on OOM */
    return digest16_is_denied(dig, extra, extra_n);
}

static bool check_token_and_subtokens_denied(
    tok_cache_entry_t *cache,
    size_t cache_mask,
    const char *tok,
    size_t tlen,
    const char **extra,
    size_t extra_n
) {
    bool use_cache = (cache != NULL && cache_mask > 0 && tlen > 0 && tlen < sizeof(cache[0].tok));
    uint64_t h = 0;
    size_t slot = 0;
    if (use_cache) {
        h = ecsqm_fnv1a64(tok, tlen);
        if (h == 0) h = 1;
        slot = (size_t)(h & cache_mask);
        for (size_t probe = 0; probe < 8; ++probe) {
            size_t idx = (slot + probe) & cache_mask;
            if (cache[idx].state == 0) {
                slot = idx;
                break;
            }
            if (cache[idx].hash == h && strcmp(cache[idx].tok, tok) == 0) {
                return cache[idx].state == 2;
            }
        }
    }

    if (check_span_digest_denied(tok, tlen, extra, extra_n)) {
        if (use_cache) {
            cache[slot].hash = h;
            memcpy(cache[slot].tok, tok, tlen + 1);
            cache[slot].state = 2U;
        }
        return true;
    }

    span_vec_t sv;
    span_vec_init(&sv);

    size_t cur_off = 0, cur_len = 0;
    for (size_t i = 0; i < tlen; ++i) {
        char c = tok[i];
        if (c == '_' || c == '-') {
            if (cur_len > 0) {
                if (!span_vec_push(&sv, cur_off, cur_len)) {
                    span_vec_free(&sv);
                    return true;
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
            if (check_span_digest_denied(tok + spans[i].off, spans[i].len, extra, extra_n)) denied = true;
        }
    }

    ecsqm_buf_t joined;
    ecsqm_buf_init(&joined);
    /* 1) Uniform separator combinations across 2..4 adjacent spans */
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
                if (!denied && joined.data && check_span_digest_denied(joined.data, joined.len, extra, extra_n)) {
                    denied = true;
                }
            }
        }
    }
    /* 2) Contiguous raw sub-slices across 2..6 spans preserving digit attachments (e.g. project42_internal -> project42-internal) */
    for (size_t width = 2; width <= 6 && !denied; ++width) {
        if (pcount < width) continue;
        for (size_t i = 0; i + width <= pcount && !denied; ++i) {
            size_t sl_off = spans[i].off;
            size_t sl_end = spans[i + width - 1].off + spans[i + width - 1].len;
            size_t sl_len = sl_end - sl_off;
            const char seps[2] = { '-', '_' };
            for (int si = 0; si < 2 && !denied; ++si) {
                ecsqm_buf_clear(&joined);
                if (!ecsqm_buf_append(&joined, tok + sl_off, sl_len)) { denied = true; break; }
                for (size_t b = 0; b < joined.len; ++b) {
                    if (joined.data[b] == '_' || joined.data[b] == '-') joined.data[b] = seps[si];
                }
                if (check_span_digest_denied(joined.data, joined.len, extra, extra_n)) denied = true;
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

static void copy_utf8_sanitized_trunc(char *dst, size_t dst_cap, const char *src) {
    if (!dst || dst_cap == 0) return;
    if (!src) src = "";
    size_t slen = strlen(src);
    size_t i = 0, w = 0;
    while (i < slen && w + 1 < dst_cap) {
        unsigned char b0 = (unsigned char)src[i];
        size_t clen = 1;
        if (b0 < 0x80U) clen = 1;
        else if ((b0 & 0xE0U) == 0xC0U) clen = 2;
        else if ((b0 & 0xF0U) == 0xE0U) clen = 3;
        else if ((b0 & 0xF8U) == 0xF0U) clen = 4;
        else clen = 0;

        if (clen > 0 && i + clen <= slen && ecsqm_utf8_validate(src + i, clen, true)) {
            if (w + clen >= dst_cap) break;
            memcpy(dst + w, src + i, clen);
            w += clen;
            i += clen;
        } else {
            if (w + 4 >= dst_cap) break;
            static const char HEX[] = "0123456789abcdef";
            dst[w++] = '\\';
            dst[w++] = 'x';
            dst[w++] = HEX[(b0 >> 4) & 0x0FU];
            dst[w++] = HEX[b0 & 0x0FU];
            i++;
        }
    }
    dst[w] = '\0';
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
    copy_utf8_sanitized_trunc(out[idx].file, sizeof(out[idx].file), lbl);

    out[idx].line = lineno;
    const char *rl = rule ? rule : "unknown";
    copy_utf8_sanitized_trunc(out[idx].rule, sizeof(out[idx].rule), rl);

    /* Never echo raw secret/IP/path bytes into redacted output; emit non-reversible SHA-256 witness */
    char wit65[65];
    const char *sn = snippet ? snippet : "";
    size_t sn_len = strlen(sn);
    if (sn_len > 64) sn_len = 64;
    ecsqm_sha256_hex(sn, sn_len, wit65);
    snprintf(out[idx].redacted, sizeof(out[idx].redacted), "[redacted:sha256=%.8s]", wit65);
}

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
    size_t cache_mask,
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

    /* 1) Windows drive-letter local paths and UNC network shares (including JSON-escaped UNC prefixes and admin shares) */
    for (size_t i = 0; i < len; ++i) {
        char c = line[i];
        if (isalpha((unsigned char)c) && i + 2 < len && line[i + 1] == ':' &&
            (i == 0 || !isalnum((unsigned char)line[i - 1])) &&
            (line[i + 2] == '\\' || line[i + 2] == '/')) {
            size_t sep_end = i + 3;
            while (sep_end < len && line[i + 2] == '\\' && line[sep_end] == '\\') sep_end++;
            if (sep_end < len && (isalnum((unsigned char)line[sep_end]) || line[sep_end] == '.' || line[sep_end] == '_')) {
                record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "windows_drive_or_unc_path", line + i);
                break;
            }
        }
        if (c == '\\' && i + 3 < len && line[i + 1] == '\\') {
            size_t lead_bs = 0;
            while (i + lead_bs < len && line[i + lead_bs] == '\\') lead_bs++;
            size_t host_st = i + lead_bs;
            if (host_st < len && (isalnum((unsigned char)line[host_st]) || line[host_st] == '?' || line[host_st] == '.')) {
                /* Exclude double-escaped \uXXXX / \xXX literals in C/JSON source strings */
                bool is_esc_lit = false;
                if (lead_bs >= 2 && (line[host_st] == 'u' || line[host_st] == 'U') && host_st + 5 <= len &&
                    isxdigit((unsigned char)line[host_st + 1]) && isxdigit((unsigned char)line[host_st + 2]) &&
                    isxdigit((unsigned char)line[host_st + 3]) && isxdigit((unsigned char)line[host_st + 4]) &&
                    (host_st + 5 == len || line[host_st + 5] == '\\')) {
                    is_esc_lit = true;
                } else if (lead_bs >= 2 && (line[host_st] == 'x' || line[host_st] == 'X') && host_st + 3 <= len &&
                           isxdigit((unsigned char)line[host_st + 1]) && isxdigit((unsigned char)line[host_st + 2]) &&
                           (host_st + 3 == len || line[host_st + 3] == '\\')) {
                    is_esc_lit = true;
                }
                if (!is_esc_lit) {
                    size_t host_end = host_st;
                    if (line[host_end] == '?') host_end++;
                    else {
                        while (host_end < len && (isalnum((unsigned char)line[host_end]) ||
                               line[host_end] == '-' || line[host_end] == '.' || line[host_end] == '_')) {
                            host_end++;
                        }
                    }
                    if (host_end > host_st && (line[host_st] == '?' || host_end - host_st >= 2) &&
                        host_end < len && line[host_end] == '\\') {
                        size_t sh = host_end + 1;
                        while (sh < len && line[sh] == '\\') sh++;
                        if (sh < len && (isalnum((unsigned char)line[sh]) || line[sh] == '_' || line[sh] == '$')) {
                            record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "windows_drive_or_unc_path", line + i);
                            break;
                        }
                    }
                }
            }
        }
    }

    /* 2) Windows local drive / host file URIs */
    const char *f_uri_pfx = "file:"
                            "//";
    for (size_t i = 0; i + 9 <= len; ++i) {
        if ((line[i] == 'f' || line[i] == 'F') && ascii_strncasecmp(line + i, f_uri_pfx, 7) == 0) {
            size_t p_off = i + 7;
            if (p_off < len && line[p_off] == '/') p_off++;
            else if (p_off + 10 <= len && ascii_strncasecmp(line + p_off, "localhost/", 10) == 0) p_off += 10;
            if (p_off + 2 <= len && isalpha((unsigned char)line[p_off]) &&
                (line[p_off + 1] == ':' || line[p_off + 1] == '|' ||
                 (p_off + 4 <= len && ascii_strncasecmp(line + p_off + 1, "%3a", 3) == 0))) {
                record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "windows_file_uri", line + i);
                break;
            }
        }
    }

    /* 3) POSIX user home directory prefixes (including parent-mounted /private/var/root or /System/Volumes/Data/Users) */
    const char *p_users = "/Us"
                          "ers/";
    const char *p_home  = "/ho"
                          "me/";
    const char *p_root  = "/ro"
                          "ot/";
    for (size_t i = 0; i + 6 < len; ++i) {
        if (line[i] == '/') {
            bool valid_lead = (i == 0 || !isalnum((unsigned char)line[i - 1]));
            if (!valid_lead) {
                /* Also catch rooted OS volume mount prefixes preceding POSIX user home segments */
                size_t b = i;
                while (b > 0 && (isalnum((unsigned char)line[b - 1]) || line[b - 1] == '/' || line[b - 1] == '_' || line[b - 1] == '-')) b--;
                if (line[b] == '/' && (b == 0 || (!isalnum((unsigned char)line[b - 1]) && line[b - 1] != ':'))) {
                    valid_lead = true;
                }
            }
            if (valid_lead) {
                if ((i + 7 < len && strncmp(line + i, p_users, 7) == 0 && (isalnum((unsigned char)line[i + 7]) || line[i + 7] == '.' || line[i + 7] == '_')) ||
                    (i + 6 < len && strncmp(line + i, p_home, 6) == 0 && (isalnum((unsigned char)line[i + 6]) || line[i + 6] == '.' || line[i + 6] == '_')) ||
                    (i + 6 < len && strncmp(line + i, p_root, 6) == 0 && (isalnum((unsigned char)line[i + 6]) || line[i + 6] == '.' || line[i + 6] == '_'))) {
                    record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "posix_user_home_path", line + i);
                    break;
                }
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
        /* IPv6 ULA fcXX:... or fdXX:... (avoiding C++/Rust scope false positive `fc01::init`) */
        if ((line[i] == 'f' || line[i] == 'F') && i + 6 <= len && (i == 0 || !isalnum((unsigned char)line[i - 1]))) {
            char c1 = (char)ascii_lc_u8((unsigned char)line[i + 1]);
            if ((c1 == 'c' || c1 == 'd') && isxdigit((unsigned char)line[i + 2]) &&
                isxdigit((unsigned char)line[i + 3]) && line[i + 4] == ':') {
                bool ula_ok = false;
                if (line[i + 5] == ':') {
                    /* After `::`, allow end-of-token, hex digit, or `/` CIDR, NOT non-hex identifier letter like `init` */
                    ula_ok = (i + 6 == len) || isxdigit((unsigned char)line[i + 6]) ||
                             (!isalpha((unsigned char)line[i + 6]) && line[i + 6] != '_');
                } else if (isxdigit((unsigned char)line[i + 5])) {
                    ula_ok = true;
                }
                if (ula_ok) {
                    record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "private_rfc1918_cgnat_or_ula_ip", line + i);
                    break;
                }
            }
        }
    }

    /* 5) Mesh VPN hostnames (1+ char host label), private keys, and API secret tokens */
    const char *vpn_sfx = ".ts."
                          "net";
    for (size_t i = 0; i + 7 <= len; ++i) {
        if (line[i] == '.' && ascii_strncasecmp(line + i, vpn_sfx, 7) == 0 &&
            i >= 1 && isalnum((unsigned char)line[i - 1]) && !isalnum((unsigned char)line[i + 7])) {
            record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "tailscale_ts_net_host", "vpn-host");
            break;
        }
    }
    const char *pem_hdr_a = "BEGIN ";
    const char *pem_hdr_b = "PRIVATE KEY";
    if (strstr(line, pem_hdr_b) && strstr(line, pem_hdr_a)) {
        record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "pem_private_key", "pem-key");
    }
    static const char *const PAT_PFXS[6] = {
        "gh" "p_", "gh" "o_", "gh" "u_", "gh" "s_", "gh" "r_", "github_" "pat_"
    };
    bool pat_found = false;
    for (size_t pi = 0; pi < 6 && !pat_found; ++pi) {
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
    static const char *const API_PFXS[6] = {
        "sk-" "live-", "sk_" "live_", "rk_" "live_", "sk-" "proj-", "sk-" "svcacct-", "sk-" "ant-"
    };
    for (size_t ai = 0; ai < 6; ++ai) {
        if (strstr(line, API_PFXS[ai]) != NULL) {
            record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "openai_or_api_secret", "api-key");
            break;
        }
    }

    /* 6) Tokenize identifier runs for internal requirement tags AND SHA-256 subtoken digest denylist */
    const char *tag_s = "sw" "r";
    const char *tag_n = "nf" "r";
    const char *tag_m = "m"  "c";
    for (size_t i = 0; i < len; ) {
        unsigned char b0 = (unsigned char)line[i];
        if (!isalnum(b0) && b0 < 0x80U) {
            i++;
            continue;
        }
        size_t start = i;
        while (i < len && (is_ident_char(line[i]) || (unsigned char)line[i] >= 0x80U)) i++;
        size_t tlen = i - start;
        if (tlen < 3) continue;

        const char *tk = line + start;
        /* Scan inside compound identifier for case-insensitive internal requirement ID tags (2..5 digits) */
        for (size_t k = 0; k + 4 < tlen; ++k) {
            if (k > 0 && isalnum((unsigned char)tk[k - 1])) continue;
            size_t pfx_l = 0;
            if (k + 5 < tlen && (ascii_strncasecmp(tk + k, tag_s, 3) == 0 || ascii_strncasecmp(tk + k, tag_n, 3) == 0) &&
                (tk[k + 3] == '-' || tk[k + 3] == '_')) {
                pfx_l = 4;
            } else if ((ascii_strncasecmp(tk + k, tag_m, 2) == 0) && (tk[k + 2] == '-' || tk[k + 2] == '_')) {
                pfx_l = 3;
            }
            if (pfx_l > 0) {
                size_t d_st = k + pfx_l, d_cnt = 0;
                while (d_st + d_cnt < tlen && isdigit((unsigned char)tk[d_st + d_cnt])) d_cnt++;
                if (d_cnt >= 2 && d_cnt <= 5 && (d_st + d_cnt == tlen || !isalnum((unsigned char)tk[d_st + d_cnt]))) {
                    record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "internal_req_id_tag", tk + k);
                    break;
                }
            }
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

        if (check_token_and_subtokens_denied(cache, cache_mask, tok_ptr, tlen, extra_hashes, extra_n)) {
            record_violation(out_findings, max_findings, stored_count, total_count, source_label, lineno, "denied_identifier_digest", tok_ptr);
        }
        free(heap_tok);
    }

    free(heap_buf);
}

static size_t sanitize_scan_bytes_with_cache(
    tok_cache_entry_t *cache,
    size_t cache_mask,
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
        scan_single_line(cache, cache_mask, p, len, lineno, source_label, extra_denied_hashes16, extra_hash_count,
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
    size_t tlen = strlen(text);
    if (tlen < 4096) {
        tok_cache_entry_t small_cache[SMALL_CACHE_SLOTS];
        memset(small_cache, 0, sizeof(small_cache));
        return sanitize_scan_bytes_with_cache(small_cache, SMALL_CACHE_SLOTS - 1U, text, tlen, source_label,
                                              extra_denied_hashes16, extra_hash_count,
                                              out_findings, max_findings, NULL);
    }
    tok_cache_entry_t *cache = (tok_cache_entry_t *)calloc(TOKEN_CACHE_SLOTS, sizeof(tok_cache_entry_t));
    size_t mask = cache ? (TOKEN_CACHE_SLOTS - 1U) : 0U;
    size_t n = sanitize_scan_bytes_with_cache(cache, mask, text, tlen, source_label,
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

static bool has_known_binary_magic(const unsigned char *b, size_t n) {
    if (n >= 4 && b[0] == 0x89U && b[1] == 'P' && b[2] == 'N' && b[3] == 'G') return true;
    if (n >= 4 && b[0] == 0x7FU && b[1] == 'E' && b[2] == 'L' && b[3] == 'F') return true;
    if (n >= 2 && b[0] == 'M' && b[1] == 'Z') return true;
    if (n >= 4 && b[0] == 'P' && b[1] == 'K' && b[2] == 0x03U && b[3] == 0x04U) return true;
    if (n >= 5 && memcmp(b, "%PDF-", 5) == 0) return true;
    if (n >= 15 && memcmp(b, "SQLite format 3", 15) == 0) return true;
    if (n >= 4 && b[0] == 0x00U && b[1] == 'a' && b[2] == 's' && b[3] == 'm') return true;
    if (n >= 3 && b[0] == 0xFFU && b[1] == 0xD8U && b[2] == 0xFFU) return true;
    if (n >= 4 && ((b[0] == 0xCFU && b[1] == 0xFAU && b[2] == 0xEDU && b[3] == 0xFEU) ||
                   (b[0] == 0xFEU && b[1] == 0xEDU && b[2] == 0xFAU && b[3] == 0xCFU))) return true;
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

static void inspect_file_entry(tree_walk_ctx_t *ctx, const char *full_path, const char *rel_path, const char *fname) {
    size_t flen = 0;
    char *raw = ecsqm_read_file_raw(full_path, &flen);
    if (!raw) {
        ctx->io_errors++;
        record_violation(ctx->findings, 128, &ctx->stored_findings, &ctx->total_violations, rel_path, 1, "unreadable_file_fail_closed", "io-err");
        return;
    }
    if (has_known_binary_suffix(fname) && has_known_binary_magic((const unsigned char *)raw, flen)) {
        free(raw);
        return;
    }
    /* Never skip text/config files with embedded NUL or UTF-16 encoding: flag AND scan NUL-compacted content! */
    if (flen > 0 && memchr(raw, '\0', flen) != NULL) {
        if (has_known_binary_suffix(fname) && has_known_binary_magic((const unsigned char *)raw, flen)) {
            free(raw);
            return;
        }
        record_violation(ctx->findings, 128, &ctx->stored_findings, &ctx->total_violations, rel_path, 1,
                         "unexpected_nul_or_utf16_in_text_tree", "nul-byte");
        size_t w = 0;
        for (size_t i = 0; i < flen; ++i) {
            if (raw[i] != '\0') raw[w++] = raw[i];
        }
        raw[w] = '\0';
        flen = w;
    }
    ctx->scanned_files++;
    size_t n = sanitize_scan_bytes_with_cache(
        ctx->cache, TOKEN_CACHE_SLOTS - 1U, raw, flen, rel_path, ctx->extra_hashes, ctx->extra_n,
        ctx->findings, 128, &ctx->stored_findings
    );
    ctx->total_violations += n;
    free(raw);
}

static void walk_tree_recursive(tree_walk_ctx_t *ctx, const char *dir_path, const char *rel_prefix, int depth) {
    if (depth > ECSQM_MAX_TREE_DEPTH) {
        ctx->io_errors++;
        record_violation(ctx->findings, 128, &ctx->stored_findings, &ctx->total_violations,
                         rel_prefix[0] ? rel_prefix : dir_path, 1, "excessive_directory_depth", "depth");
        return;
    }
#ifdef _WIN32
    size_t dlen = strlen(dir_path);
    while (dlen > 1 && (dir_path[dlen - 1] == '\\' || dir_path[dlen - 1] == '/')) dlen--;
    ecsqm_buf_t clean_dir, pat_u8;
    ecsqm_buf_init(&clean_dir);
    ecsqm_buf_init(&pat_u8);
    if (!ecsqm_buf_append(&clean_dir, dir_path, dlen) ||
        !ecsqm_buf_printf(&pat_u8, "%s\\*", clean_dir.data)) {
        ctx->io_errors++;
        ecsqm_buf_free(&clean_dir);
        ecsqm_buf_free(&pat_u8);
        return;
    }

    int wlen = MultiByteToWideChar(CP_UTF8, 0, pat_u8.data, -1, NULL, 0);
    wchar_t *wpat = (wlen > 0) ? (wchar_t *)malloc((size_t)wlen * sizeof(wchar_t)) : NULL;
    if (!wpat || MultiByteToWideChar(CP_UTF8, 0, pat_u8.data, -1, wpat, wlen) == 0) {
        free(wpat);
        ecsqm_buf_free(&clean_dir);
        ecsqm_buf_free(&pat_u8);
        ctx->io_errors++;
        return;
    }
    ecsqm_buf_free(&pat_u8);

    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(wpat, &fd);
    free(wpat);
    if (h == INVALID_HANDLE_VALUE) {
        ecsqm_buf_free(&clean_dir);
        ctx->io_errors++;
        return;
    }
    for (;;) {
        char fname[512];
        if (WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, fname, sizeof(fname), NULL, NULL) == 0) {
            ctx->io_errors++;
        } else if (strcmp(fname, ".") != 0 && strcmp(fname, "..") != 0) {
            bool is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            bool is_rep = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            if (!(is_dir && !is_rep && should_skip_dir_name(fname))) {
                ecsqm_buf_t full, rel;
                ecsqm_buf_init(&full);
                ecsqm_buf_init(&rel);
                bool pok = ecsqm_buf_printf(&full, "%s\\%s", clean_dir.data, fname) &&
                           (rel_prefix[0] ? ecsqm_buf_printf(&rel, "%s/%s", rel_prefix, fname)
                                          : ecsqm_buf_puts(&rel, fname));
                if (!pok) {
                    ctx->io_errors++;
                } else if (is_rep) {
                    record_violation(ctx->findings, 128, &ctx->stored_findings, &ctx->total_violations,
                                     rel.data, 1, "disallowed_symlink_in_public_tree", "reparse");
                } else if (is_dir) {
                    walk_tree_recursive(ctx, full.data, rel.data, depth + 1);
                } else {
                    /* Skip our own gitignored root test/cli executables while checking magic headers on all other binary suffixes */
                    if (!(depth == 0 && (strcmp(fname, "ecsqm.exe") == 0 || strcmp(fname, "test_ecsqm.exe") == 0))) {
                        inspect_file_entry(ctx, full.data, rel.data, fname);
                    }
                }
                ecsqm_buf_free(&full);
                ecsqm_buf_free(&rel);
            }
        }
        if (!FindNextFileW(h, &fd)) {
            DWORD err = GetLastError();
            if (err != ERROR_NO_MORE_FILES) {
                ctx->io_errors++;
            }
            break;
        }
    }
    FindClose(h);
    ecsqm_buf_free(&clean_dir);
#else
    int dflags = O_RDONLY;
#ifdef O_NONBLOCK
    dflags |= O_NONBLOCK;
#endif
#ifdef O_DIRECTORY
    dflags |= O_DIRECTORY;
#endif
#ifdef O_NOFOLLOW
    dflags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
    dflags |= O_CLOEXEC;
#endif
    int dfd = open(dir_path, dflags);
    struct stat dst;
    if (dfd < 0 || fstat(dfd, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        if (dfd >= 0) close(dfd);
        ctx->io_errors++;
        return;
    }
    DIR *d = fdopendir(dfd);
    if (!d) {
        close(dfd);
        ctx->io_errors++;
        return;
    }
    for (;;) {
        errno = 0;
        struct dirent *ent = readdir(d);
        if (!ent) {
            if (errno != 0) ctx->io_errors++;
            break;
        }
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;

        ecsqm_buf_t full, rel;
        ecsqm_buf_init(&full);
        ecsqm_buf_init(&rel);
        bool pok = ecsqm_buf_printf(&full, "%s/%s", dir_path, ent->d_name) &&
                   (rel_prefix[0] ? ecsqm_buf_printf(&rel, "%s/%s", rel_prefix, ent->d_name)
                                  : ecsqm_buf_puts(&rel, ent->d_name));
        if (!pok) {
            ctx->io_errors++;
            ecsqm_buf_free(&full);
            ecsqm_buf_free(&rel);
            continue;
        }
        struct stat st;
        if (lstat(full.data, &st) != 0) {
            ctx->io_errors++;
        } else if (S_ISLNK(st.st_mode)) {
            record_violation(ctx->findings, 128, &ctx->stored_findings, &ctx->total_violations,
                             rel.data, 1, "disallowed_symlink_in_public_tree", "symlink");
        } else if (S_ISDIR(st.st_mode)) {
            if (!should_skip_dir_name(ent->d_name)) {
                walk_tree_recursive(ctx, full.data, rel.data, depth + 1);
            }
        } else if (S_ISREG(st.st_mode)) {
            if (!(depth == 0 && (strcmp(ent->d_name, "ecsqm") == 0 || strcmp(ent->d_name, "test_ecsqm") == 0))) {
                inspect_file_entry(ctx, full.data, rel.data, ent->d_name);
            }
        } else {
            record_violation(ctx->findings, 128, &ctx->stored_findings, &ctx->total_violations,
                             rel.data, 1, "disallowed_special_file_in_public_tree", "special");
        }
        ecsqm_buf_free(&full);
        ecsqm_buf_free(&rel);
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

    const char *rdir = (root_dir && *root_dir) ? root_dir : ".";
#ifdef _WIN32
    DWORD rattr = GetFileAttributesA(rdir);
    if (rattr == INVALID_FILE_ATTRIBUTES || (rattr & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        ctx->io_errors++;
    } else if (rattr & FILE_ATTRIBUTE_REPARSE_POINT) {
        record_violation(ctx->findings, 128, &ctx->stored_findings, &ctx->total_violations,
                         rdir, 1, "disallowed_symlink_in_public_tree", "root-reparse");
    } else {
        walk_tree_recursive(ctx, rdir, "", 0);
    }
#else
    struct stat rst;
    if (lstat(rdir, &rst) != 0 || (!S_ISDIR(rst.st_mode) && !S_ISLNK(rst.st_mode))) {
        ctx->io_errors++;
    } else if (S_ISLNK(rst.st_mode)) {
        record_violation(ctx->findings, 128, &ctx->stored_findings, &ctx->total_violations,
                         rdir, 1, "disallowed_symlink_in_public_tree", "root-symlink");
    } else {
        walk_tree_recursive(ctx, rdir, "", 0);
    }
#endif

    bool clean = (ctx->total_violations == 0 && ctx->io_errors == 0 && ctx->scanned_files > 0);
    ecsqm_buf_t tmp;
    ecsqm_buf_init(&tmp);
    bool ok = ecsqm_buf_printf(&tmp, "{\"clean\":%s,\"scanned_files\":%zu,\"io_error_count\":%zu,\"violation_count\":%zu,\"findings\":[",
                               clean ? "true" : "false", ctx->scanned_files, ctx->io_errors, ctx->total_violations);
    for (size_t i = 0; i < ctx->stored_findings && ok; ++i) {
        if (i > 0) ok = ecsqm_buf_puts(&tmp, ",");
        if (ok) ok = ecsqm_buf_puts(&tmp, "{\"file\":") &&
                     ecsqm_buf_append_json_str(&tmp, ctx->findings[i].file) &&
                     ecsqm_buf_printf(&tmp, ",\"line\":%zu,\"rule\":", ctx->findings[i].line) &&
                     ecsqm_buf_append_json_str(&tmp, ctx->findings[i].rule) &&
                     ecsqm_buf_puts(&tmp, ",\"matched_redacted\":") &&
                     ecsqm_buf_append_json_str(&tmp, ctx->findings[i].redacted) &&
                     ecsqm_buf_puts(&tmp, "}");
    }
    if (ok) ok = ecsqm_buf_puts(&tmp, "]}");
    free(ctx->cache);
    free(ctx);
    if (!ok || !ecsqm_buf_append(json_out, tmp.data, tmp.len)) {
        ecsqm_buf_free(&tmp);
        return ECSQM_EXIT_FAIL;
    }
    ecsqm_buf_free(&tmp);
    return clean ? ECSQM_EXIT_OK : ECSQM_EXIT_HOLD;
}
