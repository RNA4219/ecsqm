/*
 * SPDX-License-Identifier: LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 R_N_A (Original developer: RNA4219)
 *
 * Bounds-Checked Recursive-Descent JSON Parser, Duplicate-Key & Float/NaN Rejector,
 * Canonical Lexicographic JSON Serializer, and Stage 0 Strict Rational Metric Contracts.
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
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

#define ECSQM_JSON_MAX_DEPTH 64

typedef struct {
    const char *src;
    size_t      len;
    size_t      pos;
    bool        strict_int;
    char       *err;
    size_t      err_cap;
} json_parser_t;

static void jp_set_err(json_parser_t *p, const char *msg) {
    if (p->err && p->err_cap > 0 && p->err[0] == '\0') {
        snprintf(p->err, p->err_cap, "%s (at byte %zu)", msg, p->pos);
    }
}

static void jp_skip_ws(json_parser_t *p) {
    while (p->pos < p->len) {
        char c = p->src[p->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            p->pos++;
        } else {
            break;
        }
    }
}

static ecsqm_json_t *json_alloc(ecsqm_json_kind_t k) {
    ecsqm_json_t *v = (ecsqm_json_t *)calloc(1, sizeof(ecsqm_json_t));
    if (v) v->kind = k;
    return v;
}

void ecsqm_json_free(ecsqm_json_t *v) {
    if (!v) return;
    if (v->kind == ECSQM_JSON_STR) {
        free(v->u.s.ptr);
    } else if (v->kind == ECSQM_JSON_ARR) {
        for (size_t i = 0; i < v->u.arr.count; ++i) {
            ecsqm_json_free(v->u.arr.items[i]);
        }
        free(v->u.arr.items);
    } else if (v->kind == ECSQM_JSON_OBJ) {
        for (size_t i = 0; i < v->u.obj.count; ++i) {
            free(v->u.obj.pairs[i].key);
            ecsqm_json_free(v->u.obj.pairs[i].val);
        }
        free(v->u.obj.pairs);
    }
    free(v);
}

static bool append_utf8_codepoint(ecsqm_buf_t *b, uint32_t cp) {
    /* Reject embedded NUL and unpaired UTF-16 surrogates (RFC 3629 / RFC 8259) */
    if (cp == 0U || (cp >= 0xD800U && cp <= 0xDFFFU) || cp > 0x10FFFFU) return false;
    unsigned char u[4];
    if (cp <= 0x7FU) {
        u[0] = (unsigned char)cp;
        return ecsqm_buf_append(b, (const char *)u, 1);
    } else if (cp <= 0x7FFU) {
        u[0] = (unsigned char)(0xC0U | (cp >> 6));
        u[1] = (unsigned char)(0x80U | (cp & 0x3FU));
        return ecsqm_buf_append(b, (const char *)u, 2);
    } else if (cp <= 0xFFFFU) {
        u[0] = (unsigned char)(0xE0U | (cp >> 12));
        u[1] = (unsigned char)(0x80U | ((cp >> 6) & 0x3FU));
        u[2] = (unsigned char)(0x80U | (cp & 0x3FU));
        return ecsqm_buf_append(b, (const char *)u, 3);
    }
    u[0] = (unsigned char)(0xF0U | (cp >> 18));
    u[1] = (unsigned char)(0x80U | ((cp >> 12) & 0x3FU));
    u[2] = (unsigned char)(0x80U | ((cp >> 6) & 0x3FU));
    u[3] = (unsigned char)(0x80U | (cp & 0x3FU));
    return ecsqm_buf_append(b, (const char *)u, 4);
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static char *jp_parse_raw_string(json_parser_t *p, size_t *out_len) {
    if (p->pos >= p->len || p->src[p->pos] != '"') {
        jp_set_err(p, "Expected '\"'");
        return NULL;
    }
    p->pos++;
    ecsqm_buf_t b;
    ecsqm_buf_init(&b);
    if (!ecsqm_buf_reserve(&b, 16)) return NULL;
    b.data[0] = '\0';

    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->src[p->pos++];
        if (c == '"') {
            if (out_len) *out_len = b.len;
            return b.data;
        }
        if (c < 0x20U) {
            jp_set_err(p, "Unescaped control character in JSON string");
            ecsqm_buf_free(&b);
            return NULL;
        }
        if (c == '\\') {
            if (p->pos >= p->len) {
                jp_set_err(p, "Unterminated escape in JSON string");
                ecsqm_buf_free(&b);
                return NULL;
            }
            char e = p->src[p->pos++];
            bool app_ok = false;
            switch (e) {
                case '"':  app_ok = ecsqm_buf_append(&b, "\"", 1); break;
                case '\\': app_ok = ecsqm_buf_append(&b, "\\", 1); break;
                case '/':  app_ok = ecsqm_buf_append(&b, "/", 1);  break;
                case 'b':  app_ok = ecsqm_buf_append(&b, "\b", 1); break;
                case 'f':  app_ok = ecsqm_buf_append(&b, "\f", 1); break;
                case 'n':  app_ok = ecsqm_buf_append(&b, "\n", 1); break;
                case 'r':  app_ok = ecsqm_buf_append(&b, "\r", 1); break;
                case 't':  app_ok = ecsqm_buf_append(&b, "\t", 1); break;
                case 'u': {
                    if (p->pos + 4 > p->len) {
                        jp_set_err(p, "Truncated \\uXXXX escape");
                        ecsqm_buf_free(&b);
                        return NULL;
                    }
                    int h0 = hex_val(p->src[p->pos]), h1 = hex_val(p->src[p->pos + 1]);
                    int h2 = hex_val(p->src[p->pos + 2]), h3 = hex_val(p->src[p->pos + 3]);
                    if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) {
                        jp_set_err(p, "Invalid hex in \\uXXXX escape");
                        ecsqm_buf_free(&b);
                        return NULL;
                    }
                    uint32_t cp = (uint32_t)((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
                    p->pos += 4;
                    if (cp >= 0xD800U && cp <= 0xDBFFU && p->pos + 6 <= p->len &&
                        p->src[p->pos] == '\\' && p->src[p->pos + 1] == 'u') {
                        int l0 = hex_val(p->src[p->pos + 2]), l1 = hex_val(p->src[p->pos + 3]);
                        int l2 = hex_val(p->src[p->pos + 4]), l3 = hex_val(p->src[p->pos + 5]);
                        if (l0 >= 0 && l1 >= 0 && l2 >= 0 && l3 >= 0) {
                            uint32_t low = (uint32_t)((l0 << 12) | (l1 << 8) | (l2 << 4) | l3);
                            if (low >= 0xDC00U && low <= 0xDFFFU) {
                                cp = 0x10000U + (((cp - 0xD800U) << 10) | (low - 0xDC00U));
                                p->pos += 6;
                            }
                        }
                    }
                    if (cp == 0U || (cp >= 0xD800U && cp <= 0xDFFFU)) {
                        jp_set_err(p, "Embedded NUL or unpaired UTF-16 surrogate rejected");
                        ecsqm_buf_free(&b);
                        return NULL;
                    }
                    app_ok = append_utf8_codepoint(&b, cp);
                    break;
                }
                default:
                    jp_set_err(p, "Invalid JSON escape character");
                    ecsqm_buf_free(&b);
                    return NULL;
            }
            if (!app_ok) {
                jp_set_err(p, "Out of memory appending escaped JSON character");
                ecsqm_buf_free(&b);
                return NULL;
            }
        } else {
            char ch = (char)c;
            if (!ecsqm_buf_append(&b, &ch, 1)) {
                jp_set_err(p, "Out of memory appending JSON character");
                ecsqm_buf_free(&b);
                return NULL;
            }
        }
    }
    jp_set_err(p, "Unterminated JSON string");
    ecsqm_buf_free(&b);
    return NULL;
}

static ecsqm_json_t *jp_parse_value(json_parser_t *p, int depth);

static ecsqm_json_t *jp_parse_number(json_parser_t *p) {
    size_t start = p->pos;
    if (p->src[p->pos] == '-') p->pos++;
    if (p->pos >= p->len || !isdigit((unsigned char)p->src[p->pos])) {
        jp_set_err(p, "NON_INTEGER_NUMBER_OR_CONSTANT rejected");
        return NULL;
    }
    if (p->src[p->pos] == '0') {
        p->pos++;
        if (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) {
            jp_set_err(p, "Leading zero in JSON number rejected");
            return NULL;
        }
    } else {
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) p->pos++;
    }

    bool is_float = false;
    if (p->pos < p->len && p->src[p->pos] == '.') {
        is_float = true;
        p->pos++;
        if (p->pos >= p->len || !isdigit((unsigned char)p->src[p->pos])) {
            jp_set_err(p, "Malformed decimal fraction");
            return NULL;
        }
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) p->pos++;
    }
    if (p->pos < p->len && (p->src[p->pos] == 'e' || p->src[p->pos] == 'E')) {
        is_float = true;
        p->pos++;
        if (p->pos < p->len && (p->src[p->pos] == '+' || p->src[p->pos] == '-')) p->pos++;
        if (p->pos >= p->len || !isdigit((unsigned char)p->src[p->pos])) {
            jp_set_err(p, "Malformed exponent");
            return NULL;
        }
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) p->pos++;
    }

    size_t nlen = p->pos - start;
    char tmp[128];
    if (nlen >= sizeof(tmp)) {
        jp_set_err(p, "JSON numeric literal too long");
        return NULL;
    }
    memcpy(tmp, p->src + start, nlen);
    tmp[nlen] = '\0';

    if (is_float) {
        if (p->strict_int) {
            jp_set_err(p, "NON_INTEGER_NUMBER_OR_CONSTANT rejected by strict rational contract");
            return NULL;
        }
        errno = 0;
        char *endp = NULL;
        double d = strtod(tmp, &endp);
        if (!isfinite(d) || d == HUGE_VAL || d == -HUGE_VAL || endp != tmp + nlen) {
            jp_set_err(p, "Non-finite float rejected");
            return NULL;
        }
        ecsqm_json_t *v = json_alloc(ECSQM_JSON_FLOAT);
        if (v) v->u.f = d;
        return v;
    }

    errno = 0;
    char *endp = NULL;
    long long iv = strtoll(tmp, &endp, 10);
    if (errno == ERANGE || endp != tmp + nlen) {
        jp_set_err(p, "Integer literal overflow");
        return NULL;
    }
    ecsqm_json_t *v = json_alloc(ECSQM_JSON_INT);
    if (v) v->u.i = (int64_t)iv;
    return v;
}

static ecsqm_json_t *jp_parse_value(json_parser_t *p, int depth) {
    if (depth > ECSQM_JSON_MAX_DEPTH) {
        jp_set_err(p, "JSON nesting exceeds maximum depth 64");
        return NULL;
    }
    jp_skip_ws(p);
    if (p->pos >= p->len) {
        jp_set_err(p, "Unexpected end of JSON");
        return NULL;
    }
    char c = p->src[p->pos];
    if (c == '"') {
        size_t slen = 0;
        char *s = jp_parse_raw_string(p, &slen);
        if (!s) return NULL;
        ecsqm_json_t *v = json_alloc(ECSQM_JSON_STR);
        if (!v) { free(s); return NULL; }
        v->u.s.ptr = s;
        v->u.s.len = slen;
        return v;
    }
    if (c == '{') {
        p->pos++;
        ecsqm_json_t *obj = json_alloc(ECSQM_JSON_OBJ);
        if (!obj) return NULL;
        jp_skip_ws(p);
        if (p->pos < p->len && p->src[p->pos] == '}') {
            p->pos++;
            return obj;
        }
        while (p->pos < p->len) {
            jp_skip_ws(p);
            size_t klen = 0;
            char *key = jp_parse_raw_string(p, &klen);
            if (!key) { ecsqm_json_free(obj); return NULL; }

            /* Always reject duplicate keys deterministically! */
            for (size_t i = 0; i < obj->u.obj.count; ++i) {
                if (strcmp(obj->u.obj.pairs[i].key, key) == 0) {
                    jp_set_err(p, "DUPLICATE_JSON_KEY rejected");
                    free(key);
                    ecsqm_json_free(obj);
                    return NULL;
                }
            }

            jp_skip_ws(p);
            if (p->pos >= p->len || p->src[p->pos] != ':') {
                jp_set_err(p, "Expected ':' after object key");
                free(key);
                ecsqm_json_free(obj);
                return NULL;
            }
            p->pos++;
            ecsqm_json_t *val = jp_parse_value(p, depth + 1);
            if (!val) {
                free(key);
                ecsqm_json_free(obj);
                return NULL;
            }
            if (obj->u.obj.count == obj->u.obj.cap) {
                if (obj->u.obj.cap > SIZE_MAX / (2 * sizeof(ecsqm_json_kv_t))) {
                    jp_set_err(p, "JSON object size overflow");
                    free(key); ecsqm_json_free(val); ecsqm_json_free(obj); return NULL;
                }
                size_t ncap = obj->u.obj.cap ? obj->u.obj.cap * 2 : 8;
                ecsqm_json_kv_t *np = (ecsqm_json_kv_t *)realloc(obj->u.obj.pairs, ncap * sizeof(ecsqm_json_kv_t));
                if (!np) { jp_set_err(p, "Out of memory"); free(key); ecsqm_json_free(val); ecsqm_json_free(obj); return NULL; }
                obj->u.obj.pairs = np;
                obj->u.obj.cap = ncap;
            }
            obj->u.obj.pairs[obj->u.obj.count].key = key;
            obj->u.obj.pairs[obj->u.obj.count].val = val;
            obj->u.obj.count++;

            jp_skip_ws(p);
            if (p->pos < p->len && p->src[p->pos] == ',') {
                p->pos++;
                continue;
            }
            if (p->pos < p->len && p->src[p->pos] == '}') {
                p->pos++;
                return obj;
            }
            jp_set_err(p, "Expected ',' or '}' in object");
            ecsqm_json_free(obj);
            return NULL;
        }
        jp_set_err(p, "Unterminated JSON object");
        ecsqm_json_free(obj);
        return NULL;
    }
    if (c == '[') {
        p->pos++;
        ecsqm_json_t *arr = json_alloc(ECSQM_JSON_ARR);
        if (!arr) return NULL;
        jp_skip_ws(p);
        if (p->pos < p->len && p->src[p->pos] == ']') {
            p->pos++;
            return arr;
        }
        while (p->pos < p->len) {
            ecsqm_json_t *item = jp_parse_value(p, depth + 1);
            if (!item) { ecsqm_json_free(arr); return NULL; }
            if (arr->u.arr.count == arr->u.arr.cap) {
                if (arr->u.arr.cap > SIZE_MAX / (2 * sizeof(ecsqm_json_t *))) {
                    jp_set_err(p, "JSON array size overflow");
                    ecsqm_json_free(item); ecsqm_json_free(arr); return NULL;
                }
                size_t ncap = arr->u.arr.cap ? arr->u.arr.cap * 2 : 8;
                ecsqm_json_t **ni = (ecsqm_json_t **)realloc(arr->u.arr.items, ncap * sizeof(ecsqm_json_t *));
                if (!ni) { jp_set_err(p, "Out of memory"); ecsqm_json_free(item); ecsqm_json_free(arr); return NULL; }
                arr->u.arr.items = ni;
                arr->u.arr.cap = ncap;
            }
            arr->u.arr.items[arr->u.arr.count++] = item;
            jp_skip_ws(p);
            if (p->pos < p->len && p->src[p->pos] == ',') {
                p->pos++;
                continue;
            }
            if (p->pos < p->len && p->src[p->pos] == ']') {
                p->pos++;
                return arr;
            }
            jp_set_err(p, "Expected ',' or ']' in array");
            ecsqm_json_free(arr);
            return NULL;
        }
        jp_set_err(p, "Unterminated JSON array");
        ecsqm_json_free(arr);
        return NULL;
    }
    if (c == 't' && p->pos + 4 <= p->len && memcmp(p->src + p->pos, "true", 4) == 0) {
        p->pos += 4;
        ecsqm_json_t *v = json_alloc(ECSQM_JSON_BOOL);
        if (v) v->u.b = true;
        return v;
    }
    if (c == 'f' && p->pos + 5 <= p->len && memcmp(p->src + p->pos, "false", 5) == 0) {
        p->pos += 5;
        ecsqm_json_t *v = json_alloc(ECSQM_JSON_BOOL);
        if (v) v->u.b = false;
        return v;
    }
    if (c == 'n' && p->pos + 4 <= p->len && memcmp(p->src + p->pos, "null", 4) == 0) {
        p->pos += 4;
        return json_alloc(ECSQM_JSON_NULL);
    }
    if (c == '-' || isdigit((unsigned char)c)) {
        return jp_parse_number(p);
    }
    /* Rejects NaN, Infinity, -Infinity, undefined, etc. deterministically! */
    jp_set_err(p, "NON_INTEGER_NUMBER_OR_CONSTANT or invalid JSON token rejected");
    return NULL;
}

ecsqm_json_t *ecsqm_json_parse(const char *src, size_t len, bool strict_integers_only, char *err_buf, size_t err_cap) {
    if (err_buf && err_cap > 0) err_buf[0] = '\0';
    if (!src) {
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "NULL JSON input");
        return NULL;
    }
    /* Strip UTF-8 BOM if present */
    if (len >= 3 && (unsigned char)src[0] == 0xEFU && (unsigned char)src[1] == 0xBBU && (unsigned char)src[2] == 0xBFU) {
        src += 3;
        len -= 3;
    }
    json_parser_t p = { src, len, 0, strict_integers_only, err_buf, err_cap };
    ecsqm_json_t *root = jp_parse_value(&p, 0);
    if (!root) return NULL;
    jp_skip_ws(&p);
    if (p.pos != p.len) {
        jp_set_err(&p, "Trailing data after root JSON value");
        ecsqm_json_free(root);
        return NULL;
    }
    return root;
}

const ecsqm_json_t *ecsqm_json_get(const ecsqm_json_t *obj, const char *key) {
    if (!obj || obj->kind != ECSQM_JSON_OBJ || !key) return NULL;
    for (size_t i = 0; i < obj->u.obj.count; ++i) {
        if (strcmp(obj->u.obj.pairs[i].key, key) == 0) {
            return obj->u.obj.pairs[i].val;
        }
    }
    return NULL;
}

const char *ecsqm_json_get_str(const ecsqm_json_t *obj, const char *key, const char *def_val) {
    const ecsqm_json_t *v = ecsqm_json_get(obj, key);
    if (!v || v->kind != ECSQM_JSON_STR) return def_val;
    return v->u.s.ptr ? v->u.s.ptr : def_val;
}

bool ecsqm_json_get_int(const ecsqm_json_t *obj, const char *key, int64_t *out_val) {
    const ecsqm_json_t *v = ecsqm_json_get(obj, key);
    if (!v || v->kind != ECSQM_JSON_INT) return false;
    if (out_val) *out_val = v->u.i;
    return true;
}

bool ecsqm_json_get_num(const ecsqm_json_t *obj, const char *key, double *out_val) {
    const ecsqm_json_t *v = ecsqm_json_get(obj, key);
    if (!v) return false;
    if (v->kind == ECSQM_JSON_INT) {
        if (out_val) *out_val = (double)v->u.i;
        return true;
    }
    if (v->kind == ECSQM_JSON_FLOAT && isfinite(v->u.f)) {
        if (out_val) *out_val = v->u.f;
        return true;
    }
    return false;
}

bool ecsqm_json_get_bool_strict(const ecsqm_json_t *obj, const char *key, bool *out_val) {
    const ecsqm_json_t *v = ecsqm_json_get(obj, key);
    if (!v || v->kind != ECSQM_JSON_BOOL) return false;
    if (out_val) *out_val = v->u.b;
    return true;
}

static int cmp_kv_ptrs(const void *a, const void *b) {
    const ecsqm_json_kv_t *ka = *(const ecsqm_json_kv_t *const *)a;
    const ecsqm_json_kv_t *kb = *(const ecsqm_json_kv_t *const *)b;
    return strcmp(ka->key, kb->key);
}

bool ecsqm_json_dump_canonical(const ecsqm_json_t *v, ecsqm_buf_t *out, bool strict_no_floats) {
    if (!out) return false;
    if (!v) return ecsqm_buf_puts(out, "null");
    switch (v->kind) {
        case ECSQM_JSON_NULL:
            return ecsqm_buf_puts(out, "null");
        case ECSQM_JSON_BOOL:
            return ecsqm_buf_puts(out, v->u.b ? "true" : "false");
        case ECSQM_JSON_INT:
            return ecsqm_buf_printf(out, "%lld", (long long)v->u.i);
        case ECSQM_JSON_FLOAT: {
            if (strict_no_floats || !isfinite(v->u.f)) return false;
            double dv = (v->u.f == 0.0) ? 0.0 : v->u.f; /* Normalize -0.0 to 0.0 */
            return ecsqm_buf_printf(out, "%.17g", dv);
        }
        case ECSQM_JSON_STR:
            return ecsqm_buf_append_json_str(out, v->u.s.ptr ? v->u.s.ptr : "");
        case ECSQM_JSON_ARR:
            if (!ecsqm_buf_puts(out, "[")) return false;
            for (size_t i = 0; i < v->u.arr.count; ++i) {
                if (i > 0 && !ecsqm_buf_puts(out, ",")) return false;
                if (!ecsqm_json_dump_canonical(v->u.arr.items[i], out, strict_no_floats)) return false;
            }
            return ecsqm_buf_puts(out, "]");
        case ECSQM_JSON_OBJ: {
            if (!ecsqm_buf_puts(out, "{")) return false;
            size_t n = v->u.obj.count;
            if (n > 0) {
                const ecsqm_json_kv_t **sorted = (const ecsqm_json_kv_t **)malloc(n * sizeof(*sorted));
                if (!sorted) return false;
                for (size_t i = 0; i < n; ++i) sorted[i] = &v->u.obj.pairs[i];
                qsort(sorted, n, sizeof(*sorted), cmp_kv_ptrs);
                for (size_t i = 0; i < n; ++i) {
                    if (i > 0 && !ecsqm_buf_puts(out, ",")) { free(sorted); return false; }
                    if (!ecsqm_buf_append_json_str(out, sorted[i]->key)) { free(sorted); return false; }
                    if (!ecsqm_buf_puts(out, ":")) { free(sorted); return false; }
                    if (!ecsqm_json_dump_canonical(sorted[i]->val, out, strict_no_floats)) { free(sorted); return false; }
                }
                free(sorted);
            }
            return ecsqm_buf_puts(out, "}");
        }
    }
    return false;
}

/* ---------------- Stage 0: Strict Rational Metrics & GAH Assessment Builder ---------------- */

bool ecsqm_rational_init(
    ecsqm_rational_t *m,
    const char *id,
    const char *name,
    int64_t num,
    int64_t den,
    bool critical,
    bool has_base,
    int64_t bnum,
    int64_t bden
) {
    if (!m || !id || !*id || !name || !*name) return false;
    if (num < 0 || den <= 0 || num > den) return false;
    if (has_base && (bnum < 0 || bden <= 0 || bnum > bden)) return false;
    memset(m, 0, sizeof(*m));
    int r1 = snprintf(m->metric_id, sizeof(m->metric_id), "%s", id);
    int r2 = snprintf(m->name, sizeof(m->name), "%s", name);
    if (r1 < 0 || (size_t)r1 >= sizeof(m->metric_id) || r2 < 0 || (size_t)r2 >= sizeof(m->name)) return false;
    m->numerator = num;
    m->denominator = den;
    m->critical = critical;
    m->has_baseline = has_base;
    m->base_numerator = has_base ? bnum : 0;
    m->base_denominator = has_base ? bden : 0;
    return true;
}

bool ecsqm_rational_to_json(const ecsqm_rational_t *m, ecsqm_buf_t *out) {
    if (!m || !out) return false;
    if (!memchr(m->metric_id, '\0', sizeof(m->metric_id)) || !memchr(m->name, '\0', sizeof(m->name))) return false;
    if (m->numerator < 0 || m->denominator <= 0 || m->numerator > m->denominator) return false;
    if (m->has_baseline && (m->base_numerator < 0 || m->base_denominator <= 0 || m->base_numerator > m->base_denominator)) return false;
    if (!ecsqm_buf_puts(out, "{\"baseline\":")) return false;
    if (m->has_baseline) {
        if (!ecsqm_buf_printf(out, "{\"denominator\":%lld,\"numerator\":%lld}",
                              (long long)m->base_denominator, (long long)m->base_numerator)) return false;
    } else {
        if (!ecsqm_buf_puts(out, "null")) return false;
    }
    if (!ecsqm_buf_printf(out, ",\"critical\":%s,\"denominator\":%lld,\"metric_id\":",
                          m->critical ? "true" : "false", (long long)m->denominator)) return false;
    if (!ecsqm_buf_append_json_str(out, m->metric_id)) return false;
    if (!ecsqm_buf_puts(out, ",\"name\":")) return false;
    if (!ecsqm_buf_append_json_str(out, m->name)) return false;
    return ecsqm_buf_printf(out, ",\"numerator\":%lld}", (long long)m->numerator);
}

static int cmp_rational_ptrs(const void *a, const void *b) {
    const ecsqm_rational_t *ra = *(const ecsqm_rational_t *const *)a;
    const ecsqm_rational_t *rb = *(const ecsqm_rational_t *const *)b;
    return strcmp(ra->metric_id, rb->metric_id);
}

bool ecsqm_build_gah_request_json(
    const char *request_id,
    const char *target_canonical_json,
    const ecsqm_rational_t *metrics,
    size_t metric_count,
    bool required_missing,
    bool critical_missing,
    bool integrity_failure,
    bool forbidden_violation,
    bool critical_violation,
    bool warning,
    int64_t observed_at,
    ecsqm_buf_t *out
) {
    if (!request_id || !*request_id || !target_canonical_json || !*target_canonical_json || !metrics || metric_count == 0 || !out) return false;
    time_t raw_t = time(NULL);
    int64_t now_ep = observed_at > 0 ? observed_at : (raw_t != (time_t)-1 ? (int64_t)raw_t : 0);
    if (now_ep < 0) return false;

    /* Validate & canonicalize target_canonical_json strictly without floats */
    char terr[128];
    ecsqm_json_t *tdoc = ecsqm_json_parse(target_canonical_json, strlen(target_canonical_json), true, terr, sizeof(terr));
    if (!tdoc) return false;
    ecsqm_buf_t tcanon;
    ecsqm_buf_init(&tcanon);
    if (!ecsqm_json_dump_canonical(tdoc, &tcanon, true)) {
        ecsqm_json_free(tdoc);
        ecsqm_buf_free(&tcanon);
        return false;
    }
    ecsqm_json_free(tdoc);

    char target_dig[65], contract_dig[65];
    ecsqm_sha256_hex(tcanon.data, tcanon.len, target_dig);
    ecsqm_buf_free(&tcanon);
    static const char CVER[] = "ecsqm.gah-contract.v1";
    ecsqm_sha256_hex(CVER, sizeof(CVER) - 1, contract_dig);

    const ecsqm_rational_t **sorted_m = (const ecsqm_rational_t **)malloc(metric_count * sizeof(*sorted_m));
    if (!sorted_m) return false;
    for (size_t i = 0; i < metric_count; ++i) {
        if (!memchr(metrics[i].metric_id, '\0', sizeof(metrics[i].metric_id)) || !metrics[i].metric_id[0]) {
            free(sorted_m);
            return false;
        }
        sorted_m[i] = &metrics[i];
    }
    qsort(sorted_m, metric_count, sizeof(*sorted_m), cmp_rational_ptrs);
    for (size_t i = 1; i < metric_count; ++i) {
        if (strcmp(sorted_m[i - 1]->metric_id, sorted_m[i]->metric_id) == 0) {
            free(sorted_m);
            return false;
        }
    }

    ecsqm_buf_t tmp;
    ecsqm_buf_init(&tmp);
    bool ok = ecsqm_buf_printf(&tmp, "{\"assessed_at\":%lld,\"contract_digest\":\"%s\",",
                               (long long)now_ep, contract_dig) &&
              ecsqm_buf_printf(&tmp, "\"critical_missing\":%s,\"critical_violation\":%s,",
                               critical_missing ? "true" : "false", critical_violation ? "true" : "false") &&
              ecsqm_buf_printf(&tmp, "\"forbidden_violation\":%s,\"integrity_failure\":%s,\"metrics\":[",
                               forbidden_violation ? "true" : "false", integrity_failure ? "true" : "false");
    for (size_t i = 0; i < metric_count && ok; ++i) {
        if (i > 0) ok = ecsqm_buf_puts(&tmp, ",");
        if (ok) ok = ecsqm_rational_to_json(sorted_m[i], &tmp);
    }
    free(sorted_m);
    if (ok) ok = ecsqm_buf_printf(&tmp, "],\"observed_at\":%lld,\"purpose\":\"component_validation\",\"request_id\":",
                                  (long long)now_ep) &&
                 ecsqm_buf_append_json_str(&tmp, request_id) &&
                 ecsqm_buf_printf(&tmp, ",\"required_missing\":%s,\"schema_version\":1,\"target_digest\":\"%s\",\"warning\":%s}",
                                  required_missing ? "true" : "false", target_dig, warning ? "true" : "false");
    if (!ok) {
        ecsqm_buf_free(&tmp);
        return false;
    }

    char err[128];
    ecsqm_json_t *chk = ecsqm_json_parse(tmp.data, tmp.len, true, err, sizeof(err));
    if (!chk) {
        ecsqm_buf_free(&tmp);
        return false;
    }
    ecsqm_json_free(chk);
    ok = ecsqm_buf_append(out, tmp.data, tmp.len);
    ecsqm_buf_free(&tmp);
    return ok;
}

/* Strip leading `<think>...</think>` ONLY when `<think>` precedes the opening `{`!
 * Never jump past `{` when literal `"</think>"` appears inside a JSON string value.
 */
ecsqm_json_t *ecsqm_extract_llm_json_object(const char *raw_content) {
    if (!raw_content) return NULL;
    const char *scan = raw_content;
    while (*scan && isspace((unsigned char)*scan)) scan++;
    const char *first_brace = strchr(scan, '{');
    const char *think_open  = strstr(scan, "<think>");
    if (think_open && (!first_brace || think_open < first_brace)) {
        const char *think_close = strstr(think_open, "</think>");
        if (think_close) scan = think_close + 8;
    }

    for (const char *s = strchr(scan, '{'); s != NULL; s = strchr(s + 1, '{')) {
        int depth = 0;
        bool in_str = false, esc = false;
        for (const char *q = s; *q; ++q) {
            char c = *q;
            if (in_str) {
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == '"') in_str = false;
            } else {
                if (c == '"') in_str = true;
                else if (c == '{') depth++;
                else if (c == '}') {
                    depth--;
                    if (depth == 0) {
                        char err[128];
                        ecsqm_json_t *obj = ecsqm_json_parse(s, (size_t)(q - s + 1), false, err, sizeof(err));
                        if (obj && obj->kind == ECSQM_JSON_OBJ) return obj;
                        ecsqm_json_free(obj);
                        break;
                    }
                }
            }
        }
    }
    return NULL;
}
