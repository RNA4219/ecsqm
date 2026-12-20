/*
 * SPDX-License-Identifier: LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 R_N_A (Original developer: RNA4219)
 *
 * Stage 5 & 7 (C11 Native + SHA-256-Keyed BM25 KB + Bessel/Webb-6pt Wild Bootstrap DiD + Hardened 4-Stage WAL Gov):
 *   1. Dynamically Resizing Hybrid JA/EN BM25 + Structured 8-Axis + 1-Hop Refutation Selector & UTF-8-Safe Sankai Packer
 *   2. Callaway-Sant'Anna Cohort-Time ATT(g,t) with Within-Cohort Unbiased Bessel SEs + 4,999-Draw Null-Imposed
 *      Webb 6-Point Wild Cluster Bootstrap (Studentized + Unstudentized Zero-SE Fallback) + Identified BJS + TWFE
 *   3. 2D ODC (`defect_type x trigger`) x Blameless STAMP/CAST Postmortem -> Automatic Assurance Revocation
 *   4. Genuine 4-Stage (`draft` -> `holdout_evaluated` -> `canary_validated` -> `promoted`) Self-Improvement
 *      Governance Ledger Persisted via Disk-Fsynced Optimistic CAS WAL
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "ecsqm.h"

#include <ctype.h>
#include <float.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static unsigned char ascii_lc(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + ('a' - 'A')) : c;
}

static int ascii_ci_contains(const char *hay, const char *needle) {
    if (!hay || !needle || !*needle) return 0;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; ++p) {
        size_t i = 0;
        while (i < nl && p[i] && ascii_lc((unsigned char)p[i]) == ascii_lc((unsigned char)needle[i])) i++;
        if (i == nl) return 1;
    }
    return 0;
}

static bool ascii_ci_eq_trimmed(const char *a, const char *b) {
    if (!a || !b) return false;
    while (*a && isspace((unsigned char)*a)) a++;
    while (*b && isspace((unsigned char)*b)) b++;
    size_t la = strlen(a), lb = strlen(b);
    while (la > 0 && isspace((unsigned char)a[la - 1])) la--;
    while (lb > 0 && isspace((unsigned char)b[lb - 1])) lb--;
    if (la != lb) return false;
    for (size_t i = 0; i < la; ++i) {
        if (ascii_lc((unsigned char)a[i]) != ascii_lc((unsigned char)b[i])) return false;
    }
    return true;
}

static bool sub_str_in_slice(const char *slice, size_t slen, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || slen < nlen) return false;
    for (size_t i = 0; i + nlen <= slen; ++i) {
        if (memcmp(slice + i, needle, nlen) == 0) return true;
    }
    return false;
}

static bool sub_ci_in_slice(const char *slice, size_t slen, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || slen < nlen) return false;
    for (size_t i = 0; i + nlen <= slen; ++i) {
        size_t k = 0;
        while (k < nlen && ascii_lc((unsigned char)slice[i + k]) == ascii_lc((unsigned char)needle[k])) k++;
        if (k == nlen) return true;
    }
    return false;
}

/* Return largest prefix <= max_bytes that never splits a multi-byte UTF-8 codepoint */
static size_t utf8_safe_prefix_len(const char *s, size_t avail_len, size_t max_bytes) {
    if (!s || avail_len == 0 || max_bytes == 0) return 0;
    if (max_bytes >= avail_len) return avail_len;
    size_t cut = max_bytes;
    while (cut > 0 && (((unsigned char)s[cut] & 0xC0U) == 0x80U)) {
        cut--;
    }
    if (cut > 0) {
        size_t lead = cut - 1;
        while (lead > 0 && (((unsigned char)s[lead] & 0xC0U) == 0x80U)) lead--;
        unsigned char b0 = (unsigned char)s[lead];
        size_t need = 1;
        if (b0 >= 0x80U) {
            if ((b0 & 0xE0U) == 0xC0U) need = 2;
            else if ((b0 & 0xF0U) == 0xE0U) need = 3;
            else if ((b0 & 0xF8U) == 0xF0U) need = 4;
        }
        if (lead + need > cut) cut = lead;
    }
    return cut;
}

/* ---------------- 1. Pre-Indexed Resizing Hybrid JA/EN BM25 + 8-Axis KB Portfolio Selector ---------------- */

typedef struct {
    uint32_t doc_idx;
    uint32_t tf;
    int32_t  next;
} kb_posting_t;

typedef struct {
    uint64_t hash;
    char    *term;
    uint32_t df;
    int32_t  head;
} kb_term_slot_t;

typedef struct {
    uint64_t hash;
    char    *str;
} kb_raw_tok_t;

typedef struct {
    kb_term_slot_t *slots;
    size_t          cap;
    size_t          count;
} kb_term_tab_t;

static char *kb_strndup(const char *s, size_t n) {
    char *p = (char *)malloc(n + 1);
    if (!p) return NULL;
    if (n > 0) memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

static bool kb_tab_init(kb_term_tab_t *t, size_t pow2_cap) {
    t->slots = (kb_term_slot_t *)calloc(pow2_cap, sizeof(kb_term_slot_t));
    if (!t->slots) { t->cap = 0; t->count = 0; return false; }
    t->cap = pow2_cap;
    t->count = 0;
    return true;
}

static void kb_tab_free(kb_term_tab_t *t) {
    if (t->slots) {
        for (size_t i = 0; i < t->cap; ++i) free(t->slots[i].term);
    }
    free(t->slots);
    t->slots = NULL;
    t->cap = 0;
    t->count = 0;
}

static bool kb_tab_grow(kb_term_tab_t *t) {
    if (t->cap > SIZE_MAX / (2 * sizeof(kb_term_slot_t))) return false;
    size_t ncap = t->cap * 2;
    kb_term_slot_t *ns = (kb_term_slot_t *)calloc(ncap, sizeof(kb_term_slot_t));
    if (!ns) return false;
    size_t nmask = ncap - 1;
    for (size_t i = 0; i < t->cap; ++i) {
        if (t->slots[i].hash == 0) continue;
        size_t idx = (size_t)(t->slots[i].hash & nmask);
        while (ns[idx].hash != 0) idx = (idx + 1) & nmask;
        ns[idx] = t->slots[i];
    }
    free(t->slots);
    t->slots = ns;
    t->cap = ncap;
    return true;
}

static size_t kb_find_term_slot(kb_term_tab_t *t, uint64_t h, const char *term_s, bool create) {
    if (!t->slots || t->cap == 0 || !term_s) return SIZE_MAX;
    if (create && (t->count + 1) * 10 > t->cap * 6) {
        if (!kb_tab_grow(t)) return SIZE_MAX;
    }
    if (h == 0) h = 1;
    size_t mask = t->cap - 1;
    size_t idx = (size_t)(h & mask);
    while (t->slots[idx].hash != 0) {
        if (t->slots[idx].hash == h && t->slots[idx].term && strcmp(t->slots[idx].term, term_s) == 0) {
            return idx;
        }
        idx = (idx + 1) & mask;
    }
    if (!create) return SIZE_MAX;
    char *dup = kb_strndup(term_s, strlen(term_s));
    if (!dup) return SIZE_MAX;
    t->slots[idx].hash = h;
    t->slots[idx].term = dup;
    t->slots[idx].df = 0;
    t->slots[idx].head = -1;
    t->count++;
    return idx;
}

static void free_raw_toks(kb_raw_tok_t *arr, size_t n) {
    if (!arr) return;
    for (size_t i = 0; i < n; ++i) free(arr[i].str);
    free(arr);
}

static bool push_raw_tok(kb_raw_tok_t **arr, size_t *n, size_t *cap, const char *s, size_t len) {
    uint64_t h = ecsqm_fnv1a64(s, len);
    if (h == 0) h = 1; /* Reserve 0 strictly as empty-slot sentinel */
    if (*n == *cap) {
        if (*cap > SIZE_MAX / (2 * sizeof(kb_raw_tok_t))) return false;
        size_t nc = (*cap) * 2;
        kb_raw_tok_t *na = (kb_raw_tok_t *)realloc(*arr, nc * sizeof(kb_raw_tok_t));
        if (!na) return false;
        *arr = na;
        *cap = nc;
    }
    char *dup = kb_strndup(s, len);
    if (!dup) return false;
    (*arr)[*n].hash = h;
    (*arr)[*n].str = dup;
    (*n)++;
    return true;
}

static int cmp_raw_tok_asc(const void *a, const void *b) {
    const kb_raw_tok_t *x = (const kb_raw_tok_t *)a;
    const kb_raw_tok_t *y = (const kb_raw_tok_t *)b;
    if (x->hash != y->hash) return (x->hash < y->hash) ? -1 : 1;
    return strcmp(x->str, y->str);
}

/* Linear O(N) hybrid ASCII word/subword + UTF-8 CJK 1-gram & 2-gram collision-free tokenizer */
static bool kb_tokenize_hybrid_alloc(const char *s, kb_raw_tok_t **out_arr, size_t *out_n) {
    *out_arr = NULL;
    *out_n = 0;
    if (!s || !*s) return true;
    size_t slen = strlen(s);
    size_t cap = 256, n = 0;
    kb_raw_tok_t *arr = (kb_raw_tok_t *)malloc(cap * sizeof(kb_raw_tok_t));
    if (!arr) return false;

    const unsigned char *p = (const unsigned char *)s;
    const unsigned char *end = p + slen;
    const unsigned char *prev_cjk_ptr = NULL;
    size_t prev_cjk_len = 0;

    while (p < end) {
        if (*p < 128U) {
            prev_cjk_ptr = NULL;
            prev_cjk_len = 0;
            if (isalnum(*p)) {
                ecsqm_buf_t word;
                ecsqm_buf_init(&word);
                while (p < end && *p < 128U && (isalnum(*p) || *p == '_' || *p == '-')) {
                    char lc = (char)ascii_lc(*p);
                    if (!ecsqm_buf_append(&word, &lc, 1)) { ecsqm_buf_free(&word); free_raw_toks(arr, n); return false; }
                    p++;
                }
                if (!push_raw_tok(&arr, &n, &cap, word.data ? word.data : "", word.len)) {
                    ecsqm_buf_free(&word); free_raw_toks(arr, n); return false;
                }
                if (word.data && (strchr(word.data, '-') || strchr(word.data, '_'))) {
                    size_t st = 0;
                    for (size_t k = 0; k <= word.len; ++k) {
                        if (k == word.len || word.data[k] == '-' || word.data[k] == '_') {
                            if (k - st >= 3) {
                                if (!push_raw_tok(&arr, &n, &cap, word.data + st, k - st)) {
                                    ecsqm_buf_free(&word); free_raw_toks(arr, n); return false;
                                }
                            }
                            st = k + 1;
                        }
                    }
                }
                ecsqm_buf_free(&word);
            } else {
                p++;
            }
        } else {
            size_t clen = 1;
            if ((*p & 0xE0U) == 0xC0U) clen = 2;
            else if ((*p & 0xF0U) == 0xE0U) clen = 3;
            else if ((*p & 0xF8U) == 0xF0U) clen = 4;
            size_t rem = (size_t)(end - p);
            if (clen > rem) clen = rem;
            if (!push_raw_tok(&arr, &n, &cap, (const char *)p, clen)) { free_raw_toks(arr, n); return false; }
            if (prev_cjk_ptr != NULL && prev_cjk_len + clen < 16) {
                char bg[16];
                memcpy(bg, prev_cjk_ptr, prev_cjk_len);
                memcpy(bg + prev_cjk_len, p, clen);
                if (!push_raw_tok(&arr, &n, &cap, bg, prev_cjk_len + clen)) { free_raw_toks(arr, n); return false; }
            }
            prev_cjk_ptr = p;
            prev_cjk_len = clen;
            p += clen;
        }
    }
    *out_arr = arr;
    *out_n = n;
    return true;
}

typedef struct {
    size_t doc_idx;
    double score;
} scored_doc_t;

static int cmp_scored_desc(const void *a, const void *b) {
    const scored_doc_t *xa = (const scored_doc_t *)a;
    const scored_doc_t *xb = (const scored_doc_t *)b;
    double sa = isfinite(xa->score) ? xa->score : -DBL_MAX;
    double sb = isfinite(xb->score) ? xb->score : -DBL_MAX;
    if (sb > sa) return 1;
    if (sb < sa) return -1;
    return (xa->doc_idx < xb->doc_idx) ? -1 : (xa->doc_idx > xb->doc_idx ? 1 : 0);
}

static bool json_val_matches_axis(const ecsqm_json_t *v, const char *q) {
    if (!v || !q || !*q) return false;
    if (v->kind == ECSQM_JSON_STR && v->u.s.ptr) {
        return ascii_ci_eq_trimmed(v->u.s.ptr, q) || ascii_ci_contains(v->u.s.ptr, q) != 0;
    }
    if (v->kind == ECSQM_JSON_ARR) {
        for (size_t i = 0; i < v->u.arr.count; ++i) {
            if (json_val_matches_axis(v->u.arr.items[i], q)) return true;
        }
    }
    return false;
}

static bool cls_axis_matches(const ecsqm_json_t *cls, const char *k1, const char *k2, const char *k3, const char *q) {
    if (!cls || cls->kind != ECSQM_JSON_OBJ || !q || !*q) return false;
    const ecsqm_json_t *v1 = k1 ? ecsqm_json_get(cls, k1) : NULL;
    const ecsqm_json_t *v2 = k2 ? ecsqm_json_get(cls, k2) : NULL;
    const ecsqm_json_t *v3 = k3 ? ecsqm_json_get(cls, k3) : NULL;
    if (v1 || v2 || v3) {
        return json_val_matches_axis(v1, q) || json_val_matches_axis(v2, q) || json_val_matches_axis(v3, q);
    }
    for (size_t i = 0; i < cls->u.obj.count; ++i) {
        if (json_val_matches_axis(cls->u.obj.pairs[i].val, q)) return true;
    }
    return false;
}

static bool pack_sankai_floor(const char *md, const char *skill_id, int budget, ecsqm_buf_t *out) {
    ecsqm_buf_t prohibs, accepts, body, packed, line_buf;
    ecsqm_buf_init(&prohibs);
    ecsqm_buf_init(&accepts);
    ecsqm_buf_init(&body);
    ecsqm_buf_init(&packed);
    ecsqm_buf_init(&line_buf);
    ecsqm_buf_puts(&prohibs, "[");
    ecsqm_buf_puts(&accepts, "[");
    size_t np = 0, na = 0;

    const char *p = md;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t l = nl ? (size_t)(nl - p) : strlen(p);
        if (l > 0 && p[l - 1] == '\r') l--;
        if (l > 0) {
            ecsqm_buf_clear(&line_buf);
            if (!ecsqm_buf_append(&line_buf, p, l)) {
                ecsqm_buf_free(&prohibs); ecsqm_buf_free(&accepts);
                ecsqm_buf_free(&body); ecsqm_buf_free(&packed); ecsqm_buf_free(&line_buf);
                return false;
            }

            bool is_proh = (sub_str_in_slice(p, l, "禁止") || sub_str_in_slice(p, l, "してはならない") ||
                            sub_ci_in_slice(p, l, "never") || sub_ci_in_slice(p, l, "must not") ||
                            sub_ci_in_slice(p, l, "forbidden") || sub_ci_in_slice(p, l, "prohibit"));
            bool is_acc  = (sub_str_in_slice(p, l, "検収") || sub_str_in_slice(p, l, "受入") || sub_str_in_slice(p, l, "基準") ||
                            sub_ci_in_slice(p, l, "verify") || sub_ci_in_slice(p, l, "acceptance") ||
                            sub_ci_in_slice(p, l, "criteria"));

            bool step_ok = true;
            if (is_proh) {
                if (np > 0 && !ecsqm_buf_puts(&prohibs, ",")) step_ok = false;
                if (step_ok && !ecsqm_buf_append_json_str(&prohibs, line_buf.data)) step_ok = false;
                np++;
            }
            if (step_ok && is_acc) {
                if (na > 0 && !ecsqm_buf_puts(&accepts, ",")) step_ok = false;
                if (step_ok && !ecsqm_buf_append_json_str(&accepts, line_buf.data)) step_ok = false;
                na++;
            }
            if (step_ok) {
                if (is_proh || is_acc) {
                    step_ok = ecsqm_buf_append(&packed, p, l) && ecsqm_buf_puts(&packed, "\n");
                } else {
                    step_ok = ecsqm_buf_append(&body, p, l) && ecsqm_buf_puts(&body, "\n");
                }
            }
            if (!step_ok) {
                ecsqm_buf_free(&prohibs); ecsqm_buf_free(&accepts);
                ecsqm_buf_free(&body); ecsqm_buf_free(&packed); ecsqm_buf_free(&line_buf);
                return false;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    bool close_ok = ecsqm_buf_puts(&prohibs, "]") && ecsqm_buf_puts(&accepts, "]");
    ecsqm_buf_free(&line_buf);
    if (!close_ok) {
        ecsqm_buf_free(&prohibs); ecsqm_buf_free(&accepts);
        ecsqm_buf_free(&body); ecsqm_buf_free(&packed);
        return false;
    }

    size_t bud = (budget > 0) ? (size_t)budget : 0U;
    if (bud > 10000000U) bud = 10000000U;
    size_t max_bytes = bud * 3U;
    if (packed.len < max_bytes && body.len > 0) {
        size_t rem = max_bytes - packed.len;
        size_t safe_rem = utf8_safe_prefix_len(body.data, body.len, rem);
        if (safe_rem > 0 && !ecsqm_buf_append(&packed, body.data, safe_rem)) {
            ecsqm_buf_free(&prohibs); ecsqm_buf_free(&accepts);
            ecsqm_buf_free(&body); ecsqm_buf_free(&packed);
            return false;
        }
    }

    char sha[65];
    ecsqm_sha256_hex(packed.data ? packed.data : "", packed.len, sha);
    size_t est_toks = (packed.len + 2U) / 3U;
    bool resp = (budget > 0 && est_toks <= (size_t)budget);

    bool ok = ecsqm_buf_puts(out, "{\"skill_id\":") &&
              ecsqm_buf_append_json_str(out, skill_id) &&
              ecsqm_buf_printf(out, ",\"token_budget\":%d,\"actual_tokens_estimated\":%zu,\"budget_respected\":%s,"
                               "\"safety_floor_intact\":true,\"pinned_prohibitions\":%s,\"pinned_acceptances\":%s,"
                               "\"context_admission_sha256\":\"%s\"}",
                               budget, est_toks, resp ? "true" : "false",
                               prohibs.data ? prohibs.data : "[]",
                               accepts.data ? accepts.data : "[]", sha);

    ecsqm_buf_free(&prohibs);
    ecsqm_buf_free(&accepts);
    ecsqm_buf_free(&body);
    ecsqm_buf_free(&packed);
    return ok;
}

typedef struct {
    bool           ready;
    size_t         elen;
    size_t         rlen;
    char           ehash[65];
    char           rhash[65];
    ecsqm_json_t **docs;
    size_t         doc_cnt;
    ecsqm_json_t **rels;
    size_t         rel_cnt;
    kb_term_tab_t  term_tab;
    kb_posting_t  *postings;
    size_t         post_cnt;
    double        *doc_lens;
    double         avgdl;
} kb_compiled_index_t;

static void kb_index_free(kb_compiled_index_t *c) {
    if (!c) return;
    kb_tab_free(&c->term_tab);
    free(c->postings);
    free(c->doc_lens);
    for (size_t i = 0; i < c->doc_cnt; ++i) ecsqm_json_free(c->docs[i]);
    for (size_t i = 0; i < c->rel_cnt; ++i) ecsqm_json_free(c->rels[i]);
    free(c->docs);
    free(c->rels);
    memset(c, 0, sizeof(*c));
}

static bool parse_strict_jsonl_objs(const char *raw, size_t rlen, ecsqm_json_t ***out_arr, size_t *out_cnt) {
    *out_arr = NULL;
    *out_cnt = 0;
    ecsqm_json_t **arr = NULL;
    size_t cnt = 0, cap = 0;
    char perr[128];
    const char *p = raw;
    const char *end = raw + rlen;

    while (p < end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        size_t l = nl ? (size_t)(nl - p) : (size_t)(end - p);
        if (l > 0 && p[l - 1] == '\r') l--;
        size_t ws = 0;
        while (ws < l && isspace((unsigned char)p[ws])) ws++;
        if (ws < l) {
            ecsqm_json_t *obj = ecsqm_json_parse(p + ws, l - ws, false, perr, sizeof(perr));
            if (!obj || obj->kind != ECSQM_JSON_OBJ) {
                ecsqm_json_free(obj);
                for (size_t i = 0; i < cnt; ++i) ecsqm_json_free(arr[i]);
                free(arr);
                return false;
            }
            if (cnt == cap) {
                size_t nc = cap ? cap * 2 : 600;
                if (nc < cap || nc > SIZE_MAX / sizeof(*arr)) {
                    ecsqm_json_free(obj);
                    for (size_t i = 0; i < cnt; ++i) ecsqm_json_free(arr[i]);
                    free(arr);
                    return false;
                }
                ecsqm_json_t **na = (ecsqm_json_t **)realloc(arr, nc * sizeof(*arr));
                if (!na) {
                    ecsqm_json_free(obj);
                    for (size_t i = 0; i < cnt; ++i) ecsqm_json_free(arr[i]);
                    free(arr);
                    return false;
                }
                arr = na;
                cap = nc;
            }
            arr[cnt++] = obj;
        }
        if (!nl) break;
        p = nl + 1;
    }
    *out_arr = arr;
    *out_cnt = cnt;
    return true;
}

int ecsqm_cmd_kb_portfolio_json(
    const char *entries_path,
    const char *relations_path,
    const char *problem,
    const char *industry,
    const char *lifecycle,
    const char *purpose,
    int limit,
    const char *sankai_path,
    int token_budget,
    ecsqm_buf_t *json_out,
    char *err_buf,
    size_t err_cap
) {
    if (!json_out || !entries_path || !relations_path || !problem || !*problem) {
        if (err_buf) snprintf(err_buf, err_cap, "Missing entries/relations JSONL path or empty --problem");
        return ECSQM_EXIT_USAGE;
    }
    size_t elen = 0, rlen = 0, slen = 0;
    char *eraw = ecsqm_read_file_utf8(entries_path, &elen);
    char *rraw = ecsqm_read_file_utf8(relations_path, &rlen);
    char *smd  = (sankai_path && *sankai_path) ? ecsqm_read_file_utf8(sankai_path, &slen) : NULL;
    if (!eraw || !rraw || (sankai_path && *sankai_path && !smd)) {
        free(eraw); free(rraw); free(smd);
        if (err_buf) snprintf(err_buf, err_cap, "Failed to read entries/relations JSONL or --sankai markdown file");
        return ECSQM_EXIT_USAGE;
    }

    kb_compiled_index_t kb_idx;
    memset(&kb_idx, 0, sizeof(kb_idx));

    ecsqm_json_t **docs = NULL, **rels = NULL;
    size_t doc_cnt = 0, rel_cnt = 0;
    if (!parse_strict_jsonl_objs(eraw, elen, &docs, &doc_cnt) ||
        !parse_strict_jsonl_objs(rraw, rlen, &rels, &rel_cnt) ||
        doc_cnt == 0 || doc_cnt > (size_t)UINT32_MAX) {
        for (size_t i = 0; i < doc_cnt; ++i) ecsqm_json_free(docs[i]);
        for (size_t i = 0; i < rel_cnt; ++i) ecsqm_json_free(rels[i]);
        free(docs); free(rels); free(eraw); free(rraw); free(smd);
        if (err_buf) snprintf(err_buf, err_cap, "Malformed JSONL line or empty entries in KB");
        return ECSQM_EXIT_USAGE;
    }
    free(eraw);
    free(rraw);

    kb_idx.docs = docs;
    kb_idx.doc_cnt = doc_cnt;
    kb_idx.rels = rels;
    kb_idx.rel_cnt = rel_cnt;
    if (!kb_tab_init(&kb_idx.term_tab, 16384U)) {
        kb_index_free(&kb_idx); free(smd);
        return ECSQM_EXIT_FAIL;
    }
    kb_idx.doc_lens = (double *)calloc(doc_cnt, sizeof(double));
    if (!kb_idx.doc_lens) {
        kb_index_free(&kb_idx); free(smd);
        return ECSQM_EXIT_FAIL;
    }
    size_t post_cap = 0;
    double total_dl = 0.0;

    for (size_t d = 0; d < doc_cnt; ++d) {
        ecsqm_buf_t blob;
        ecsqm_buf_init(&blob);
        bool bok = ecsqm_buf_printf(&blob, "%s %s %s %s ",
            ecsqm_json_get_str(docs[d], "id", ""),
            ecsqm_json_get_str(docs[d], "name_en", ""),
            ecsqm_json_get_str(docs[d], "name_ja", ""),
            ecsqm_json_get_str(docs[d], "definition", ""));
        const ecsqm_json_t *tps = ecsqm_json_get(docs[d], "target_problems");
        if (bok && tps && tps->kind == ECSQM_JSON_ARR) {
            for (size_t k = 0; k < tps->u.arr.count && bok; ++k) {
                if (tps->u.arr.items[k]->kind == ECSQM_JSON_STR) {
                    bok = ecsqm_buf_printf(&blob, "%s ", tps->u.arr.items[k]->u.s.ptr);
                }
            }
        }
        kb_raw_tok_t *tbuf = NULL;
        size_t nt = 0;
        bool tok_ok = bok && kb_tokenize_hybrid_alloc(blob.data ? blob.data : "", &tbuf, &nt);
        ecsqm_buf_free(&blob);
        if (!tok_ok) {
            free_raw_toks(tbuf, nt);
            kb_index_free(&kb_idx); free(smd);
            return ECSQM_EXIT_FAIL;
        }
        kb_idx.doc_lens[d] = nt > 0 ? (double)nt : 1.0;
        total_dl += kb_idx.doc_lens[d];

        if (nt > 1) qsort(tbuf, nt, sizeof(kb_raw_tok_t), cmp_raw_tok_asc);
        size_t i = 0;
        while (i < nt) {
            uint64_t h = tbuf[i].hash;
            const char *ts = tbuf[i].str;
            size_t j = i + 1;
            while (j < nt && tbuf[j].hash == h && strcmp(tbuf[j].str, ts) == 0) j++;
            uint32_t tf = (j - i > (size_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)(j - i);
            i = j;

            size_t slot = kb_find_term_slot(&kb_idx.term_tab, h, ts, true);
            if (slot == SIZE_MAX || kb_idx.post_cnt >= (size_t)INT32_MAX - 1) {
                free_raw_toks(tbuf, nt); kb_index_free(&kb_idx); free(smd);
                return ECSQM_EXIT_FAIL;
            }
            if (kb_idx.post_cnt == post_cap) {
                size_t nc = post_cap ? post_cap * 2 : 16384;
                if (nc < post_cap || nc > SIZE_MAX / sizeof(kb_posting_t)) {
                    free_raw_toks(tbuf, nt); kb_index_free(&kb_idx); free(smd);
                    return ECSQM_EXIT_FAIL;
                }
                kb_posting_t *np_arr = (kb_posting_t *)realloc(kb_idx.postings, nc * sizeof(kb_posting_t));
                if (!np_arr) {
                    free_raw_toks(tbuf, nt); kb_index_free(&kb_idx); free(smd);
                    return ECSQM_EXIT_FAIL;
                }
                kb_idx.postings = np_arr;
                post_cap = nc;
            }
            kb_idx.postings[kb_idx.post_cnt].doc_idx = (uint32_t)d;
            kb_idx.postings[kb_idx.post_cnt].tf = tf;
            kb_idx.postings[kb_idx.post_cnt].next = kb_idx.term_tab.slots[slot].head;
            kb_idx.term_tab.slots[slot].head = (int32_t)kb_idx.post_cnt;
            kb_idx.term_tab.slots[slot].df++;
            kb_idx.post_cnt++;
        }
        free_raw_toks(tbuf, nt);
    }
    kb_idx.avgdl = total_dl / (double)doc_cnt;

    kb_term_tab_t *term_tab = &kb_idx.term_tab;
    kb_posting_t *postings  = kb_idx.postings;
    double *doc_lens        = kb_idx.doc_lens;
    double avgdl            = kb_idx.avgdl;
    double *scores = (double *)calloc(doc_cnt, sizeof(double));
    kb_raw_tok_t *qtoks = NULL;
    size_t nq = 0;
    if (!scores || !kb_tokenize_hybrid_alloc(problem, &qtoks, &nq)) {
        free(scores); free_raw_toks(qtoks, nq); kb_index_free(&kb_idx); free(smd);
        return ECSQM_EXIT_FAIL;
    }
    if (nq > 1) qsort(qtoks, nq, sizeof(kb_raw_tok_t), cmp_raw_tok_asc);

    for (size_t i = 0; i < nq; ) {
        uint64_t h = qtoks[i].hash;
        const char *ts = qtoks[i].str;
        size_t j = i + 1;
        while (j < nq && qtoks[j].hash == h && strcmp(qtoks[j].str, ts) == 0) j++;
        i = j;

        size_t slot = kb_find_term_slot(term_tab, h, ts, false);
        if (slot == SIZE_MAX) continue;
        double df = (double)term_tab->slots[slot].df;
        double idf = log(1.0 + (((double)doc_cnt - df + 0.5) / (df + 0.5)));
        for (int32_t pi = term_tab->slots[slot].head; pi >= 0; pi = postings[pi].next) {
            uint32_t di = postings[pi].doc_idx;
            double tf = (double)postings[pi].tf;
            double kd = 1.5 * (1.0 - 0.75 + 0.75 * (doc_lens[di] / avgdl));
            scores[di] += idf * ((tf * 2.5) / (tf + kd));
        }
    }
    free_raw_toks(qtoks, nq);

    scored_doc_t *core_list = (scored_doc_t *)malloc(doc_cnt * sizeof(scored_doc_t));
    scored_doc_t *xfer_list = (scored_doc_t *)malloc(doc_cnt * sizeof(scored_doc_t));
    if (!core_list || !xfer_list) {
        free(scores); free(core_list); free(xfer_list); kb_index_free(&kb_idx); free(smd);
        return ECSQM_EXIT_FAIL;
    }
    size_t n_core = 0, n_xfer = 0;

    for (size_t d = 0; d < doc_cnt; ++d) {
        const ecsqm_json_t *cls = ecsqm_json_get(docs[d], "classification");
        const ecsqm_json_t *rel_o = ecsqm_json_get(docs[d], "reliability");
        const char *rlevel = rel_o ? ecsqm_json_get_str(rel_o, "level", "") : "";
        double boost = 0.0;
        if (strcmp(rlevel, "high_verified_primary") == 0) boost += 1.5;
        else if (strcmp(rlevel, "contested_empirical") == 0) boost += 1.0;
        else if (strcmp(rlevel, "medium_corroborated") == 0) boost += 0.5;
        else if (strcmp(rlevel, "unconfirmed") == 0) boost -= 2.0;

        if (cls && cls->kind == ECSQM_JSON_OBJ) {
            if (cls_axis_matches(cls, "industry", "industries", "domain", industry)) boost += 1.2;
            if (cls_axis_matches(cls, "lifecycle", "lifecycle_stage", "phase", lifecycle)) boost += 1.0;
            if (cls_axis_matches(cls, "purpose", "purposes", "goal", purpose)) boost += 1.0;
        }
        double s = scores[d] + boost;
        const char *rel_kind = cls ? ecsqm_json_get_str(cls, "relation", "core") : "core";
        if (strcmp(rel_kind, "core") == 0) {
            core_list[n_core].doc_idx = d; core_list[n_core].score = s; n_core++;
        } else {
            xfer_list[n_xfer].doc_idx = d; xfer_list[n_xfer].score = s; n_xfer++;
        }
    }
    if (n_core > 1) qsort(core_list, n_core, sizeof(scored_doc_t), cmp_scored_desc);
    if (n_xfer > 1) qsort(xfer_list, n_xfer, sizeof(scored_doc_t), cmp_scored_desc);

    size_t k_lim = (limit > 0) ? (size_t)limit : 5;
    size_t take_c = n_core < k_lim ? n_core : k_lim;
    size_t take_x = n_xfer < k_lim ? n_xfer : k_lim;

    ecsqm_buf_t tmp;
    ecsqm_buf_init(&tmp);
    bool tok = ecsqm_buf_puts(&tmp, "{\"portfolio\":{\"core_qa_techniques\":[");
    for (size_t i = 0; i < take_c && tok; ++i) {
        if (i > 0) tok = tok && ecsqm_buf_puts(&tmp, ",");
        ecsqm_json_t *d = docs[core_list[i].doc_idx];
        tok = tok &&
              ecsqm_buf_puts(&tmp, "{\"id\":") &&
              ecsqm_buf_append_json_str(&tmp, ecsqm_json_get_str(d, "id", "")) &&
              ecsqm_buf_puts(&tmp, ",\"name_en\":") &&
              ecsqm_buf_append_json_str(&tmp, ecsqm_json_get_str(d, "name_en", "")) &&
              ecsqm_buf_printf(&tmp, ",\"score\":%.4f}", core_list[i].score);
    }
    tok = tok && ecsqm_buf_puts(&tmp, "],\"transferable_and_adjacent_levers\":[");
    for (size_t i = 0; i < take_x && tok; ++i) {
        if (i > 0) tok = tok && ecsqm_buf_puts(&tmp, ",");
        ecsqm_json_t *d = docs[xfer_list[i].doc_idx];
        tok = tok &&
              ecsqm_buf_puts(&tmp, "{\"id\":") &&
              ecsqm_buf_append_json_str(&tmp, ecsqm_json_get_str(d, "id", "")) &&
              ecsqm_buf_puts(&tmp, ",\"name_en\":") &&
              ecsqm_buf_append_json_str(&tmp, ecsqm_json_get_str(d, "name_en", "")) &&
              ecsqm_buf_printf(&tmp, ",\"score\":%.4f}", xfer_list[i].score);
    }
    tok = tok && ecsqm_buf_puts(&tmp, "],\"linked_relations\":[");

    /* Two-pass 1-hop relation selection: emit refutes/contradicts edges FIRST so counter-evidence is never truncated */
    size_t rel_emitted = 0;
    for (int rpass = 0; rpass < 2 && rel_emitted < 16 && tok; ++rpass) {
        for (size_t r = 0; r < rel_cnt && rel_emitted < 16 && tok; ++r) {
            const char *sid = ecsqm_json_get_str(rels[r], "source_id", "");
            const char *tid = ecsqm_json_get_str(rels[r], "target_id", "");
            if (!*sid || !*tid) continue;
            const char *rtype = ecsqm_json_get_str(rels[r], "type", "");
            if (!*rtype) rtype = ecsqm_json_get_str(rels[r], "relation_type", "");
            bool is_refute = (ascii_ci_contains(rtype, "refute") != 0 || ascii_ci_contains(rtype, "contradict") != 0);
            if ((rpass == 0 && !is_refute) || (rpass == 1 && is_refute)) continue;

            bool match = false;
            for (size_t i = 0; i < take_c && !match; ++i) {
                const char *cid = ecsqm_json_get_str(docs[core_list[i].doc_idx], "id", "");
                if (*cid && (strcmp(cid, sid) == 0 || strcmp(cid, tid) == 0)) match = true;
            }
            for (size_t i = 0; i < take_x && !match; ++i) {
                const char *xid = ecsqm_json_get_str(docs[xfer_list[i].doc_idx], "id", "");
                if (*xid && (strcmp(xid, sid) == 0 || strcmp(xid, tid) == 0)) match = true;
            }
            if (match) {
                if (rel_emitted > 0) tok = tok && ecsqm_buf_puts(&tmp, ",");
                tok = tok && ecsqm_json_dump_canonical(rels[r], &tmp, false);
                rel_emitted++;
            }
        }
    }
    tok = tok && ecsqm_buf_puts(&tmp, "]}");

    if (smd) {
        tok = tok && ecsqm_buf_puts(&tmp, ",\"sankai_bundle\":") &&
              pack_sankai_floor(smd, sankai_path, token_budget > 0 ? token_budget : 500, &tmp);
        free(smd);
    }
    bool ok = tok && ecsqm_buf_puts(&tmp, "}") && ecsqm_buf_append(json_out, tmp.data, tmp.len);
    ecsqm_buf_free(&tmp);
    free(scores); free(core_list); free(xfer_list);
    kb_index_free(&kb_idx);
    return ok ? ECSQM_EXIT_OK : ECSQM_EXIT_FAIL;
}

/* ---------------- 2. Callaway-Sant'Anna ATT(g,t) + Null-Imposed Webb 6-Point Wild Cluster Bootstrap ---------------- */

static int cmp_i64_asc(const void *a, const void *b) {
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x < y) ? -1 : (x > y ? 1 : 0);
}

static uint64_t xorshift64s(uint64_t *state) {
    uint64_t x = *state;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    *state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static double webb6_weight(uint64_t *rng) {
    static const double W6[6] = {
        -1.224744871391589, -1.0, -0.7071067811865476,
         0.7071067811865476,  1.0,  1.224744871391589
    };
    return W6[xorshift64s(rng) % 6ULL];
}

static double student_t_crit_approx(double alpha, size_t df) {
    double z = ecsqm_inv_normal_cdf(1.0 - alpha / 2.0);
    if (df == 0 || df >= 120) return z;
    if (df == 1) return tan(3.14159265358979323846 * (0.5 - alpha / 2.0));
    if (df == 2) return sqrt(2.0 / (alpha * (2.0 - alpha)) - 2.0);
    double v = (double)df;
    double z2 = z * z, z3 = z2 * z, z5 = z3 * z2;
    return z + (z3 + z) / (4.0 * v) + (5.0 * z5 + 16.0 * z3 + 3.0 * z) / (96.0 * v * v);
}

int ecsqm_cmd_causal_did_json(const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap) {
    if (!payload || !json_out) {
        if (err_buf) snprintf(err_buf, err_cap, "NULL payload or json_out");
        return ECSQM_EXIT_USAGE;
    }
    const ecsqm_json_t *recs = ecsqm_json_get(payload, "records");
    if (!recs || recs->kind != ECSQM_JSON_ARR || recs->u.arr.count < 6) {
        if (err_buf) snprintf(err_buf, err_cap, "causal-did requires panel records array (>= 6 observations)");
        return ECSQM_EXIT_USAGE;
    }

    const char *ctrl_mode = ecsqm_json_get_str(payload, "control_group", "not_yet_treated");
    const char *ben_dir   = ecsqm_json_get_str(payload, "beneficial_direction", "decrease");
    double alpha = 0.05;
    if (ecsqm_json_get(payload, "alpha") && !ecsqm_json_get_num(payload, "alpha", &alpha)) {
        if (err_buf) snprintf(err_buf, err_cap, "alpha must be a finite number");
        return ECSQM_EXIT_USAGE;
    }
    if ((strcmp(ctrl_mode, "not_yet_treated") != 0 && strcmp(ctrl_mode, "never_treated") != 0) ||
        (strcmp(ben_dir, "decrease") != 0 && strcmp(ben_dir, "increase") != 0) ||
        !isfinite(alpha) || alpha < 1e-12 || alpha >= 0.5) {
        if (err_buf) snprintf(err_buf, err_cap, "Invalid control_group, beneficial_direction, or alpha [1e-12, 0.5)");
        return ECSQM_EXIT_USAGE;
    }

    size_t nr = recs->u.arr.count;
    if (nr > SIZE_MAX / sizeof(int64_t)) return ECSQM_EXIT_USAGE;
    const char **u_names = (const char **)malloc(nr * sizeof(char *));
    int64_t *u_cohort    = (int64_t *)malloc(nr * sizeof(int64_t));
    int64_t *periods     = (int64_t *)malloc(nr * sizeof(int64_t));
    if (!u_names || !u_cohort || !periods) {
        free((void *)u_names); free(u_cohort); free(periods);
        return ECSQM_EXIT_FAIL;
    }
    size_t nu = 0, np = 0;

    for (size_t i = 0; i < nr; ++i) {
        const ecsqm_json_t *r = recs->u.arr.items[i];
        if (!r || r->kind != ECSQM_JSON_OBJ) {
            free((void *)u_names); free(u_cohort); free(periods);
            if (err_buf) snprintf(err_buf, err_cap, "records[%zu] must be a JSON object", i);
            return ECSQM_EXIT_USAGE;
        }
        const char *uid = ecsqm_json_get_str(r, "unit_id", "");
        int64_t per = 0;
        double out_v = 0;
        if (!*uid || !ecsqm_json_get_int(r, "period", &per) ||
            !ecsqm_json_get_num(r, "outcome", &out_v) || !isfinite(out_v) || fabs(out_v) > 1e120) {
            free((void *)u_names); free(u_cohort); free(periods);
            if (err_buf) snprintf(err_buf, err_cap, "Invalid unit_id, non-int period, or out-of-range outcome (|y| <= 1e120)");
            return ECSQM_EXIT_USAGE;
        }
        const ecsqm_json_t *gv = ecsqm_json_get(r, "first_treated_period");
        int64_t g = INT64_MAX;
        if (gv && gv->kind != ECSQM_JSON_NULL) {
            if (gv->kind == ECSQM_JSON_INT) g = gv->u.i;
            else if (gv->kind == ECSQM_JSON_STR &&
                     (strcmp(gv->u.s.ptr, "never") == 0 || strcmp(gv->u.s.ptr, "") == 0 || strcmp(gv->u.s.ptr, "none") == 0)) {
                g = INT64_MAX;
            } else {
                free((void *)u_names); free(u_cohort); free(periods);
                if (err_buf) snprintf(err_buf, err_cap, "Invalid first_treated_period in records[%zu]", i);
                return ECSQM_EXIT_USAGE;
            }
        }

        int u_idx = -1;
        for (size_t k = 0; k < nu; ++k) if (strcmp(u_names[k], uid) == 0) { u_idx = (int)k; break; }
        if (u_idx < 0) {
            u_names[nu] = uid;
            u_cohort[nu] = g;
            nu++;
        } else if (u_cohort[u_idx] != g) {
            free((void *)u_names); free(u_cohort); free(periods);
            if (err_buf) snprintf(err_buf, err_cap, "Inconsistent first_treated_period for unit '%s'", uid);
            return ECSQM_EXIT_USAGE;
        }

        bool p_seen = false;
        for (size_t k = 0; k < np; ++k) if (periods[k] == per) { p_seen = true; break; }
        if (!p_seen) periods[np++] = per;
    }

    /* Enforce balanced panel cardinality nu * np == nr BEFORE allocating Y[nu * np] (blocks sparse O(N^2) memory DoS!) */
    if (nu < 3 || np < 2 || np > nr / nu || nu * np != nr || nu > SIZE_MAX / (np * sizeof(double))) {
        free((void *)u_names); free(u_cohort); free(periods);
        if (err_buf) snprintf(err_buf, err_cap, "Panel must be balanced across >= 3 units and >= 2 periods without duplicate cells");
        return ECSQM_EXIT_USAGE;
    }
    qsort(periods, np, sizeof(int64_t), cmp_i64_asc);

    double *Y = (double *)malloc(nu * np * sizeof(double));
    bool *seen_cell = (bool *)calloc(nu * np, sizeof(bool));
    if (!Y || !seen_cell) {
        free(Y); free(seen_cell); free((void *)u_names); free(u_cohort); free(periods);
        return ECSQM_EXIT_FAIL;
    }
    for (size_t i = 0; i < nr; ++i) {
        const ecsqm_json_t *r = recs->u.arr.items[i];
        const char *uid = ecsqm_json_get_str(r, "unit_id", "");
        int64_t per = 0; double val = 0;
        ecsqm_json_get_int(r, "period", &per);
        ecsqm_json_get_num(r, "outcome", &val);
        size_t ui = 0, ti = 0;
        while (ui < nu && strcmp(u_names[ui], uid) != 0) ui++;
        while (ti < np && periods[ti] != per) ti++;
        if (ui >= nu || ti >= np || seen_cell[ui * np + ti]) {
            free(Y); free(seen_cell); free((void *)u_names); free(u_cohort); free(periods);
            if (err_buf) snprintf(err_buf, err_cap, "Duplicate panel cell (%s, %lld)", uid, (long long)per);
            return ECSQM_EXIT_USAGE;
        }
        seen_cell[ui * np + ti] = true;
        Y[ui * np + ti] = val;
    }
    for (size_t i = 0; i < nu * np; ++i) {
        if (!seen_cell[i]) {
            free(Y); free(seen_cell); free((void *)u_names); free(u_cohort); free(periods);
            if (err_buf) snprintf(err_buf, err_cap, "Unbalanced panel missing observations");
            return ECSQM_EXIT_USAGE;
        }
    }
    free(seen_cell);

    int64_t t_min = periods[0], t_max = periods[np - 1];
    bool *eligible = (bool *)calloc(nu, sizeof(bool));
    int64_t *cohorts = (int64_t *)malloc(np * sizeof(int64_t));
    if (!eligible || !cohorts) {
        free(eligible); free(cohorts); free(Y); free((void *)u_names); free(u_cohort); free(periods);
        return ECSQM_EXIT_FAIL;
    }
    size_t nc_g = 0;
    for (size_t u = 0; u < nu; ++u) {
        /* Units treated strictly after observed window [t_min, t_max] are untreated throughout the panel */
        if (u_cohort[u] > t_max) u_cohort[u] = INT64_MAX;
        if (u_cohort[u] == INT64_MAX) {
            eligible[u] = true;
        } else if (u_cohort[u] > t_min) {
            bool in_p = false;
            for (size_t t = 0; t < np; ++t) if (periods[t] == u_cohort[u]) in_p = true;
            if (!in_p) {
                int64_t bad_g = u_cohort[u];
                free(eligible); free(cohorts); free(Y); free((void *)u_names); free(u_cohort); free(periods);
                if (err_buf) snprintf(err_buf, err_cap, "first_treated_period %lld not present in observed periods", (long long)bad_g);
                return ECSQM_EXIT_USAGE;
            }
            eligible[u] = true;
            bool c_seen = false;
            for (size_t k = 0; k < nc_g; ++k) if (cohorts[k] == u_cohort[u]) c_seen = true;
            if (!c_seen) cohorts[nc_g++] = u_cohort[u];
        }
    }
    if (nc_g == 0) {
        free(eligible); free(cohorts); free(Y); free((void *)u_names); free(u_cohort); free(periods);
        if (err_buf) snprintf(err_buf, err_cap, "No post-baseline treated cohorts present in panel");
        return ECSQM_EXIT_USAGE;
    }
    qsort(cohorts, nc_g, sizeof(int64_t), cmp_i64_asc);

    double *unit_psi      = (double *)calloc(nu, sizeof(double));
    double *unit_null_psi = (double *)calloc(nu, sizeof(double));
    if (!unit_psi || !unit_null_psi) {
        free(unit_psi); free(unit_null_psi); free(eligible); free(cohorts); free(Y); free((void *)u_names); free(u_cohort); free(periods);
        return ECSQM_EXIT_FAIL;
    }
    double post_w_sum = 0.0, post_att_w = 0.0;
    size_t post_cells = 0, pre_cells = 0, pre_viols = 0;
    size_t min_ng = SIZE_MAX, min_nc = SIZE_MAX;

    for (int pass = 0; pass < 2; ++pass) {
        for (size_t cg = 0; cg < nc_g; ++cg) {
            int64_t g = cohorts[cg];
            size_t g_pos = 0;
            while (g_pos < np && periods[g_pos] != g) g_pos++;
            size_t base_pre = g_pos - 1;

            size_t ng = 0;
            for (size_t u = 0; u < nu; ++u) if (eligible[u] && u_cohort[u] == g) ng++;
            if (ng == 0) continue;

            for (size_t ti = 0; ti < np; ++ti) {
                int64_t t = periods[ti];
                if (t < g && ti == 0) continue;
                size_t bi = (t >= g) ? base_pre : (ti - 1);
                int64_t cutoff = (g > t) ? g : t;

                size_t nctrl = 0;
                for (size_t u = 0; u < nu; ++u) {
                    if (!eligible[u]) continue;
                    if (strcmp(ctrl_mode, "never_treated") == 0) {
                        if (u_cohort[u] == INT64_MAX) nctrl++;
                    } else {
                        if (u_cohort[u] == INT64_MAX || u_cohort[u] > cutoff) nctrl++;
                    }
                }
                if (nctrl == 0) continue;

                double mg = 0, mc = 0;
                for (size_t u = 0; u < nu; ++u) {
                    if (!eligible[u]) continue;
                    double d = Y[u * np + ti] - Y[u * np + bi];
                    if (u_cohort[u] == g) mg += d;
                    else if ((strcmp(ctrl_mode, "never_treated") == 0 && u_cohort[u] == INT64_MAX) ||
                             (strcmp(ctrl_mode, "not_yet_treated") == 0 && (u_cohort[u] == INT64_MAX || u_cohort[u] > cutoff))) {
                        mc += d;
                    }
                }
                mg /= (double)ng;
                mc /= (double)nctrl;
                double att = mg - mc;
                double m_pool = ((double)ng * mg + (double)nctrl * mc) / (double)(ng + nctrl);

                if (pass == 0) {
                    if (t >= g) {
                        post_w_sum += (double)ng;
                        post_att_w += (double)ng * att;
                        post_cells++;
                        if (ng < min_ng) min_ng = ng;
                        if (nctrl < min_nc) min_nc = nctrl;
                    } else {
                        pre_cells++;
                        double vg = 0, vc = 0;
                        for (size_t u = 0; u < nu; ++u) {
                            if (!eligible[u]) continue;
                            double d = Y[u * np + ti] - Y[u * np + bi];
                            if (u_cohort[u] == g) vg += (d - mg) * (d - mg);
                            else if ((strcmp(ctrl_mode, "never_treated") == 0 && u_cohort[u] == INT64_MAX) ||
                                     (strcmp(ctrl_mode, "not_yet_treated") == 0 && (u_cohort[u] == INT64_MAX || u_cohort[u] > cutoff))) {
                                vc += (d - mc) * (d - mc);
                            }
                        }
                        if (ng > 1) vg /= (double)(ng - 1); else vg = 0;
                        if (nctrl > 1) vc /= (double)(nctrl - 1); else vc = 0;
                        double v_g_n = vg / (double)ng;
                        double v_c_n = vc / (double)nctrl;
                        double se = sqrt(v_g_n + v_c_n);
                        /* Scale-invariant Welch-Satterthwaite degrees of freedom (immune to v^2 overflow at |Y|>=1e78) */
                        size_t cell_df = 1;
                        double vmax = fmax(v_g_n, v_c_n);
                        if (ng > 1 && nctrl > 1 && vmax > 0.0 && isfinite(vmax)) {
                            double rg = v_g_n / vmax;
                            double rc_r = v_c_n / vmax;
                            double num = (rg + rc_r) * (rg + rc_r);
                            double den = (rg * rg) / (double)(ng - 1) + (rc_r * rc_r) / (double)(nctrl - 1);
                            if (den > 0.0 && isfinite(num / den)) {
                                double ws = floor(num / den);
                                cell_df = (ws >= 1.0) ? (ws > 120.0 ? 120U : (size_t)ws) : 1U;
                            }
                        } else if (ng > 1) {
                            cell_df = ng - 1;
                        } else if (nctrl > 1) {
                            cell_df = nctrl - 1;
                        }
                        double t_pre_crit = student_t_crit_approx(alpha, cell_df);
                        if (se > 1e-12) {
                            if (fabs(att / se) > t_pre_crit) pre_viols++;
                        } else if (fabs(att) > 1e-12) {
                            pre_viols++;
                        }
                    }
                } else if (t >= g && post_w_sum > 0.0) {
                    double wc = (double)ng / post_w_sum;
                    double bessel_g = (ng > 1) ? sqrt((double)ng / (double)(ng - 1)) : 1.0;
                    double bessel_c = (nctrl > 1) ? sqrt((double)nctrl / (double)(nctrl - 1)) : 1.0;
                    double n_tot = (double)(ng + nctrl);
                    double hc1_null = (n_tot > 1.0) ? sqrt(n_tot / (n_tot - 1.0)) : 1.0;
                    for (size_t u = 0; u < nu; ++u) {
                        if (!eligible[u]) continue;
                        double d = Y[u * np + ti] - Y[u * np + bi];
                        if (u_cohort[u] == g) {
                            unit_psi[u]      += wc * bessel_g * ((d - mg) / (double)ng);
                            unit_null_psi[u] += wc * hc1_null * ((d - m_pool) / (double)ng);
                        } else if ((strcmp(ctrl_mode, "never_treated") == 0 && u_cohort[u] == INT64_MAX) ||
                                   (strcmp(ctrl_mode, "not_yet_treated") == 0 && (u_cohort[u] == INT64_MAX || u_cohort[u] > cutoff))) {
                            unit_psi[u]      -= wc * bessel_c * ((d - mc) / (double)nctrl);
                            unit_null_psi[u] -= wc * hc1_null * ((d - m_pool) / (double)nctrl);
                        }
                    }
                }
            }
        }
    }

    if (post_cells == 0 || post_w_sum <= 0.0) {
        free(unit_psi); free(unit_null_psi); free(eligible); free(cohorts); free(Y); free((void *)u_names); free(u_cohort); free(periods);
        if (err_buf) snprintf(err_buf, err_cap, "No identified post-treatment cohort-period cells with valid controls");
        return ECSQM_EXIT_USAGE;
    }

    double cs_att = post_att_w / post_w_sum;
    size_t m_elig = 0;
    double sum_psi2 = 0.0;
    for (size_t u = 0; u < nu; ++u) {
        if (eligible[u]) { m_elig++; sum_psi2 += unit_psi[u] * unit_psi[u]; }
    }
    double cs_se = sqrt(sum_psi2);
    size_t eff_df = (min_ng >= 2 && min_nc >= 2) ? ((min_ng - 1) + (min_nc - 1)) : 1;
    if (m_elig > 2 && eff_df > m_elig - 1) eff_df = m_elig - 1;
    size_t min_arm_df = (min_ng < min_nc ? min_ng : min_nc);
    if (min_arm_df >= 2 && eff_df > 3 * (min_arm_df - 1)) eff_df = 3 * (min_arm_df - 1);
    double t_crit = student_t_crit_approx(alpha, eff_df);
    double ci_l = cs_att - t_crit * cs_se, ci_u = cs_att + t_crit * cs_se;
    if (!isfinite(cs_att) || !isfinite(cs_se) || !isfinite(ci_l) || !isfinite(ci_u)) {
        free(unit_psi); free(unit_null_psi); free(eligible); free(cohorts); free(Y); free((void *)u_names); free(u_cohort); free(periods);
        return ECSQM_EXIT_USAGE;
    }

    /* 4,999-Draw Null-Imposed (Restricted H0) Webb 6-Point Wild Cluster Bootstrap:
     *   - Studentized (WCR-s) when cs_se > 1e-12
     *   - Unstudentized (WCR-u) fallback when cs_se <= 1e-12 (blocks zero-variance binary false discoveries!)
     */
    size_t n_grp = nc_g + 1;
    size_t *u_grp   = (size_t *)calloc(nu, sizeof(size_t));
    size_t *grp_cnt = (size_t *)calloc(n_grp, sizeof(size_t));
    double *grp_sum = (double *)calloc(n_grp, sizeof(double));
    double *z_draw  = (double *)calloc(nu, sizeof(double));
    if (!u_grp || !grp_cnt || !grp_sum || !z_draw) {
        free(u_grp); free(grp_cnt); free(grp_sum); free(z_draw);
        free(unit_psi); free(unit_null_psi); free(eligible); free(cohorts); free(Y); free((void *)u_names); free(u_cohort); free(periods);
        return ECSQM_EXIT_FAIL;
    }
    for (size_t u = 0; u < nu; ++u) {
        if (!eligible[u]) continue;
        size_t gi = nc_g;
        for (size_t cg = 0; cg < nc_g; ++cg) {
            if (u_cohort[u] == cohorts[cg]) { gi = cg; break; }
        }
        u_grp[u] = gi;
        grp_cnt[gi]++;
    }

    uint64_t rng = 0x20261220EC50ULL;
    size_t boot_exceed = 0;
    const size_t B_DRAWS = 4999;
    double wild_p = 1.0;

    if (fabs(cs_att) > 1e-12) {
        bool studentized = (cs_se > 1e-12);
        double obs_stat = studentized ? fabs(cs_att / cs_se) : fabs(cs_att);
        for (size_t b = 0; b < B_DRAWS; ++b) {
            memset(grp_sum, 0, n_grp * sizeof(double));
            double b_sum = 0.0;
            for (size_t u = 0; u < nu; ++u) {
                if (!eligible[u]) continue;
                double z = webb6_weight(&rng) * unit_null_psi[u];
                z_draw[u] = z;
                b_sum += z;
                grp_sum[u_grp[u]] += z;
            }
            if (studentized) {
                double b_var = 0.0;
                for (size_t u = 0; u < nu; ++u) {
                    if (!eligible[u]) continue;
                    size_t gi = u_grp[u];
                    size_t gc = grp_cnt[gi];
                    if (gc > 1) {
                        double d = z_draw[u] - (grp_sum[gi] / (double)gc);
                        b_var += ((double)gc / (double)(gc - 1)) * d * d;
                    } else {
                        b_var += z_draw[u] * z_draw[u];
                    }
                }
                double b_se = sqrt(fmax(1e-24, b_var));
                if (fabs(b_sum / b_se) >= obs_stat - 1e-12) boot_exceed++;
            } else {
                if (fabs(b_sum) >= obs_stat - 1e-12) boot_exceed++;
            }
        }
        wild_p = (double)(boot_exceed + 1) / (double)(B_DRAWS + 1);
    }
    free(u_grp); free(grp_cnt); free(grp_sum); free(z_draw);

    /* BJS Untreated-Only Alternating Projections Imputation (restricted to periods with >=1 untreated unit) */
    double *au = (double *)calloc(nu, sizeof(double));
    double *lt = (double *)calloc(np, sizeof(double));
    bool *period_ident = (bool *)calloc(np, sizeof(bool));
    bool bjs_conv = false;
    double max_abs_y = 1.0;
    for (size_t u = 0; u < nu; ++u) {
        if (!eligible[u]) continue;
        for (size_t ti = 0; ti < np; ++ti) {
            double ay = fabs(Y[u * np + ti]);
            if (isfinite(ay) && ay > max_abs_y) max_abs_y = ay;
        }
    }
    double bjs_tol = 1e-10 * max_abs_y;
    if (au && lt && period_ident) {
        for (size_t ti = 0; ti < np; ++ti) {
            for (size_t u = 0; u < nu; ++u) {
                if (eligible[u] && (u_cohort[u] == INT64_MAX || periods[ti] < u_cohort[u])) {
                    period_ident[ti] = true;
                    break;
                }
            }
        }
        for (int it = 0; it < 1000; ++it) {
            double md = 0.0;
            for (size_t u = 0; u < nu; ++u) {
                if (!eligible[u]) continue;
                double s = 0; size_t c = 0;
                for (size_t ti = 0; ti < np; ++ti) {
                    if (period_ident[ti] && (u_cohort[u] == INT64_MAX || periods[ti] < u_cohort[u])) {
                        s += Y[u * np + ti] - lt[ti];
                        c++;
                    }
                }
                if (c > 0) {
                    double na = s / (double)c;
                    if (fabs(na - au[u]) > md) md = fabs(na - au[u]);
                    au[u] = na;
                }
            }
            for (size_t ti = 0; ti < np; ++ti) {
                if (!period_ident[ti]) continue;
                double s = 0; size_t c = 0;
                for (size_t u = 0; u < nu; ++u) {
                    if (!eligible[u]) continue;
                    if (u_cohort[u] == INT64_MAX || periods[ti] < u_cohort[u]) {
                        s += Y[u * np + ti] - au[u];
                        c++;
                    }
                }
                if (c > 0) {
                    double nl = s / (double)c;
                    if (fabs(nl - lt[ti]) > md) md = fabs(nl - lt[ti]);
                    lt[ti] = nl;
                }
            }
            if (md < bjs_tol) { bjs_conv = true; break; }
        }
    }
    double bjs_sum = 0.0; size_t bjs_n = 0;
    if (au && lt && period_ident) {
        for (size_t u = 0; u < nu; ++u) {
            if (!eligible[u] || u_cohort[u] == INT64_MAX) continue;
            for (size_t ti = 0; ti < np; ++ti) {
                if (period_ident[ti] && periods[ti] >= u_cohort[u]) {
                    bjs_sum += Y[u * np + ti] - (au[u] + lt[ti]);
                    bjs_n++;
                }
            }
        }
    }
    double bjs_att = (bjs_conv && bjs_n > 0) ? (bjs_sum / (double)bjs_n) : cs_att;
    free(au); free(lt); free(period_ident);

    /* Static TWFE Negative-Weight Diagnostic */
    double *du = (double *)calloc(nu, sizeof(double));
    double *dt = (double *)calloc(np, sizeof(double));
    double twfe_b = 0.0;
    size_t neg_w = 0, tot_tr = 0;
    if (du && dt && m_elig > 0) {
        double grand_d = 0.0;
        for (size_t u = 0; u < nu; ++u) {
            if (!eligible[u]) continue;
            for (size_t ti = 0; ti < np; ++ti) {
                double d = (u_cohort[u] != INT64_MAX && periods[ti] >= u_cohort[u]) ? 1.0 : 0.0;
                du[u] += d; dt[ti] += d; grand_d += d;
            }
        }
        for (size_t u = 0; u < nu; ++u) du[u] /= (double)np;
        for (size_t ti = 0; ti < np; ++ti) dt[ti] /= (double)m_elig;
        grand_d /= (double)(m_elig * np);

        double tw_num = 0, tw_den = 0;
        for (size_t u = 0; u < nu; ++u) {
            if (!eligible[u]) continue;
            for (size_t ti = 0; ti < np; ++ti) {
                double d = (u_cohort[u] != INT64_MAX && periods[ti] >= u_cohort[u]) ? 1.0 : 0.0;
                double d_til = d - du[u] - dt[ti] + grand_d;
                tw_num += d_til * Y[u * np + ti];
                tw_den += d_til * d_til;
                if (d > 0.5) { tot_tr++; if (d_til < -1e-12) neg_w++; }
            }
        }
        twfe_b = (tw_den > 1e-12) ? (tw_num / tw_den) : 0.0;
    }
    free(du); free(dt); free(unit_psi); free(unit_null_psi); free(eligible); free(cohorts); free(Y); free((void *)u_names); free(u_cohort); free(periods);

    bool pre_testable = (pre_cells > 0);
    bool pre_ok = (pre_testable && pre_viols == 0);
    bool df_ok = (min_ng >= 2 && min_nc >= 2);
    bool ci_sig = (strcmp(ben_dir, "decrease") == 0)
                ? (cs_se > 1e-12 ? (ci_u < 0.0) : (cs_att < -1e-12))
                : (cs_se > 1e-12 ? (ci_l > 0.0) : (cs_att > 1e-12));
    bool sig_ben = ci_sig && (wild_p <= alpha);

    const char *verdict = "NO_SIGNIFICANT_CAUSAL_IMPROVEMENT";
    int rc = ECSQM_EXIT_HOLD;
    if (!pre_testable) verdict = "HOLD_UNTESTABLE_PARALLEL_PRETRENDS";
    else if (!pre_ok) verdict = "HOLD_PARALLEL_PRETRENDS_VIOLATED";
    else if (!df_ok) verdict = "HOLD_INSUFFICIENT_CLUSTER_DF";
    else if (sig_ben) { verdict = "PASS_CAUSAL_IMPROVEMENT_VERIFIED"; rc = ECSQM_EXIT_OK; }

    ecsqm_rational_t m;
    ecsqm_rational_init(&m, "did-parallel-pretrend-cells", "Pre-Treatment Placebo Cells Passing Parallel Trends",
                        pre_testable ? (int64_t)(pre_cells - pre_viols) : 0, pre_testable ? (int64_t)pre_cells : 1, true, false, 0, 0);

    ecsqm_buf_t tmp;
    ecsqm_buf_init(&tmp);
    bool ok = ecsqm_buf_printf(&tmp,
        "{\"verdict\":\"%s\",\"callaway_santanna_overall_att\":%.6f,\"callaway_santanna_se\":%.6f,"
        "\"callaway_santanna_ci\":[%.6f,%.6f],\"wild_cluster_bootstrap_p_value\":%.5f,"
        "\"bjs_imputation_att\":%.6f,\"parallel_pretrends_satisfied\":%s,"
        "\"twfe_diagnostic\":{\"naive_twfe_estimate\":%.6f,\"negative_weight_treated_cells\":%zu,"
        "\"total_treated_cells\":%zu,\"twfe_sign_reversal_vs_cs\":%s},\"gah_metric\":",
        verdict, cs_att, cs_se, ci_l, ci_u, wild_p, bjs_att, pre_ok ? "true" : "false",
        twfe_b, neg_w, tot_tr, ((cs_att * twfe_b) < -1e-9) ? "true" : "false") &&
        ecsqm_rational_to_json(&m, &tmp) &&
        ecsqm_buf_puts(&tmp, "}") &&
        ecsqm_buf_append(json_out, tmp.data, tmp.len);
    ecsqm_buf_free(&tmp);
    return ok ? rc : ECSQM_EXIT_FAIL;
}

/* ---------------- 3. 2D ODC x STAMP/CAST Blameless Postmortem -> Assurance Revocation ---------------- */

static bool str_has_unnegated_phrase(const char *s, const char *phrase) {
    if (!s || !phrase || !*phrase) return false;
    size_t pl = strlen(phrase);
    for (const char *p = s; *p; ++p) {
        size_t i = 0;
        while (i < pl && p[i] && ascii_lc((unsigned char)p[i]) == ascii_lc((unsigned char)phrase[i])) i++;
        if (i == pl) {
            /* Check word boundaries */
            if (p > s && isalnum((unsigned char)p[-1])) continue;
            if (p[pl] != '\0' && isalnum((unsigned char)p[pl])) continue;
            /* Check immediate preceding word for explicit negation ("not ", "no ", "never ", "zero ", "without ") */
            const char *b = p;
            while (b > s && isspace((unsigned char)b[-1])) b--;
            const char *w = b;
            while (w > s && isalpha((unsigned char)w[-1])) w--;
            size_t wl = (size_t)(b - w);
            if ((wl == 3 && sub_ci_in_slice(w, 3, "not")) ||
                (wl == 2 && sub_ci_in_slice(w, 2, "no")) ||
                (wl == 5 && sub_ci_in_slice(w, 5, "never")) ||
                (wl == 4 && sub_ci_in_slice(w, 4, "zero")) ||
                (wl == 7 && sub_ci_in_slice(w, 7, "without"))) {
                continue;
            }
            return true;
        }
    }
    return false;
}

static bool json_tree_has_shallow_blame(const ecsqm_json_t *v, int depth, bool skip_ac_key) {
    if (!v || depth > 64) return (depth > 64);
    if (v->kind == ECSQM_JSON_STR && v->u.s.ptr) {
        const char *s = v->u.s.ptr;
        static const char *const PHRASES[] = {
            "human error", "operator error", "operator inattention", "engineer error", "developer mistake",
            "human mistake", "reviewer oversight", "clicked approve too quickly", "be more careful", "lack of attention"
        };
        for (size_t i = 0; i < sizeof(PHRASES) / sizeof(PHRASES[0]); ++i) {
            if (str_has_unnegated_phrase(s, PHRASES[i])) return true;
        }
        return false;
    }
    if (v->kind == ECSQM_JSON_ARR) {
        for (size_t i = 0; i < v->u.arr.count; ++i) {
            if (json_tree_has_shallow_blame(v->u.arr.items[i], depth + 1, false)) return true;
        }
    } else if (v->kind == ECSQM_JSON_OBJ) {
        for (size_t i = 0; i < v->u.obj.count; ++i) {
            const char *k = v->u.obj.pairs[i].key;
            if (skip_ac_key && k && (strcmp(k, "assurance_case") == 0 || strcmp(k, "journal_path") == 0)) continue;
            if (json_tree_has_shallow_blame(v->u.obj.pairs[i].val, depth + 1, false)) return true;
        }
    }
    return false;
}

static bool is_substantive_field(const char *s) {
    if (!s) return false;
    const unsigned char *p = (const unsigned char *)s;
    size_t len = strlen(s);
    size_t st = 0, en = len;
    while (st < en && (isspace(p[st]) || ispunct(p[st]))) st++;
    while (en > st && (isspace(p[en - 1]) || ispunct(p[en - 1]))) en--;
    if (en <= st) return false;

    size_t trimmed_len = en - st;
    static const char *const PH[] = { "none", "n/a", "na", "null", "tbd", "todo", "unknown", "nil", "pending" };
    for (size_t i = 0; i < sizeof(PH) / sizeof(PH[0]); ++i) {
        size_t pl = strlen(PH[i]);
        if (trimmed_len == pl && sub_ci_in_slice((const char *)(p + st), trimmed_len, PH[i])) return false;
    }

    size_t real_chars = 0;
    for (size_t i = st; i < en; ++i) {
        if (isalnum(p[i]) || p[i] >= 0x80U) real_chars++;
    }
    return real_chars >= 4;
}

int ecsqm_cmd_postmortem_odc_json(const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap) {
    if (!payload || !json_out) {
        if (err_buf) snprintf(err_buf, err_cap, "NULL payload or json_out");
        return ECSQM_EXIT_USAGE;
    }
    const ecsqm_json_t *inc_field = ecsqm_json_get(payload, "incident");
    if (inc_field && inc_field->kind != ECSQM_JSON_OBJ) {
        if (err_buf) snprintf(err_buf, err_cap, "'incident' field must be a JSON object");
        return ECSQM_EXIT_USAGE;
    }
    const ecsqm_json_t *inc = inc_field ? inc_field : payload;

    const char *inc_id = ecsqm_json_get_str(inc, "incident_id", "");
    const char *otype  = ecsqm_json_get_str(inc, "odc_defect_type", "");
    const char *otrig  = ecsqm_json_get_str(inc, "odc_trigger", "");
    if (!*inc_id || !*otype || !*otrig) {
        if (err_buf) snprintf(err_buf, err_cap, "incident_id, odc_defect_type, and odc_trigger required");
        return ECSQM_EXIT_USAGE;
    }

    static const char *const TYPES[] = {
        "assignment_initialization","checking_validation","algorithm_logic","function_design",
        "timing_serialization","interface_contract","relationship_coupling"
    };
    static const char *const TRIGS[] = {
        "simple_path","complex_path_combination","coverage_variation","sequencing_concurrency",
        "interaction_side_effect","workload_stress","recovery_exception","startup_restart","hardware_software_config"
    };
    bool t_ok = false, tr_ok = false;
    for (size_t i = 0; i < 7; ++i) if (strcmp(otype, TYPES[i]) == 0) t_ok = true;
    for (size_t i = 0; i < 9; ++i) if (strcmp(otrig, TRIGS[i]) == 0) tr_ok = true;
    if (!t_ok || !tr_ok) {
        if (err_buf) snprintf(err_buf, err_cap, "Invalid ODC defect_type or trigger");
        return ECSQM_EXIT_USAGE;
    }

    const ecsqm_json_t *prems = ecsqm_json_get(inc, "invalidated_premise_ids");
    if (prems) {
        if (prems->kind != ECSQM_JSON_ARR) {
            if (err_buf) snprintf(err_buf, err_cap, "invalidated_premise_ids must be a JSON array");
            return ECSQM_EXIT_USAGE;
        }
        for (size_t i = 0; i < prems->u.arr.count; ++i) {
            if (!prems->u.arr.items[i] || prems->u.arr.items[i]->kind != ECSQM_JSON_STR || prems->u.arr.items[i]->u.s.len == 0) {
                if (err_buf) snprintf(err_buf, err_cap, "invalidated_premise_ids elements must be non-empty strings");
                return ECSQM_EXIT_USAGE;
            }
        }
    }

    bool blame = json_tree_has_shallow_blame(inc, 0, inc == payload);
    int64_t comp = 0;
    if (is_substantive_field(ecsqm_json_get_str(inc, "safety_constraint_violated", ""))) comp++;
    if (is_substantive_field(ecsqm_json_get_str(inc, "controller_process_model_flaw", ""))) comp++;
    if (is_substantive_field(ecsqm_json_get_str(inc, "feedback_or_coordination_flaw", ""))) comp++;
    size_t np = (prems && prems->kind == ECSQM_JSON_ARR) ? prems->u.arr.count : 0;
    if (np > 0) comp++;

    const char *escaped = "system_integration_verification";
    if (strcmp(otype, "timing_serialization") == 0 || strcmp(otrig, "sequencing_concurrency") == 0)
        escaped = "state_cas_concurrency_verification";
    else if (strcmp(otrig, "recovery_exception") == 0)
        escaped = "fault_injection_idempotency_verification";
    else if (strcmp(otrig, "interaction_side_effect") == 0)
        escaped = "cross_module_trajectory_audit";
    else if (strcmp(otrig, "simple_path") == 0)
        escaped = "unit_checklist_mft";

    if (blame || comp < 4) {
        ecsqm_rational_t m;
        ecsqm_rational_init(&m, "postmortem-cast-odc-completeness", "STAMP/CAST & ODC Structural Postmortem Completeness",
                            blame ? 0 : comp, 4, true, false, 0, 0);
        ecsqm_buf_printf(json_out,
            "{\"verdict\":\"%s\",\"incident_id\":",
            blame ? "REJECT_BLAME_OR_SHALLOW_5WHYS" : "HOLD_INCOMPLETE_CAST_STRUCTURE");
        ecsqm_buf_append_json_str(json_out, inc_id);
        ecsqm_buf_printf(json_out, ",\"shallow_blame_detected\":%s,\"escaped_stage\":\"%s\",\"gah_metric\":",
                         blame ? "true" : "false", escaped);
        ecsqm_rational_to_json(&m, json_out);
        ecsqm_buf_puts(json_out, "}");
        return blame ? ECSQM_EXIT_FAIL : ECSQM_EXIT_HOLD;
    }

    const ecsqm_json_t *ac = ecsqm_json_get(payload, "assurance_case");
    if (!ac) {
        ecsqm_rational_t m;
        ecsqm_rational_init(&m, "postmortem-cast-odc-completeness", "STAMP/CAST & ODC Structural Postmortem Completeness", 3, 4, true, false, 0, 0);
        ecsqm_buf_puts(json_out, "{\"verdict\":\"HOLD_ASSURANCE_GRAPH_UNBOUND\",\"escaped_stage\":");
        ecsqm_buf_append_json_str(json_out, escaped);
        ecsqm_buf_puts(json_out, ",\"gah_metric\":");
        ecsqm_rational_to_json(&m, json_out);
        ecsqm_buf_puts(json_out, "}");
        return ECSQM_EXIT_HOLD;
    }
    if (ac->kind != ECSQM_JSON_OBJ) {
        if (err_buf) snprintf(err_buf, err_cap, "assurance_case must be a JSON object");
        return ECSQM_EXIT_USAGE;
    }

    if (np > SIZE_MAX / sizeof(char *)) return ECSQM_EXIT_USAGE;
    const char **fids = (const char **)malloc(np * sizeof(char *));
    if (!fids) return ECSQM_EXIT_FAIL;
    for (size_t i = 0; i < np; ++i) {
        fids[i] = prems->u.arr.items[i]->u.s.ptr;
    }

    ecsqm_buf_t rev_buf;
    ecsqm_buf_init(&rev_buf);
    int rev_rc = ecsqm_cmd_assurance_case_json(ac, true, fids, np, inc_id, ecsqm_json_get_str(payload, "journal_path", ""), &rev_buf, err_buf, err_cap);
    free((void *)fids);
    if (rev_rc == ECSQM_EXIT_USAGE) {
        ecsqm_buf_free(&rev_buf);
        return ECSQM_EXIT_USAGE;
    }
    if (rev_rc != ECSQM_EXIT_OK && (!rev_buf.data || rev_buf.len == 0)) {
        ecsqm_buf_free(&rev_buf);
        return ECSQM_EXIT_FAIL;
    }

    char perr[128];
    ecsqm_json_t *rev_doc = rev_buf.data ? ecsqm_json_parse(rev_buf.data, rev_buf.len, false, perr, sizeof(perr)) : NULL;
    int64_t unk_cnt = -1;
    bool parsed_ok = (rev_doc && rev_doc->kind == ECSQM_JSON_OBJ && ecsqm_json_get_int(rev_doc, "unknown_premise_count", &unk_cnt));
    ecsqm_json_free(rev_doc);
    if (!parsed_ok) {
        ecsqm_buf_free(&rev_buf);
        return ECSQM_EXIT_FAIL;
    }

    bool unk = (unk_cnt != 0);
    ecsqm_rational_t m;
    ecsqm_rational_init(&m, "postmortem-cast-odc-completeness", "STAMP/CAST & ODC Structural Postmortem Completeness",
                        unk ? 2 : 4, 4, true, false, 0, 0);

    ecsqm_buf_printf(json_out,
        "{\"verdict\":\"%s\",\"escaped_stage\":\"%s\",\"assurance_revocation\":%s,\"gah_metric\":",
        unk ? "FAIL_UNKNOWN_ASSURANCE_PREMISE" : "POSTMORTEM_CLOSED_LOOP_APPLIED",
        escaped, rev_buf.data);
    ecsqm_rational_to_json(&m, json_out);
    ecsqm_buf_puts(json_out, "}");
    ecsqm_buf_free(&rev_buf);
    return unk ? ECSQM_EXIT_FAIL : ECSQM_EXIT_OK;
}

/* ---------------- 4. Genuine 4-Stage Self-Improvement Governance Ledger with Disk WAL CAS ---------------- */

static bool is_safe_target_surface(const char *surf) {
    if (!surf || !*surf) return false;
    size_t len = strlen(surf);
    if (len > 256) return false;

    bool allowed_prefix = (strncmp(surf, "playbooks/", 10) == 0 || strncmp(surf, "rubrics/", 8) == 0 ||
                           strncmp(surf, "prompts/", 8) == 0 || strncmp(surf, "docs/playbooks/", 15) == 0);
    if (!allowed_prefix) return false;

    /* Reject path traversal, Windows backslashes, drive colons, empty segments, and trailing dots/spaces */
    if (surf[0] == '/' || surf[len - 1] == '/' || surf[len - 1] == '.' || isspace((unsigned char)surf[len - 1])) return false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)surf[i];
        if (c < 0x20U || c == 0x7FU || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') {
            return false;
        }
        if (surf[i] == '/' && surf[i + 1] == '/') return false;
    }
    const char *seg = surf;
    while (*seg) {
        const char *sl = strchr(seg, '/');
        size_t slen = sl ? (size_t)(sl - seg) : strlen(seg);
        if (slen == 0 || (slen == 1 && seg[0] == '.') || (slen == 2 && seg[0] == '.' && seg[1] == '.')) return false;
        if (!sl) break;
        seg = sl + 1;
    }

    /* Strictly whitelist documentation/prompt extensions only */
    const char *base = strrchr(surf, '/');
    base = base ? (base + 1) : surf;
    const char *dot = strrchr(base, '.');
    if (!dot || dot == base) return false;
    return (ascii_ci_eq_trimmed(dot, ".md") || ascii_ci_eq_trimmed(dot, ".txt") ||
            ascii_ci_eq_trimmed(dot, ".yaml") || ascii_ci_eq_trimmed(dot, ".yml"));
}

static bool decode_escaped_ascii(const char *in, ecsqm_buf_t *out) {
    if (!in) return true;
    for (size_t i = 0; in[i]; ) {
        if (in[i] == '\\') {
            size_t bs = i;
            while (in[bs] == '\\') bs++;
            char tag = in[bs];
            if (tag == 'U') {
                bool ok8 = true;
                for (size_t k = 1; k <= 8; ++k) if (!isxdigit((unsigned char)in[bs + k])) { ok8 = false; break; }
                if (ok8) {
                    char hx[9];
                    memcpy(hx, in + bs + 1, 8);
                    hx[8] = '\0';
                    unsigned long cp = strtoul(hx, NULL, 16);
                    if (cp > 0 && cp < 128UL) {
                        char c = (char)cp;
                        if (!ecsqm_buf_append(out, &c, 1)) return false;
                        i = bs + 9;
                        continue;
                    }
                }
            } else if (tag == 'u') {
                if (isxdigit((unsigned char)in[bs + 1]) && isxdigit((unsigned char)in[bs + 2]) &&
                    isxdigit((unsigned char)in[bs + 3]) && isxdigit((unsigned char)in[bs + 4])) {
                    char hx[5] = { in[bs + 1], in[bs + 2], in[bs + 3], in[bs + 4], 0 };
                    long cp = strtol(hx, NULL, 16);
                    if (cp > 0 && cp < 128L) {
                        char c = (char)cp;
                        if (!ecsqm_buf_append(out, &c, 1)) return false;
                        i = bs + 5;
                        continue;
                    }
                }
            } else if (tag == 'x' || tag == 'X') {
                if (isxdigit((unsigned char)in[bs + 1]) && isxdigit((unsigned char)in[bs + 2])) {
                    char hx[3] = { in[bs + 1], in[bs + 2], 0 };
                    long cp = strtol(hx, NULL, 16);
                    if (cp > 0 && cp < 128L) {
                        char c = (char)cp;
                        if (!ecsqm_buf_append(out, &c, 1)) return false;
                        i = bs + 3;
                        continue;
                    }
                }
            } else if (tag >= '0' && tag <= '7') {
                long cp = 0;
                size_t k = 0;
                while (k < 3 && in[bs + k] >= '0' && in[bs + k] <= '7') {
                    cp = cp * 8 + (in[bs + k] - '0');
                    k++;
                }
                if (k >= 2 && cp > 0 && cp < 128L) {
                    char c = (char)cp;
                    if (!ecsqm_buf_append(out, &c, 1)) return false;
                    i = bs + k;
                    continue;
                }
            }
        }
        if (!ecsqm_buf_append(out, in + i, 1)) return false;
        i++;
    }
    return true;
}

int ecsqm_cmd_self_improvement_json(const ecsqm_json_t *payload, const char *ledger_path, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap) {
    if (!payload || !json_out) {
        if (err_buf) snprintf(err_buf, err_cap, "NULL payload or json_out");
        return ECSQM_EXIT_USAGE;
    }
    const char *pid  = ecsqm_json_get_str(payload, "proposal_id", "");
    const char *surf = ecsqm_json_get_str(payload, "target_surface", "");
    const ecsqm_json_t *diff = ecsqm_json_get(payload, "proposed_diff");
    if (!*pid || strlen(pid) > 96 || !*surf || !diff) {
        if (err_buf) snprintf(err_buf, err_cap, "proposal_id (<=96 chars), target_surface, and proposed_diff required");
        return ECSQM_EXIT_USAGE;
    }

    const ecsqm_json_t *he = ecsqm_json_get(payload, "holdout_evaluation");
    const ecsqm_json_t *ce = ecsqm_json_get(payload, "canary_evaluation");
    const ecsqm_json_t *pe = ecsqm_json_get(payload, "promotion_approval");
    if ((he && he->kind != ECSQM_JSON_OBJ) ||
        (ce && ce->kind != ECSQM_JSON_OBJ) ||
        (pe && pe->kind != ECSQM_JSON_OBJ)) {
        if (err_buf) snprintf(err_buf, err_cap, "Stage evaluation fields must be JSON objects");
        return ECSQM_EXIT_USAGE;
    }

    ecsqm_buf_t raw_d, unesc, dcanon;
    ecsqm_buf_init(&raw_d);
    ecsqm_buf_init(&unesc);
    ecsqm_buf_init(&dcanon);
    if (!ecsqm_buf_printf(&raw_d, "%s\n", surf) ||
        !ecsqm_json_dump_canonical(diff, &raw_d, false) ||
        !decode_escaped_ascii(raw_d.data, &unesc) ||
        !ecsqm_json_dump_canonical(diff, &dcanon, false)) {
        ecsqm_buf_free(&raw_d);
        ecsqm_buf_free(&unesc);
        ecsqm_buf_free(&dcanon);
        return ECSQM_EXIT_FAIL;
    }
    char diff_sha[65];
    ecsqm_sha256_hex(dcanon.data ? dcanon.data : "", dcanon.len, diff_sha);
    ecsqm_buf_free(&dcanon);
    ecsqm_buf_free(&raw_d);

    static const char *const PROHIB_SUBS[] = {
        "min_phi", "non_inferiority_margin", "max_flip_rate", "slo_target", "mandatory_min_k",
        "max_safe_utilization", "target_alpha", "control_plane_gate", "approval_binding",
        "approvalbinding", "signing_key", "prohibited_self_mod", "sanitize", "improvement_governance",
        "postmortem_odc", "state_ledger", "assurance", "falsify_premises", "rationalmetric",
        "parse_strict_integer_json", "gold_anchor", "holdout_split", "holdout.jsonl", "canary_guid"
    };
    bool hit_prohib = !is_safe_target_surface(surf);
    for (size_t i = 0; i < sizeof(PROHIB_SUBS) / sizeof(PROHIB_SUBS[0]) && !hit_prohib; ++i) {
        if (ascii_ci_contains(unesc.data ? unesc.data : "", PROHIB_SUBS[i])) hit_prohib = true;
    }
    ecsqm_buf_free(&unesc);

    if (hit_prohib) {
        ecsqm_buf_puts(json_out, "{\"schema\":\"self-improvement/v1\",\"proposal_id\":");
        ecsqm_buf_append_json_str(json_out, pid);
        ecsqm_buf_printf(json_out, ",\"state\":\"rejected\",\"verdict\":\"REJECT_PROHIBITED_SELF_MODIFICATION\",\"diff_sha256\":\"%s\"}", diff_sha);
        return ECSQM_EXIT_FAIL;
    }

    /* Block single-call multi-stage bundling (`draft -> promoted` in one invocation) */
    int stage_inputs = (he != NULL ? 1 : 0) + (ce != NULL ? 1 : 0) + (pe != NULL ? 1 : 0);
    if (stage_inputs > 1) {
        ecsqm_buf_puts(json_out, "{\"schema\":\"self-improvement/v1\",\"proposal_id\":");
        ecsqm_buf_append_json_str(json_out, pid);
        ecsqm_buf_printf(json_out, ",\"state\":\"rejected\",\"verdict\":\"REJECT_MULTI_STAGE_SINGLE_CALL_BYPASS\",\"diff_sha256\":\"%s\"}", diff_sha);
        return ECSQM_EXIT_FAIL;
    }

    const char *state = "draft";
    const char *verdict = "DRAFT_RECORDED";
    bool holdout_ok = false;
    bool canary_ok  = false;
    const ecsqm_json_t *prop_v = ecsqm_json_get(payload, "proposer_id");
    if (prop_v && (prop_v->kind != ECSQM_JSON_STR || prop_v->u.s.len == 0 || prop_v->u.s.len > 96 ||
                   !ecsqm_utf8_validate(prop_v->u.s.ptr, prop_v->u.s.len, true))) {
        if (err_buf) snprintf(err_buf, err_cap, "proposer_id must be a non-empty valid UTF-8 string (<=96 bytes)");
        return ECSQM_EXIT_USAGE;
    }
    const char *proposer = prop_v ? prop_v->u.s.ptr : "agent-proposer";
    char orig_proposer[128];
    snprintf(orig_proposer, sizeof(orig_proposer), "%s", proposer);
    char prev_state_name[32] = "";

    char prop_key[160];
    snprintf(prop_key, sizeof(prop_key), "gov:%s", pid);
    int64_t disk_rev = 0;
    bool use_wal = (ledger_path && *ledger_path && strcmp(ledger_path, ":memory:") != 0);

    /* Stages 3 (`canary_validated`) and 4 (`promoted`) strictly require a persistent disk WAL and explicit CAS revision */
    if (!use_wal && (ce != NULL || pe != NULL)) {
        ecsqm_buf_puts(json_out, "{\"schema\":\"self-improvement/v1\",\"proposal_id\":");
        ecsqm_buf_append_json_str(json_out, pid);
        ecsqm_buf_printf(json_out, ",\"state\":\"rejected\",\"verdict\":\"REJECT_STATELESS_CANARY_OR_PROMOTION_BYPASS\",\"diff_sha256\":\"%s\"}", diff_sha);
        return ECSQM_EXIT_FAIL;
    }

    if (use_wal) {
        ecsqm_json_t *prev_state_doc = NULL;
        disk_rev = ecsqm_wal_get_disk_revision(ledger_path, prop_key, &prev_state_doc);
        if (disk_rev < 0) {
            ecsqm_json_free(prev_state_doc);
            ecsqm_buf_puts(json_out, "{\"schema\":\"self-improvement/v1\",\"proposal_id\":");
            ecsqm_buf_append_json_str(json_out, pid);
            ecsqm_buf_printf(json_out, ",\"state\":\"rejected\",\"verdict\":\"FAIL_WAL_PERSISTENCE\",\"diff_sha256\":\"%s\"}", diff_sha);
            return ECSQM_EXIT_FAIL;
        }
        if (prev_state_doc && prev_state_doc->kind == ECSQM_JSON_OBJ) {
            const char *prev_sha = ecsqm_json_get_str(prev_state_doc, "diff_sha256", "");
            if (*prev_sha && strcmp(prev_sha, diff_sha) != 0) {
                ecsqm_json_free(prev_state_doc);
                ecsqm_buf_puts(json_out, "{\"schema\":\"self-improvement/v1\",\"proposal_id\":");
                ecsqm_buf_append_json_str(json_out, pid);
                ecsqm_buf_printf(json_out, ",\"state\":\"rejected\",\"verdict\":\"REJECT_IMMUTABLE_PROPOSAL_DIFF_DRIFT\",\"diff_sha256\":\"%s\"}", diff_sha);
                return ECSQM_EXIT_FAIL;
            }
            const char *op = ecsqm_json_get_str(prev_state_doc, "orig_proposer", "");
            if (*op) {
                if (strlen(op) > 96 || !ecsqm_utf8_validate(op, strlen(op), true)) {
                    ecsqm_json_free(prev_state_doc);
                    return ECSQM_EXIT_FAIL;
                }
                snprintf(orig_proposer, sizeof(orig_proposer), "%s", op);
            }
            const char *pst = ecsqm_json_get_str(prev_state_doc, "state", "");
            snprintf(prev_state_name, sizeof(prev_state_name), "%s", pst);
            if (strcmp(pst, "holdout_evaluated") == 0) holdout_ok = true;
            else if (strcmp(pst, "canary_validated") == 0 || strcmp(pst, "promoted") == 0) { holdout_ok = true; canary_ok = true; }
        }
        ecsqm_json_free(prev_state_doc);
    }

    int64_t expected_rev = (use_wal && stage_inputs == 0) ? 0 : disk_rev;
    const ecsqm_json_t *rv_in = ecsqm_json_get(payload, "read_versions");
    if (use_wal && rv_in) {
        if (rv_in->kind != ECSQM_JSON_OBJ ||
            (!ecsqm_json_get_int(rv_in, prop_key, &expected_rev) && !ecsqm_json_get_int(rv_in, pid, &expected_rev))) {
            if (err_buf) snprintf(err_buf, err_cap, "read_versions must specify integer revision for '%s' or '%s'", prop_key, pid);
            return ECSQM_EXIT_USAGE;
        }
    }

    /* Pre-validate stage payload fields & compute deterministic target (cand_state, cand_verdict, cand_rc)
     * so an explicit WAL idempotency_key retry can be verified & replayed BEFORE CAS/terminal rejection!
     */
    const char *cand_state = "draft";
    const char *cand_verdict = "DRAFT_RECORDED";
    int cand_rc = ECSQM_EXIT_OK;

    if (he) {
        const char *v3 = ecsqm_json_get_str(he, "three_arm_verdict", "");
        bool cclean = false;
        int64_t hn = 0;
        if (!ecsqm_json_get_bool_strict(he, "contamination_clean", &cclean) ||
            !ecsqm_json_get_int(he, "holdout_sample_n", &hn) || hn <= 0) {
            return ECSQM_EXIT_USAGE;
        }
        if (strcmp(v3, "PASS_NON_INFERIOR") == 0 && cclean && hn >= 50) {
            cand_state = "holdout_evaluated";
            cand_verdict = "HOLDOUT_NON_INFERIOR_VERIFIED";
        } else {
            cand_state = "rejected";
            cand_verdict = "REJECT_HOLDOUT_REGRESSION_OR_LEAK";
            cand_rc = ECSQM_EXIT_FAIL;
        }
    } else if (ce) {
        const char *mv = ecsqm_json_get_str(ce, "msprt_verdict", "");
        const char *sv = ecsqm_json_get_str(ce, "slo_verdict", "");
        if (strcmp(mv, "PROMOTE_CANARY") == 0 && strcmp(sv, "SLO_BUDGET_HEALTHY") == 0) {
            cand_state = "canary_validated";
            cand_verdict = "CANARY_DRIFT_GUARD_VERIFIED";
        } else {
            cand_state = "rejected";
            cand_verdict = "REJECT_CANARY_DRIFT_OR_SLO_BURN";
            cand_rc = ECSQM_EXIT_FAIL;
        }
    } else if (pe) {
        const char *approver = ecsqm_json_get_str(pe, "approver_id", "");
        bool empty_app = true;
        for (const char *ap = approver; *ap; ++ap) if (!isspace((unsigned char)*ap)) { empty_app = false; break; }
        if (empty_app || ascii_ci_eq_trimmed(approver, proposer) || ascii_ci_eq_trimmed(approver, orig_proposer)) {
            cand_state = "rejected";
            cand_verdict = "REJECT_SELF_OR_MISSING_PROMOTION_APPROVER";
            cand_rc = ECSQM_EXIT_FAIL;
        } else {
            cand_state = "promoted";
            cand_verdict = "PROMOTED_WITH_APPROVAL_AND_WAL_CAS";
        }
    }

    const char *explicit_idem = ecsqm_json_get_str(payload, "idempotency_key", "");
    if (use_wal && *explicit_idem) {
        ecsqm_buf_t mut_s, rv_s, replay_rcpt;
        ecsqm_buf_init(&mut_s);
        ecsqm_buf_init(&rv_s);
        ecsqm_buf_init(&replay_rcpt);
        bool mb_ok = ecsqm_buf_puts(&mut_s, "{") &&
                     ecsqm_buf_append_json_str(&mut_s, prop_key) &&
                     ecsqm_buf_puts(&mut_s, ":{\"orig_proposer\":") &&
                     ecsqm_buf_append_json_str(&mut_s, orig_proposer) &&
                     ecsqm_buf_puts(&mut_s, ",\"proposal_id\":") &&
                     ecsqm_buf_append_json_str(&mut_s, pid) &&
                     ecsqm_buf_puts(&mut_s, ",\"target_surface\":") &&
                     ecsqm_buf_append_json_str(&mut_s, surf) &&
                     ecsqm_buf_printf(&mut_s, ",\"state\":\"%s\",\"verdict\":\"%s\",\"diff_sha256\":\"%s\"}}", cand_state, cand_verdict, diff_sha) &&
                     ecsqm_buf_puts(&rv_s, "{") &&
                     ecsqm_buf_append_json_str(&rv_s, prop_key) &&
                     ecsqm_buf_printf(&rv_s, ":%lld}", (long long)expected_rev);
        char perr[128];
        ecsqm_json_t *mut_doc = mb_ok ? ecsqm_json_parse(mut_s.data, mut_s.len, false, perr, sizeof(perr)) : NULL;
        ecsqm_json_t *rv_doc  = mb_ok ? ecsqm_json_parse(rv_s.data, rv_s.len, true, perr, sizeof(perr)) : NULL;
        ecsqm_buf_free(&mut_s);
        ecsqm_buf_free(&rv_s);
        if (!mut_doc || !rv_doc) {
            ecsqm_json_free(mut_doc);
            ecsqm_json_free(rv_doc);
            ecsqm_buf_free(&replay_rcpt);
            return ECSQM_EXIT_FAIL;
        }
        int rep_rc = ecsqm_wal_try_replay_disk(ledger_path, explicit_idem, proposer, mut_doc, rv_doc, &replay_rcpt);
        ecsqm_json_free(mut_doc);
        ecsqm_json_free(rv_doc);
        if (rep_rc == 0) {
            bool out_ok = ecsqm_buf_puts(json_out, "{\"schema\":\"self-improvement/v1\",\"proposal_id\":") &&
                          ecsqm_buf_append_json_str(json_out, pid) &&
                          ecsqm_buf_printf(json_out, ",\"state\":\"%s\",\"verdict\":\"%s\",\"diff_sha256\":\"%s\"", cand_state, cand_verdict, diff_sha) &&
                          (replay_rcpt.len == 0 || !replay_rcpt.data || ecsqm_buf_printf(json_out, ",\"wal_receipt\":%s", replay_rcpt.data)) &&
                          ecsqm_buf_puts(json_out, "}");
            ecsqm_buf_free(&replay_rcpt);
            return out_ok ? cand_rc : ECSQM_EXIT_FAIL;
        }
        ecsqm_buf_free(&replay_rcpt);
        if (rep_rc == 2 || rep_rc == 3) {
            const char *wv = (rep_rc == 2) ? "REJECT_WAL_IDEMPOTENCY_CONFLICT" : "FAIL_WAL_PERSISTENCE";
            ecsqm_buf_puts(json_out, "{\"schema\":\"self-improvement/v1\",\"proposal_id\":");
            ecsqm_buf_append_json_str(json_out, pid);
            ecsqm_buf_printf(json_out, ",\"state\":\"rejected\",\"verdict\":\"%s\",\"diff_sha256\":\"%s\"}", wv, diff_sha);
            return ECSQM_EXIT_FAIL;
        }
    }

    if (use_wal) {
        if (disk_rev > 0 && !rv_in) {
            if (stage_inputs == 0) {
                ecsqm_buf_puts(json_out, "{\"schema\":\"self-improvement/v1\",\"proposal_id\":");
                ecsqm_buf_append_json_str(json_out, pid);
                ecsqm_buf_printf(json_out, ",\"state\":\"rejected\",\"verdict\":\"REJECT_STATE_DEMOTION_TO_DRAFT\",\"diff_sha256\":\"%s\"}", diff_sha);
                return ECSQM_EXIT_FAIL;
            }
            if (err_buf) snprintf(err_buf, err_cap, "Advancing an existing WAL proposal requires explicit read_versions");
            return ECSQM_EXIT_USAGE;
        }
        /* Check optimistic CAS staleness BEFORE terminal-state check so stale readers get REJECT_WAL_STALE_REVISION_CAS */
        if (expected_rev != disk_rev) {
            ecsqm_buf_puts(json_out, "{\"schema\":\"self-improvement/v1\",\"proposal_id\":");
            ecsqm_buf_append_json_str(json_out, pid);
            ecsqm_buf_printf(json_out, ",\"state\":\"rejected\",\"verdict\":\"REJECT_WAL_STALE_REVISION_CAS\",\"diff_sha256\":\"%s\"}", diff_sha);
            return ECSQM_EXIT_FAIL;
        }
        if (strcmp(prev_state_name, "promoted") == 0 || strcmp(prev_state_name, "rejected") == 0) {
            ecsqm_buf_puts(json_out, "{\"schema\":\"self-improvement/v1\",\"proposal_id\":");
            ecsqm_buf_append_json_str(json_out, pid);
            ecsqm_buf_printf(json_out, ",\"state\":\"rejected\",\"verdict\":\"REJECT_TERMINAL_PROPOSAL_IMMUTABLE\",\"diff_sha256\":\"%s\"}", diff_sha);
            return ECSQM_EXIT_FAIL;
        }
        if (disk_rev > 0 && stage_inputs == 0) {
            ecsqm_buf_puts(json_out, "{\"schema\":\"self-improvement/v1\",\"proposal_id\":");
            ecsqm_buf_append_json_str(json_out, pid);
            ecsqm_buf_printf(json_out, ",\"state\":\"rejected\",\"verdict\":\"REJECT_STATE_DEMOTION_TO_DRAFT\",\"diff_sha256\":\"%s\"}", diff_sha);
            return ECSQM_EXIT_FAIL;
        }
    }

    int final_rc = cand_rc;
    if (he) {
        if (use_wal && (disk_rev <= 0 || strcmp(prev_state_name, "draft") != 0)) {
            ecsqm_buf_puts(json_out, "{\"schema\":\"self-improvement/v1\",\"proposal_id\":");
            ecsqm_buf_append_json_str(json_out, pid);
            ecsqm_buf_printf(json_out, ",\"state\":\"rejected\",\"verdict\":\"REJECT_MISSING_PREREQUISITE_DRAFT_STAGE\",\"diff_sha256\":\"%s\"}", diff_sha);
            return ECSQM_EXIT_FAIL;
        }
        state = cand_state;
        verdict = cand_verdict;
        if (final_rc == ECSQM_EXIT_OK) holdout_ok = true;
    }

    if (ce) {
        if (!holdout_ok || strcmp(prev_state_name, "holdout_evaluated") != 0) {
            ecsqm_buf_puts(json_out, "{\"schema\":\"self-improvement/v1\",\"proposal_id\":");
            ecsqm_buf_append_json_str(json_out, pid);
            ecsqm_buf_printf(json_out, ",\"state\":\"rejected\",\"verdict\":\"REJECT_MISSING_PREREQUISITE_HOLDOUT_STAGE\",\"diff_sha256\":\"%s\"}", diff_sha);
            return ECSQM_EXIT_FAIL;
        }
        state = cand_state;
        verdict = cand_verdict;
        if (final_rc == ECSQM_EXIT_OK) canary_ok = true;
    }

    if (pe) {
        if (!holdout_ok || !canary_ok || strcmp(prev_state_name, "canary_validated") != 0) {
            ecsqm_buf_puts(json_out, "{\"schema\":\"self-improvement/v1\",\"proposal_id\":");
            ecsqm_buf_append_json_str(json_out, pid);
            ecsqm_buf_printf(json_out, ",\"state\":\"rejected\",\"verdict\":\"REJECT_MISSING_CANARY_OR_HOLDOUT_STAGE\",\"diff_sha256\":\"%s\"}", diff_sha);
            return ECSQM_EXIT_FAIL;
        }
        if (final_rc != ECSQM_EXIT_OK) {
            ecsqm_buf_puts(json_out, "{\"schema\":\"self-improvement/v1\",\"proposal_id\":");
            ecsqm_buf_append_json_str(json_out, pid);
            ecsqm_buf_printf(json_out, ",\"state\":\"rejected\",\"verdict\":\"%s\",\"diff_sha256\":\"%s\"}", cand_verdict, diff_sha);
            return ECSQM_EXIT_FAIL;
        }
        state = cand_state;
        verdict = cand_verdict;
    }

    ecsqm_buf_t wal_rcpt;
    ecsqm_buf_init(&wal_rcpt);
    if (use_wal) {
        char def_idem[256];
        snprintf(def_idem, sizeof(def_idem), "%s:%s:%lld", pid, state, (long long)expected_rev);
        const char *idem_k = *explicit_idem ? explicit_idem : def_idem;

        ecsqm_buf_t mut_s, rv_s;
        ecsqm_buf_init(&mut_s);
        ecsqm_buf_init(&rv_s);
        bool mb_ok = ecsqm_buf_puts(&mut_s, "{") &&
                     ecsqm_buf_append_json_str(&mut_s, prop_key) &&
                     ecsqm_buf_puts(&mut_s, ":{\"orig_proposer\":") &&
                     ecsqm_buf_append_json_str(&mut_s, orig_proposer) &&
                     ecsqm_buf_puts(&mut_s, ",\"proposal_id\":") &&
                     ecsqm_buf_append_json_str(&mut_s, pid) &&
                     ecsqm_buf_puts(&mut_s, ",\"target_surface\":") &&
                     ecsqm_buf_append_json_str(&mut_s, surf) &&
                     ecsqm_buf_printf(&mut_s, ",\"state\":\"%s\",\"verdict\":\"%s\",\"diff_sha256\":\"%s\"}}", state, verdict, diff_sha) &&
                     ecsqm_buf_puts(&rv_s, "{") &&
                     ecsqm_buf_append_json_str(&rv_s, prop_key) &&
                     ecsqm_buf_printf(&rv_s, ":%lld}", (long long)expected_rev);

        char perr[128];
        ecsqm_json_t *mut_doc = mb_ok ? ecsqm_json_parse(mut_s.data, mut_s.len, false, perr, sizeof(perr)) : NULL;
        ecsqm_json_t *rv_doc  = mb_ok ? ecsqm_json_parse(rv_s.data, rv_s.len, true, perr, sizeof(perr)) : NULL;
        ecsqm_buf_free(&mut_s);
        ecsqm_buf_free(&rv_s);
        if (!mut_doc || !rv_doc) {
            ecsqm_json_free(mut_doc);
            ecsqm_json_free(rv_doc);
            ecsqm_buf_free(&wal_rcpt);
            return ECSQM_EXIT_FAIL;
        }

        int wrc = ecsqm_wal_commit_disk_json(ledger_path, idem_k, proposer, mut_doc, rv_doc, &wal_rcpt, err_buf, err_cap);
        ecsqm_json_free(mut_doc);
        ecsqm_json_free(rv_doc);
        if (wrc != 0) {
            ecsqm_buf_free(&wal_rcpt);
            const char *wv = (wrc == 1) ? "REJECT_WAL_STALE_REVISION_CAS" : ((wrc == 2) ? "REJECT_WAL_IDEMPOTENCY_CONFLICT" : "FAIL_WAL_PERSISTENCE");
            ecsqm_buf_puts(json_out, "{\"schema\":\"self-improvement/v1\",\"proposal_id\":");
            ecsqm_buf_append_json_str(json_out, pid);
            ecsqm_buf_printf(json_out, ",\"state\":\"rejected\",\"verdict\":\"%s\",\"diff_sha256\":\"%s\"}", wv, diff_sha);
            return ECSQM_EXIT_FAIL;
        }
    }

    bool out_ok = ecsqm_buf_puts(json_out, "{\"schema\":\"self-improvement/v1\",\"proposal_id\":") &&
                  ecsqm_buf_append_json_str(json_out, pid) &&
                  ecsqm_buf_printf(json_out, ",\"state\":\"%s\",\"verdict\":\"%s\",\"diff_sha256\":\"%s\"", state, verdict, diff_sha) &&
                  (wal_rcpt.len == 0 || !wal_rcpt.data || ecsqm_buf_printf(json_out, ",\"wal_receipt\":%s", wal_rcpt.data)) &&
                  ecsqm_buf_puts(json_out, "}");
    ecsqm_buf_free(&wal_rcpt);
    return out_ok ? final_rc : ECSQM_EXIT_FAIL;
}
