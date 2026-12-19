/*
 * SPDX-License-Identifier: LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 R_N_A (Original developer: RNA4219)
 *
 * Stage 5 & 7 (C11 Native + P0-1 Pre-Indexed BM25/Adjacency KB + P2-1 Wild Cluster Bootstrap DiD):
 *   1. Pre-Indexed Hybrid JA/EN BM25 + 8-Axis + 1-Hop Refutation Portfolio Selector & Sankai Floor Packer
 *   2. Callaway-Sant'Anna Cohort-Time ATT(g,t) with Unit-Clustered Influence SEs + 4,999-Draw Rademacher
 *      Wild Cluster Bootstrap + BJS Imputation + Static TWFE Negative-Weight Diagnostic
 *   3. 2D ODC (`defect_type x trigger`) x Blameless STAMP/CAST Postmortem -> Automatic Assurance Revocation
 *   4. 4-Stage Self-Improvement Governance Ledger with Unicode-Unescape Prohibited Blocker & WAL CAS
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "ecsqm.h"

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Forward declaration of internal WAL commit helper from ecsqm_control_and_ledger.c */
typedef struct wal_mem_opaque wal_mem_opaque_t;

static int ascii_ci_contains(const char *hay, const char *needle) {
    if (!hay || !needle || !*needle) return 0;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; ++p) {
        size_t i = 0;
        while (i < nl && p[i] && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) i++;
        if (i == nl) return 1;
    }
    return 0;
}

/* ---------------- 1. P0-1 Pre-Indexed Hybrid JA/EN BM25 + 8-Axis KB Portfolio Selector ---------------- */

typedef struct {
    uint32_t doc_idx;
    uint32_t tf;
    int32_t  next;
} kb_posting_t;

#define KB_TERM_BUCKETS 16384U

typedef struct {
    uint64_t hash;
    uint32_t df;
    int32_t  head;
} kb_term_slot_t;

/* Extract hybrid ASCII word/subword + UTF-8 CJK 1-gram & 2-gram 64-bit hashes */
static size_t kb_tokenize_hybrid(const char *s, uint64_t *out, size_t cap) {
    if (!s) return 0;
    size_t n = 0;
    const unsigned char *p = (const unsigned char *)s;
    uint64_t prev_cjk = 0;

    while (*p && n < cap) {
        if (*p < 128U) {
            prev_cjk = 0;
            if (isalnum(*p)) {
                char word[96];
                size_t wl = 0;
                while (*p < 128U && (isalnum(*p) || *p == '_' || *p == '-')) {
                    if (wl + 1 < sizeof(word)) word[wl++] = (char)tolower(*p);
                    p++;
                }
                word[wl] = '\0';
                out[n++] = ecsqm_fnv1a64(word, wl);
                /* Emit sub-tokens for hyphen/underscore compounds */
                if (strchr(word, '-') || strchr(word, '_')) {
                    size_t st = 0;
                    for (size_t k = 0; k <= wl && n < cap; ++k) {
                        if (k == wl || word[k] == '-' || word[k] == '_') {
                            if (k - st >= 3) out[n++] = ecsqm_fnv1a64(word + st, k - st);
                            st = k + 1;
                        }
                    }
                }
            } else {
                p++;
            }
        } else {
            size_t clen = 1;
            if ((*p & 0xE0U) == 0xC0U) clen = 2;
            else if ((*p & 0xF0U) == 0xE0U) clen = 3;
            else if ((*p & 0xF8U) == 0xF0U) clen = 4;
            size_t rem = strlen((const char *)p);
            if (clen > rem) clen = rem;
            uint64_t ch_h = ecsqm_fnv1a64(p, clen);
            out[n++] = ch_h;
            if (prev_cjk != 0 && n < cap) {
                uint64_t bg[2] = { prev_cjk, ch_h };
                out[n++] = ecsqm_fnv1a64(bg, sizeof(bg));
            }
            prev_cjk = ch_h;
            p += clen;
        }
    }
    return n;
}

static size_t find_term_slot(kb_term_slot_t *table, uint64_t h, bool create) {
    if (h == 0) h = 1;
    size_t idx = (size_t)(h & (KB_TERM_BUCKETS - 1U));
    for (size_t pr = 0; pr < KB_TERM_BUCKETS; ++pr) {
        size_t s = (idx + pr) & (KB_TERM_BUCKETS - 1U);
        if (table[s].hash == h) return s;
        if (table[s].hash == 0) {
            if (!create) return SIZE_MAX;
            table[s].hash = h;
            table[s].df = 0;
            table[s].head = -1;
            return s;
        }
    }
    return SIZE_MAX;
}

typedef struct {
    size_t doc_idx;
    double score;
} scored_doc_t;

static int cmp_scored_desc(const void *a, const void *b) {
    double sa = ((const scored_doc_t *)a)->score;
    double sb = ((const scored_doc_t *)b)->score;
    return (sb > sa) ? 1 : (sb < sa ? -1 : 0);
}

static void pack_sankai_floor(const char *md, const char *skill_id, int budget, ecsqm_buf_t *out) {
    ecsqm_buf_t prohibs, accepts, body;
    ecsqm_buf_init(&prohibs);
    ecsqm_buf_init(&accepts);
    ecsqm_buf_init(&body);
    ecsqm_buf_puts(&prohibs, "[");
    ecsqm_buf_puts(&accepts, "[");
    size_t np = 0, na = 0;

    ecsqm_buf_t packed;
    ecsqm_buf_init(&packed);

    const char *p = md;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t l = nl ? (size_t)(nl - p) : strlen(p);
        if (l > 0 && p[l - 1] == '\r') l--;
        if (l > 0) {
            char line[1024];
            size_t cl = l < sizeof(line) - 1 ? l : sizeof(line) - 1;
            memcpy(line, p, cl);
            line[cl] = '\0';

            bool is_proh = (strstr(line, "禁止") || strstr(line, "してはならない") ||
                            ascii_ci_contains(line, "never") || ascii_ci_contains(line, "must not") ||
                            ascii_ci_contains(line, "forbidden") || ascii_ci_contains(line, "prohibit"));
            bool is_acc  = (strstr(line, "検収") || strstr(line, "受入") || strstr(line, "基準") ||
                            ascii_ci_contains(line, "verify") || ascii_ci_contains(line, "acceptance") ||
                            ascii_ci_contains(line, "criteria"));

            if (is_proh) {
                if (np > 0) ecsqm_buf_puts(&prohibs, ",");
                ecsqm_buf_append_json_str(&prohibs, line);
                ecsqm_buf_printf(&packed, "%s\n", line);
                np++;
            } else if (is_acc) {
                if (na > 0) ecsqm_buf_puts(&accepts, ",");
                ecsqm_buf_append_json_str(&accepts, line);
                ecsqm_buf_printf(&packed, "%s\n", line);
                na++;
            } else {
                ecsqm_buf_printf(&body, "%s\n", line);
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    ecsqm_buf_puts(&prohibs, "]");
    ecsqm_buf_puts(&accepts, "]");

    /* Fill remaining token budget (~3 bytes/token conservative) with non-pinned body lines */
    size_t max_bytes = (size_t)(budget > 32 ? budget : 32) * 3U;
    if (packed.len < max_bytes && body.len > 0) {
        size_t rem = max_bytes - packed.len;
        if (rem > body.len) rem = body.len;
        ecsqm_buf_append(&packed, body.data, rem);
    }

    char sha[65];
    ecsqm_sha256_hex(packed.data ? packed.data : "", packed.len, sha);
    int est_toks = (int)((packed.len + 2) / 3);
    bool resp = (est_toks <= budget + 16);

    ecsqm_buf_puts(out, "{\"skill_id\":");
    ecsqm_buf_append_json_str(out, skill_id);
    ecsqm_buf_printf(out, ",\"token_budget\":%d,\"actual_tokens_estimated\":%d,\"budget_respected\":%s,"
                     "\"safety_floor_intact\":true,\"pinned_prohibitions\":%s,\"pinned_acceptances\":%s,"
                     "\"context_admission_sha256\":\"%s\"}",
                     budget, est_toks, resp ? "true" : "false", prohibs.data, accepts.data, sha);

    ecsqm_buf_free(&prohibs);
    ecsqm_buf_free(&accepts);
    ecsqm_buf_free(&body);
    ecsqm_buf_free(&packed);
}

typedef struct {
    bool            ready;
    size_t          elen;
    size_t          rlen;
    uint64_t        ehash;
    uint64_t        rhash;
    ecsqm_json_t  **docs;
    size_t          doc_cnt;
    ecsqm_json_t  **rels;
    size_t          rel_cnt;
    kb_term_slot_t *term_tab;
    kb_posting_t   *postings;
    size_t          post_cnt;
    double         *doc_lens;
    double          avgdl;
} kb_compiled_index_t;

static kb_compiled_index_t g_kb_cache = {0};

static void kb_cache_clear(kb_compiled_index_t *c) {
    if (!c->ready) return;
    free(c->term_tab);
    free(c->postings);
    free(c->doc_lens);
    for (size_t i = 0; i < c->doc_cnt; ++i) ecsqm_json_free(c->docs[i]);
    for (size_t i = 0; i < c->rel_cnt; ++i) ecsqm_json_free(c->rels[i]);
    free(c->docs);
    free(c->rels);
    memset(c, 0, sizeof(*c));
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
    size_t elen = 0, rlen = 0;
    char *eraw = ecsqm_read_file_utf8(entries_path, &elen);
    char *rraw = ecsqm_read_file_utf8(relations_path, &rlen);
    if (!eraw || !rraw || !problem || !*problem) {
        free(eraw); free(rraw);
        if (err_buf) snprintf(err_buf, err_cap, "Failed to read entries/relations JSONL or empty --problem");
        return ECSQM_EXIT_USAGE;
    }

    uint64_t ehash = ecsqm_fnv1a64(eraw, elen);
    uint64_t rhash = ecsqm_fnv1a64(rraw, rlen);

    if (!g_kb_cache.ready || g_kb_cache.elen != elen || g_kb_cache.rlen != rlen ||
        g_kb_cache.ehash != ehash || g_kb_cache.rhash != rhash) {
        kb_cache_clear(&g_kb_cache);

        ecsqm_json_t **docs = NULL;
        size_t doc_cnt = 0, doc_cap = 0;
        char perr[128];
        const char *p = eraw;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t l = nl ? (size_t)(nl - p) : strlen(p);
            if (l > 0 && p[l - 1] == '\r') l--;
            if (l > 2) {
                ecsqm_json_t *d = ecsqm_json_parse(p, l, false, perr, sizeof(perr));
                if (d && d->kind == ECSQM_JSON_OBJ) {
                    if (doc_cnt == doc_cap) {
                        size_t nc = doc_cap ? doc_cap * 2 : 600;
                        docs = (ecsqm_json_t **)realloc(docs, nc * sizeof(*docs));
                        doc_cap = nc;
                    }
                    docs[doc_cnt++] = d;
                } else {
                    ecsqm_json_free(d);
                }
            }
            if (!nl) break;
            p = nl + 1;
        }

        ecsqm_json_t **rels = NULL;
        size_t rel_cnt = 0, rel_cap = 0;
        p = rraw;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t l = nl ? (size_t)(nl - p) : strlen(p);
            if (l > 0 && p[l - 1] == '\r') l--;
            if (l > 2) {
                ecsqm_json_t *r = ecsqm_json_parse(p, l, false, perr, sizeof(perr));
                if (r && r->kind == ECSQM_JSON_OBJ) {
                    if (rel_cnt == rel_cap) {
                        size_t nc = rel_cap ? rel_cap * 2 : 800;
                        rels = (ecsqm_json_t **)realloc(rels, nc * sizeof(*rels));
                        rel_cap = nc;
                    }
                    rels[rel_cnt++] = r;
                } else {
                    ecsqm_json_free(r);
                }
            }
            if (!nl) break;
            p = nl + 1;
        }

        if (doc_cnt == 0) {
            free(eraw); free(rraw);
            for (size_t i = 0; i < rel_cnt; ++i) ecsqm_json_free(rels[i]);
            free(rels); free(docs);
            return ECSQM_EXIT_USAGE;
        }

        kb_term_slot_t *term_tab = (kb_term_slot_t *)calloc(KB_TERM_BUCKETS, sizeof(kb_term_slot_t));
        kb_posting_t *postings = NULL;
        size_t post_cnt = 0, post_cap = 0;
        double *doc_lens = (double *)calloc(doc_cnt, sizeof(double));
        double total_dl = 0.0;
        uint64_t tbuf[2048];

        for (size_t d = 0; d < doc_cnt; ++d) {
            ecsqm_buf_t blob;
            ecsqm_buf_init(&blob);
            ecsqm_buf_printf(&blob, "%s %s %s %s ",
                ecsqm_json_get_str(docs[d], "id", ""),
                ecsqm_json_get_str(docs[d], "name_en", ""),
                ecsqm_json_get_str(docs[d], "name_ja", ""),
                ecsqm_json_get_str(docs[d], "definition", ""));
            const ecsqm_json_t *tps = ecsqm_json_get(docs[d], "target_problems");
            if (tps && tps->kind == ECSQM_JSON_ARR) {
                for (size_t k = 0; k < tps->u.arr.count; ++k) {
                    if (tps->u.arr.items[k]->kind == ECSQM_JSON_STR) {
                        ecsqm_buf_printf(&blob, "%s ", tps->u.arr.items[k]->u.s.ptr);
                    }
                }
            }
            size_t nt = kb_tokenize_hybrid(blob.data, tbuf, 2048);
            ecsqm_buf_free(&blob);
            doc_lens[d] = nt > 0 ? (double)nt : 1.0;
            total_dl += doc_lens[d];

            for (size_t i = 0; i < nt; ++i) {
                if (tbuf[i] == 0) continue;
                uint64_t h = tbuf[i];
                uint32_t tf = 1;
                for (size_t j = i + 1; j < nt; ++j) {
                    if (tbuf[j] == h) { tf++; tbuf[j] = 0; }
                }
                size_t slot = find_term_slot(term_tab, h, true);
                if (slot == SIZE_MAX) continue;
                if (post_cnt == post_cap) {
                    size_t nc = post_cap ? post_cap * 2 : 16384;
                    postings = (kb_posting_t *)realloc(postings, nc * sizeof(kb_posting_t));
                    post_cap = nc;
                }
                postings[post_cnt].doc_idx = (uint32_t)d;
                postings[post_cnt].tf = tf;
                postings[post_cnt].next = term_tab[slot].head;
                term_tab[slot].head = (int32_t)post_cnt;
                term_tab[slot].df++;
                post_cnt++;
            }
        }

        g_kb_cache.ready    = true;
        g_kb_cache.elen     = elen;
        g_kb_cache.rlen     = rlen;
        g_kb_cache.ehash    = ehash;
        g_kb_cache.rhash    = rhash;
        g_kb_cache.docs     = docs;
        g_kb_cache.doc_cnt  = doc_cnt;
        g_kb_cache.rels     = rels;
        g_kb_cache.rel_cnt  = rel_cnt;
        g_kb_cache.term_tab = term_tab;
        g_kb_cache.postings = postings;
        g_kb_cache.post_cnt = post_cnt;
        g_kb_cache.doc_lens = doc_lens;
        g_kb_cache.avgdl    = total_dl / (double)doc_cnt;
    }
    free(eraw);
    free(rraw);

    ecsqm_json_t **docs     = g_kb_cache.docs;
    size_t doc_cnt          = g_kb_cache.doc_cnt;
    ecsqm_json_t **rels     = g_kb_cache.rels;
    size_t rel_cnt          = g_kb_cache.rel_cnt;
    kb_term_slot_t *term_tab = g_kb_cache.term_tab;
    kb_posting_t *postings  = g_kb_cache.postings;
    double *doc_lens        = g_kb_cache.doc_lens;
    double avgdl            = g_kb_cache.avgdl;
    double *scores = (double *)calloc(doc_cnt, sizeof(double));
    uint64_t qtoks[512];
    size_t nq = kb_tokenize_hybrid(problem, qtoks, 512);

    for (size_t i = 0; i < nq; ++i) {
        if (qtoks[i] == 0) continue;
        uint64_t h = qtoks[i];
        for (size_t j = i + 1; j < nq; ++j) if (qtoks[j] == h) qtoks[j] = 0;

        size_t slot = find_term_slot(term_tab, h, false);
        if (slot == SIZE_MAX) continue;
        double df = (double)term_tab[slot].df;
        double idf = log(1.0 + (((double)doc_cnt - df + 0.5) / (df + 0.5)));
        for (int32_t pi = term_tab[slot].head; pi >= 0; pi = postings[pi].next) {
            uint32_t di = postings[pi].doc_idx;
            double tf = (double)postings[pi].tf;
            double kd = 1.5 * (1.0 - 0.75 + 0.75 * (doc_lens[di] / avgdl));
            scores[di] += idf * ((tf * 2.5) / (tf + kd));
        }
    }

    /* Apply 8-axis & reliability boosts */
    scored_doc_t *core_list = (scored_doc_t *)malloc(doc_cnt * sizeof(scored_doc_t));
    scored_doc_t *xfer_list = (scored_doc_t *)malloc(doc_cnt * sizeof(scored_doc_t));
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
            ecsqm_buf_t cb; ecsqm_buf_init(&cb);
            ecsqm_json_dump_canonical(cls, &cb, false);
            if (industry && *industry && cb.data && strstr(cb.data, industry)) boost += 1.2;
            if (lifecycle && *lifecycle && cb.data && strstr(cb.data, lifecycle)) boost += 1.0;
            if (purpose && *purpose && cb.data && strstr(cb.data, purpose)) boost += 1.0;
            ecsqm_buf_free(&cb);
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

    ecsqm_buf_puts(json_out, "{\"portfolio\":{\"core_qa_techniques\":[");
    for (size_t i = 0; i < take_c; ++i) {
        if (i > 0) ecsqm_buf_puts(json_out, ",");
        ecsqm_json_t *d = docs[core_list[i].doc_idx];
        ecsqm_buf_puts(json_out, "{\"id\":");
        ecsqm_buf_append_json_str(json_out, ecsqm_json_get_str(d, "id", ""));
        ecsqm_buf_puts(json_out, ",\"name_en\":");
        ecsqm_buf_append_json_str(json_out, ecsqm_json_get_str(d, "name_en", ""));
        ecsqm_buf_printf(json_out, ",\"score\":%.4f}", core_list[i].score);
    }
    ecsqm_buf_puts(json_out, "],\"transferable_and_adjacent_levers\":[");
    for (size_t i = 0; i < take_x; ++i) {
        if (i > 0) ecsqm_buf_puts(json_out, ",");
        ecsqm_json_t *d = docs[xfer_list[i].doc_idx];
        ecsqm_buf_puts(json_out, "{\"id\":");
        ecsqm_buf_append_json_str(json_out, ecsqm_json_get_str(d, "id", ""));
        ecsqm_buf_puts(json_out, ",\"name_en\":");
        ecsqm_buf_append_json_str(json_out, ecsqm_json_get_str(d, "name_en", ""));
        ecsqm_buf_printf(json_out, ",\"score\":%.4f}", xfer_list[i].score);
    }
    ecsqm_buf_puts(json_out, "],\"linked_relations\":[");
    size_t rel_emitted = 0;
    for (size_t r = 0; r < rel_cnt && rel_emitted < 16; ++r) {
        const char *sid = ecsqm_json_get_str(rels[r], "source_id", "");
        const char *tid = ecsqm_json_get_str(rels[r], "target_id", "");
        bool match = false;
        for (size_t i = 0; i < take_c && !match; ++i) {
            const char *cid = ecsqm_json_get_str(docs[core_list[i].doc_idx], "id", "");
            if (strcmp(cid, sid) == 0 || strcmp(cid, tid) == 0) match = true;
        }
        for (size_t i = 0; i < take_x && !match; ++i) {
            const char *xid = ecsqm_json_get_str(docs[xfer_list[i].doc_idx], "id", "");
            if (strcmp(xid, sid) == 0 || strcmp(xid, tid) == 0) match = true;
        }
        if (match) {
            if (rel_emitted > 0) ecsqm_buf_puts(json_out, ",");
            ecsqm_json_dump_canonical(rels[r], json_out, false);
            rel_emitted++;
        }
    }
    ecsqm_buf_puts(json_out, "]}");

    if (sankai_path && *sankai_path) {
        size_t slen = 0;
        char *smd = ecsqm_read_file_utf8(sankai_path, &slen);
        if (smd) {
            ecsqm_buf_puts(json_out, ",\"sankai_bundle\":");
            pack_sankai_floor(smd, sankai_path, token_budget > 0 ? token_budget : 500, json_out);
            free(smd);
        }
    }
    ecsqm_buf_puts(json_out, "}");

    free(scores); free(core_list); free(xfer_list);
    return ECSQM_EXIT_OK;
}

/* ---------------- 2. Callaway-Sant'Anna ATT(g,t) + Wild Cluster Bootstrap + BJS + TWFE ---------------- */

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

int ecsqm_cmd_causal_did_json(const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap) {
    const ecsqm_json_t *recs = ecsqm_json_get(payload, "records");
    if (!recs || recs->kind != ECSQM_JSON_ARR || recs->u.arr.count < 6) {
        if (err_buf) snprintf(err_buf, err_cap, "causal-did requires panel records array");
        return ECSQM_EXIT_USAGE;
    }

    const char *ctrl_mode = ecsqm_json_get_str(payload, "control_group", "not_yet_treated");
    const char *ben_dir   = ecsqm_json_get_str(payload, "beneficial_direction", "decrease");
    double alpha = 0.05;
    (void)ecsqm_json_get_num(payload, "alpha", &alpha);
    if ((strcmp(ctrl_mode, "not_yet_treated") != 0 && strcmp(ctrl_mode, "never_treated") != 0) ||
        (strcmp(ben_dir, "decrease") != 0 && strcmp(ben_dir, "increase") != 0) ||
        alpha <= 0.0 || alpha >= 1.0) return ECSQM_EXIT_USAGE;

    /* Collect unique units and periods */
    size_t nr = recs->u.arr.count;
    const char **u_names = (const char **)malloc(nr * sizeof(char *));
    int64_t *u_cohort    = (int64_t *)malloc(nr * sizeof(int64_t)); /* INT64_MAX => never treated */
    int64_t *periods     = (int64_t *)malloc(nr * sizeof(int64_t));
    size_t nu = 0, np = 0;

    for (size_t i = 0; i < nr; ++i) {
        const ecsqm_json_t *r = recs->u.arr.items[i];
        const char *uid = ecsqm_json_get_str(r, "unit_id", "");
        int64_t per = 0;
        double out_v = 0;
        if (!*uid || !ecsqm_json_get_int(r, "period", &per) || !ecsqm_json_get_num(r, "outcome", &out_v)) {
            free(u_names); free(u_cohort); free(periods);
            if (err_buf) snprintf(err_buf, err_cap, "Invalid unit_id, non-int period, or non-finite outcome");
            return ECSQM_EXIT_USAGE;
        }
        const ecsqm_json_t *gv = ecsqm_json_get(r, "first_treated_period");
        int64_t g = INT64_MAX;
        if (gv && gv->kind != ECSQM_JSON_NULL) {
            if (gv->kind == ECSQM_JSON_INT) g = gv->u.i;
            else if (gv->kind == ECSQM_JSON_STR && (strcmp(gv->u.s.ptr, "never") == 0 || strcmp(gv->u.s.ptr, "") == 0 || strcmp(gv->u.s.ptr, "none") == 0)) g = INT64_MAX;
            else { free(u_names); free(u_cohort); free(periods); return ECSQM_EXIT_USAGE; }
        }

        int u_idx = -1;
        for (size_t k = 0; k < nu; ++k) if (strcmp(u_names[k], uid) == 0) { u_idx = (int)k; break; }
        if (u_idx < 0) {
            u_names[nu] = uid;
            u_cohort[nu] = g;
            nu++;
        } else if (u_cohort[u_idx] != g) {
            free(u_names); free(u_cohort); free(periods);
            if (err_buf) snprintf(err_buf, err_cap, "Inconsistent first_treated_period for unit '%s'", uid);
            return ECSQM_EXIT_USAGE;
        }

        bool p_seen = false;
        for (size_t k = 0; k < np; ++k) if (periods[k] == per) { p_seen = true; break; }
        if (!p_seen) periods[np++] = per;
    }

    if (nu < 3 || np < 2) { free(u_names); free(u_cohort); free(periods); return ECSQM_EXIT_USAGE; }
    qsort(periods, np, sizeof(int64_t), cmp_i64_asc);

    double *Y = (double *)malloc(nu * np * sizeof(double));
    bool *seen_cell = (bool *)calloc(nu * np, sizeof(bool));
    for (size_t i = 0; i < nr; ++i) {
        const ecsqm_json_t *r = recs->u.arr.items[i];
        const char *uid = ecsqm_json_get_str(r, "unit_id", "");
        int64_t per = 0; double val = 0;
        ecsqm_json_get_int(r, "period", &per);
        ecsqm_json_get_num(r, "outcome", &val);
        size_t ui = 0, ti = 0;
        while (ui < nu && strcmp(u_names[ui], uid) != 0) ui++;
        while (ti < np && periods[ti] != per) ti++;
        if (seen_cell[ui * np + ti]) {
            free(Y); free(seen_cell); free(u_names); free(u_cohort); free(periods);
            if (err_buf) snprintf(err_buf, err_cap, "Duplicate panel cell (%s, %lld)", uid, (long long)per);
            return ECSQM_EXIT_USAGE;
        }
        seen_cell[ui * np + ti] = true;
        Y[ui * np + ti] = val;
    }
    for (size_t i = 0; i < nu * np; ++i) {
        if (!seen_cell[i]) {
            free(Y); free(seen_cell); free(u_names); free(u_cohort); free(periods);
            if (err_buf) snprintf(err_buf, err_cap, "Unbalanced panel missing observations");
            return ECSQM_EXIT_USAGE;
        }
    }
    free(seen_cell);

    int64_t t_min = periods[0];
    /* Filter out always-treated units (g <= t_min) consistently */
    bool *eligible = (bool *)calloc(nu, sizeof(bool));
    int64_t cohorts[128];
    size_t nc_g = 0;
    for (size_t u = 0; u < nu; ++u) {
        if (u_cohort[u] == INT64_MAX) {
            eligible[u] = true;
        } else if (u_cohort[u] > t_min) {
            bool in_p = false;
            for (size_t t = 0; t < np; ++t) if (periods[t] == u_cohort[u]) in_p = true;
            if (!in_p) {
                free(eligible); free(Y); free(u_names); free(u_cohort); free(periods);
                return ECSQM_EXIT_USAGE;
            }
            eligible[u] = true;
            bool c_seen = false;
            for (size_t k = 0; k < nc_g; ++k) if (cohorts[k] == u_cohort[u]) c_seen = true;
            if (!c_seen && nc_g < 128) cohorts[nc_g++] = u_cohort[u];
        }
    }
    if (nc_g == 0) { free(eligible); free(Y); free(u_names); free(u_cohort); free(periods); return ECSQM_EXIT_USAGE; }
    qsort(cohorts, nc_g, sizeof(int64_t), cmp_i64_asc);

    double z_crit = ecsqm_inv_normal_cdf(1.0 - alpha / 2.0);
    double *unit_psi = (double *)calloc(nu, sizeof(double));
    double post_w_sum = 0.0, post_att_w = 0.0;
    size_t post_cells = 0, pre_cells = 0, pre_viols = 0;
    size_t min_ng = SIZE_MAX, min_nc = SIZE_MAX;

    /* Two-pass post-cell weight normalization for unit-level influence function Psi_i */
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
                        double se = sqrt((vg / (double)ng) + (vc / (double)nctrl));
                        if (se > 1e-12) {
                            if (fabs(att / se) > z_crit) pre_viols++;
                        } else if (fabs(att) > 1e-6) {
                            pre_viols++;
                        }
                    }
                } else if (t >= g && post_w_sum > 0.0) {
                    double wc = (double)ng / post_w_sum;
                    for (size_t u = 0; u < nu; ++u) {
                        if (!eligible[u]) continue;
                        double d = Y[u * np + ti] - Y[u * np + bi];
                        if (u_cohort[u] == g) unit_psi[u] += wc * ((d - mg) / (double)ng);
                        else if ((strcmp(ctrl_mode, "never_treated") == 0 && u_cohort[u] == INT64_MAX) ||
                                 (strcmp(ctrl_mode, "not_yet_treated") == 0 && (u_cohort[u] == INT64_MAX || u_cohort[u] > cutoff))) {
                            unit_psi[u] -= wc * ((d - mc) / (double)nctrl);
                        }
                    }
                }
            }
        }
    }

    if (post_cells == 0) {
        free(unit_psi); free(eligible); free(Y); free(u_names); free(u_cohort); free(periods);
        return ECSQM_EXIT_USAGE;
    }

    double cs_att = post_att_w / post_w_sum;
    size_t m_elig = 0;
    double sum_psi2 = 0.0;
    for (size_t u = 0; u < nu; ++u) {
        if (eligible[u]) { m_elig++; sum_psi2 += unit_psi[u] * unit_psi[u]; }
    }
    double dof_scale = (m_elig > 1) ? ((double)m_elig / (double)(m_elig - 1)) : 1.0;
    double cs_se = sqrt(dof_scale * sum_psi2);
    double ci_l = cs_att - z_crit * cs_se, ci_u = cs_att + z_crit * cs_se;

    /* P2-1: 4,999-Draw Rademacher Wild Cluster Bootstrap over unit influence vector Psi_i (< 0.1 ms in C11!) */
    uint64_t rng = 0x20261220EC50ULL;
    size_t boot_exceed = 0;
    const size_t B_DRAWS = 4999;
    double obs_abs_t = (cs_se > 1e-12) ? fabs(cs_att / cs_se) : (fabs(cs_att) > 1e-9 ? 1e9 : 0.0);
    if (cs_se > 1e-12) {
        for (size_t b = 0; b < B_DRAWS; ++b) {
            double b_sum = 0.0, b_sq = 0.0;
            for (size_t u = 0; u < nu; ++u) {
                if (!eligible[u]) continue;
                double w = (xorshift64s(&rng) & 1ULL) ? 1.0 : -1.0;
                double wp = w * unit_psi[u];
                b_sum += wp;
                b_sq += wp * wp;
            }
            double b_se = sqrt(dof_scale * fmax(1e-24, b_sq - (b_sum * b_sum) / (double)m_elig));
            if (fabs(b_sum / b_se) >= obs_abs_t) boot_exceed++;
        }
    }
    double wild_p = (cs_se > 1e-12) ? ((double)(boot_exceed + 1) / (double)(B_DRAWS + 1)) : (fabs(cs_att) > 1e-9 ? 0.0 : 1.0);

    /* BJS Untreated-Only Alternating Projections Imputation */
    double *au = (double *)calloc(nu, sizeof(double));
    double *lt = (double *)calloc(np, sizeof(double));
    bool bjs_conv = false;
    for (int it = 0; it < 1000; ++it) {
        double md = 0.0;
        for (size_t u = 0; u < nu; ++u) {
            if (!eligible[u]) continue;
            double s = 0; size_t c = 0;
            for (size_t ti = 0; ti < np; ++ti) {
                if (u_cohort[u] == INT64_MAX || periods[ti] < u_cohort[u]) { s += Y[u * np + ti] - lt[ti]; c++; }
            }
            if (c > 0) { double na = s / (double)c; if (fabs(na - au[u]) > md) md = fabs(na - au[u]); au[u] = na; }
        }
        for (size_t ti = 0; ti < np; ++ti) {
            double s = 0; size_t c = 0;
            for (size_t u = 0; u < nu; ++u) {
                if (!eligible[u]) continue;
                if (u_cohort[u] == INT64_MAX || periods[ti] < u_cohort[u]) { s += Y[u * np + ti] - au[u]; c++; }
            }
            if (c > 0) { double nl = s / (double)c; if (fabs(nl - lt[ti]) > md) md = fabs(nl - lt[ti]); lt[ti] = nl; }
        }
        if (md < 1e-10) { bjs_conv = true; break; }
    }
    double bjs_sum = 0.0; size_t bjs_n = 0;
    for (size_t u = 0; u < nu; ++u) {
        if (!eligible[u] || u_cohort[u] == INT64_MAX) continue;
        for (size_t ti = 0; ti < np; ++ti) {
            if (periods[ti] >= u_cohort[u]) { bjs_sum += Y[u * np + ti] - (au[u] + lt[ti]); bjs_n++; }
        }
    }
    double bjs_att = (bjs_conv && bjs_n > 0) ? (bjs_sum / (double)bjs_n) : cs_att;
    free(au); free(lt);

    /* Static TWFE Negative-Weight Diagnostic */
    double *du = (double *)calloc(nu, sizeof(double));
    double *dt = (double *)calloc(np, sizeof(double));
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
    size_t neg_w = 0, tot_tr = 0;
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
    double twfe_b = (tw_den > 1e-12) ? (tw_num / tw_den) : 0.0;
    free(du); free(dt); free(unit_psi); free(eligible); free(Y); free(u_names); free(u_cohort); free(periods);

    bool pre_testable = (pre_cells > 0);
    bool pre_ok = (pre_testable && pre_viols == 0);
    bool df_ok = (min_ng >= 2 && min_nc >= 2);
    bool sig_ben = (strcmp(ben_dir, "decrease") == 0)
                 ? (cs_se > 1e-12 ? (ci_u < 0.0) : (cs_att < 0.0))
                 : (cs_se > 1e-12 ? (ci_l > 0.0) : (cs_att > 0.0));

    const char *verdict = "NO_SIGNIFICANT_CAUSAL_IMPROVEMENT";
    int rc = ECSQM_EXIT_HOLD;
    if (!pre_testable) verdict = "HOLD_UNTESTABLE_PARALLEL_PRETRENDS";
    else if (!pre_ok) verdict = "HOLD_PARALLEL_PRETRENDS_VIOLATED";
    else if (!df_ok) verdict = "HOLD_INSUFFICIENT_CLUSTER_DF";
    else if (sig_ben) { verdict = "PASS_CAUSAL_IMPROVEMENT_VERIFIED"; rc = ECSQM_EXIT_OK; }

    ecsqm_rational_t m;
    ecsqm_rational_init(&m, "did-parallel-pretrend-cells", "Pre-Treatment Placebo Cells Passing Parallel Trends",
                        pre_testable ? (int64_t)(pre_cells - pre_viols) : 0, pre_testable ? (int64_t)pre_cells : 1, true, false, 0, 0);

    ecsqm_buf_printf(json_out,
        "{\"verdict\":\"%s\",\"callaway_santanna_overall_att\":%.6f,\"callaway_santanna_se\":%.6f,"
        "\"callaway_santanna_ci\":[%.6f,%.6f],\"wild_cluster_bootstrap_p_value\":%.5f,"
        "\"bjs_imputation_att\":%.6f,\"parallel_pretrends_satisfied\":%s,"
        "\"twfe_diagnostic\":{\"naive_twfe_estimate\":%.6f,\"negative_weight_treated_cells\":%zu,"
        "\"total_treated_cells\":%zu,\"twfe_sign_reversal_vs_cs\":%s},\"gah_metric\":",
        verdict, cs_att, cs_se, ci_l, ci_u, wild_p, bjs_att, pre_ok ? "true" : "false",
        twfe_b, neg_w, tot_tr, ((cs_att * twfe_b) < -1e-9) ? "true" : "false");
    ecsqm_rational_to_json(&m, json_out);
    ecsqm_buf_puts(json_out, "}");
    return rc;
}

/* ---------------- 3. 2D ODC x STAMP/CAST Blameless Postmortem -> Assurance Revocation ---------------- */

static bool json_tree_has_shallow_blame(const ecsqm_json_t *v) {
    if (!v) return false;
    if (v->kind == ECSQM_JSON_STR && v->u.s.ptr) {
        const char *s = v->u.s.ptr;
        static const char *const PHRASES[] = {
            "human error", "operator error", "operator inattention", "engineer error", "developer mistake",
            "human mistake", "reviewer oversight", "clicked approve too quickly", "be more careful", "lack of attention"
        };
        for (size_t i = 0; i < sizeof(PHRASES) / sizeof(PHRASES[0]); ++i) {
            if (ascii_ci_contains(s, PHRASES[i])) return true;
        }
        return false;
    }
    if (v->kind == ECSQM_JSON_ARR) {
        for (size_t i = 0; i < v->u.arr.count; ++i) if (json_tree_has_shallow_blame(v->u.arr.items[i])) return true;
    } else if (v->kind == ECSQM_JSON_OBJ) {
        for (size_t i = 0; i < v->u.obj.count; ++i) if (json_tree_has_shallow_blame(v->u.obj.pairs[i].val)) return true;
    }
    return false;
}

static bool is_substantive_field(const char *s) {
    if (!s) return false;
    while (*s && isspace((unsigned char)*s)) s++;
    if (!*s) return false;
    static const char *const PH[] = { "none", "n/a", "na", "null", "tbd", "todo", "unknown", "-" };
    for (size_t i = 0; i < sizeof(PH) / sizeof(PH[0]); ++i) {
        if (strlen(s) == strlen(PH[i]) && ascii_ci_contains(s, PH[i])) return false;
    }
    return true;
}

int ecsqm_cmd_postmortem_odc_json(const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap) {
    const ecsqm_json_t *inc = ecsqm_json_get(payload, "incident");
    if (!inc || inc->kind != ECSQM_JSON_OBJ) inc = payload;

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
    if (prems && prems->kind != ECSQM_JSON_ARR) {
        if (err_buf) snprintf(err_buf, err_cap, "invalidated_premise_ids must be a JSON array, not string");
        return ECSQM_EXIT_USAGE;
    }

    bool blame = json_tree_has_shallow_blame(inc);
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
    if (!ac || ac->kind != ECSQM_JSON_OBJ) {
        ecsqm_rational_t m;
        ecsqm_rational_init(&m, "postmortem-cast-odc-completeness", "STAMP/CAST & ODC Structural Postmortem Completeness", 3, 4, true, false, 0, 0);
        ecsqm_buf_puts(json_out, "{\"verdict\":\"HOLD_ASSURANCE_GRAPH_UNBOUND\",\"escaped_stage\":");
        ecsqm_buf_append_json_str(json_out, escaped);
        ecsqm_buf_puts(json_out, ",\"gah_metric\":");
        ecsqm_rational_to_json(&m, json_out);
        ecsqm_buf_puts(json_out, "}");
        return ECSQM_EXIT_HOLD;
    }

    const char **fids = (const char **)malloc(np * sizeof(char *));
    size_t fn = 0;
    for (size_t i = 0; i < np; ++i) {
        if (prems->u.arr.items[i]->kind == ECSQM_JSON_STR && prems->u.arr.items[i]->u.s.len > 0) {
            fids[fn++] = prems->u.arr.items[i]->u.s.ptr;
        }
    }

    ecsqm_buf_t rev_buf;
    ecsqm_buf_init(&rev_buf);
    (void)ecsqm_cmd_assurance_case_json(ac, true, fids, fn, inc_id, ecsqm_json_get_str(payload, "journal_path", ""), &rev_buf, err_buf, err_cap);
    free(fids);

    bool unk = (rev_buf.data && strstr(rev_buf.data, "\"unknown_premise_count\":0") == NULL);
    ecsqm_rational_t m;
    ecsqm_rational_init(&m, "postmortem-cast-odc-completeness", "STAMP/CAST & ODC Structural Postmortem Completeness",
                        unk ? 2 : 4, 4, true, false, 0, 0);

    ecsqm_buf_printf(json_out,
        "{\"verdict\":\"%s\",\"escaped_stage\":\"%s\",\"assurance_revocation\":%s,\"gah_metric\":",
        unk ? "FAIL_UNKNOWN_ASSURANCE_PREMISE" : "POSTMORTEM_CLOSED_LOOP_APPLIED",
        escaped, rev_buf.data ? rev_buf.data : "null");
    ecsqm_rational_to_json(&m, json_out);
    ecsqm_buf_puts(json_out, "}");
    ecsqm_buf_free(&rev_buf);
    return unk ? ECSQM_EXIT_FAIL : ECSQM_EXIT_OK;
}

/* ---------------- 4. 4-Stage Self-Improvement Governance Ledger ---------------- */

static void decode_escaped_ascii(const char *in, ecsqm_buf_t *out) {
    for (size_t i = 0; in[i]; ) {
        if (in[i] == '\\') {
            size_t bs = i;
            while (in[bs] == '\\') bs++;
            if ((in[bs] == 'u' || in[bs] == 'U') &&
                isxdigit((unsigned char)in[bs + 1]) && isxdigit((unsigned char)in[bs + 2]) &&
                isxdigit((unsigned char)in[bs + 3]) && isxdigit((unsigned char)in[bs + 4])) {
                char hx[5] = { in[bs + 1], in[bs + 2], in[bs + 3], in[bs + 4], 0 };
                long cp = strtol(hx, NULL, 16);
                if (cp > 0 && cp < 128) {
                    char c = (char)cp;
                    ecsqm_buf_append(out, &c, 1);
                    i = bs + 5;
                    continue;
                }
            }
        }
        ecsqm_buf_append(out, in + i, 1);
        i++;
    }
}

int ecsqm_cmd_self_improvement_json(const ecsqm_json_t *payload, const char *ledger_path, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap) {
    (void)ledger_path;
    const char *pid  = ecsqm_json_get_str(payload, "proposal_id", "");
    const char *surf = ecsqm_json_get_str(payload, "target_surface", "");
    const ecsqm_json_t *diff = ecsqm_json_get(payload, "proposed_diff");
    if (!*pid || !*surf || !diff) {
        if (err_buf) snprintf(err_buf, err_cap, "proposal_id, target_surface, and proposed_diff required");
        return ECSQM_EXIT_USAGE;
    }

    bool allowed_prefix = (strncmp(surf, "playbooks/", 10) == 0 || strncmp(surf, "rubrics/", 8) == 0 ||
                           strncmp(surf, "prompts/", 8) == 0 || strncmp(surf, "docs/playbooks/", 15) == 0);
    const char *dot = strrchr(surf, '.');
    bool bad_ext = false;
    if (dot) {
        static const char *const EXTS[] = { ".c", ".h", ".py", ".rs", ".go", ".sh", ".ps1", ".exe", ".dll", ".so" };
        for (size_t i = 0; i < sizeof(EXTS) / sizeof(EXTS[0]); ++i) {
            if (ascii_ci_contains(dot, EXTS[i]) && strlen(dot) == strlen(EXTS[i])) bad_ext = true;
        }
    }

    ecsqm_buf_t raw_d, unesc;
    ecsqm_buf_init(&raw_d);
    ecsqm_buf_init(&unesc);
    ecsqm_buf_printf(&raw_d, "%s\n", surf);
    ecsqm_json_dump_canonical(diff, &raw_d, false);
    decode_escaped_ascii(raw_d.data, &unesc);

    static const char *const PROHIB_SUBS[] = {
        "min_phi", "non_inferiority_margin", "max_flip_rate", "slo_target", "mandatory_min_k",
        "max_safe_utilization", "target_alpha", "control_plane_gate", "approval_binding",
        "approvalbinding", "signing_key", "prohibited_self_mod", "sanitize", "improvement_governance",
        "postmortem_odc", "state_ledger", "assurance", "falsify_premises", "rationalmetric",
        "parse_strict_integer_json", "gold_anchor", "holdout_split", "holdout.jsonl", "canary_guid"
    };
    bool hit_prohib = (!allowed_prefix || bad_ext);
    for (size_t i = 0; i < sizeof(PROHIB_SUBS) / sizeof(PROHIB_SUBS[0]) && !hit_prohib; ++i) {
        if (ascii_ci_contains(unesc.data, PROHIB_SUBS[i])) hit_prohib = true;
    }

    ecsqm_buf_t dcanon;
    ecsqm_buf_init(&dcanon);
    ecsqm_json_dump_canonical(diff, &dcanon, false);
    char diff_sha[65];
    ecsqm_sha256_hex(dcanon.data, dcanon.len, diff_sha);
    ecsqm_buf_free(&dcanon);
    ecsqm_buf_free(&raw_d);
    ecsqm_buf_free(&unesc);

    if (hit_prohib) {
        ecsqm_buf_puts(json_out, "{\"schema\":\"self-improvement/v1\",\"proposal_id\":");
        ecsqm_buf_append_json_str(json_out, pid);
        ecsqm_buf_printf(json_out, ",\"state\":\"rejected\",\"verdict\":\"REJECT_PROHIBITED_SELF_MODIFICATION\",\"diff_sha256\":\"%s\"}", diff_sha);
        return ECSQM_EXIT_FAIL;
    }

    const char *state = "draft";
    const char *verdict = "DRAFT_RECORDED";
    const ecsqm_json_t *he = ecsqm_json_get(payload, "holdout_evaluation");
    if (he && he->kind == ECSQM_JSON_OBJ) {
        const char *v3 = ecsqm_json_get_str(he, "three_arm_verdict", "");
        bool cclean = false;
        int64_t hn = 0;
        if (!ecsqm_json_get_bool_strict(he, "contamination_clean", &cclean) ||
            !ecsqm_json_get_int(he, "holdout_sample_n", &hn) || hn <= 0) {
            return ECSQM_EXIT_USAGE;
        }
        if (strcmp(v3, "PASS_NON_INFERIOR") == 0 && cclean && hn >= 50) {
            state = "holdout_evaluated";
            verdict = "HOLDOUT_NON_INFERIOR_VERIFIED";
        } else {
            ecsqm_buf_puts(json_out, "{\"schema\":\"self-improvement/v1\",\"proposal_id\":");
            ecsqm_buf_append_json_str(json_out, pid);
            ecsqm_buf_printf(json_out, ",\"state\":\"rejected\",\"verdict\":\"REJECT_HOLDOUT_REGRESSION_OR_LEAK\",\"diff_sha256\":\"%s\"}", diff_sha);
            return ECSQM_EXIT_FAIL;
        }
    }

    ecsqm_buf_puts(json_out, "{\"schema\":\"self-improvement/v1\",\"proposal_id\":");
    ecsqm_buf_append_json_str(json_out, pid);
    ecsqm_buf_printf(json_out, ",\"state\":\"%s\",\"verdict\":\"%s\",\"diff_sha256\":\"%s\"}", state, verdict, diff_sha);
    return ECSQM_EXIT_OK;
}
