/*
 * SPDX-License-Identifier: LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 R_N_A (Original developer: RNA4219)
 *
 * Stage 4 (C11 Native + P1-1 O(|V|+|J|) Dowling-Gallier Horn-Worklist Optimization):
 *   - 3-Valued Well-Founded Semantics JTMS/ATMS Living Assurance Graph (Heap-allocated IDs, full nogood enforcement)
 *   - QEG `gate-input.json` Import & Fail-Closed Round-Trip Evaluation
 *   - SHA-256 Cryptographically Verified Hash-Chained Premise Revocation Journal
 *   - Non-Majority Multi-Agent Deliverable Synthesizer (SHA-256 dedup, deterministic tie-break, zero vacuous GO)
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "ecsqm.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef enum { AN_PREMISE = 0, AN_EVIDENCE = 1, AN_CLAIM = 2 } an_kind_t;

typedef struct {
    char     *id;
    char     *label;
    an_kind_t kind;
    char      premise_status[24]; /* "valid" | "falsified" | "unverified" */
    char      exec_mode[24];      /* "real" | "mock" | "simulated" */
    bool      ev_passed;
    char      criticality[24];    /* "critical" | "standard" */
    int64_t   entrenchment;
} ag_node_t;

typedef struct {
    int    consequent;
    int   *in_list;
    size_t in_cnt;
    int   *out_list;
    size_t out_cnt;
} ag_rule_t;

typedef struct {
    int   *nodes;
    size_t cnt;
} ag_nogood_t;

typedef struct {
    ag_node_t   *nodes;
    size_t       node_cnt;
    size_t       node_cap;
    ag_rule_t   *rules;
    size_t       rule_cnt;
    size_t       rule_cap;
    ag_nogood_t *nogoods;
    size_t       ng_cnt;
} ag_graph_t;

static char *ag_strdup(const char *s) {
    if (!s) s = "";
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1);
    if (!p) return NULL;
    memcpy(p, s, n + 1);
    return p;
}

static bool ag_ci_eq(const char *a, const char *b) {
    if (!a || !b) return false;
    while (*a && *b) {
        unsigned char ca = (unsigned char)*a++;
        unsigned char cb = (unsigned char)*b++;
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb + ('a' - 'A'));
        if (ca != cb) return false;
    }
    return *a == '\0' && *b == '\0';
}

static bool norm_premise_status(const char *s, char out[24]) {
    if (!s) return false;
    if (ag_ci_eq(s, "valid")) { snprintf(out, 24, "valid"); return true; }
    if (ag_ci_eq(s, "falsified")) { snprintf(out, 24, "falsified"); return true; }
    if (ag_ci_eq(s, "unverified")) { snprintf(out, 24, "unverified"); return true; }
    return false;
}

static bool norm_exec_mode(const char *s, char out[24]) {
    if (!s) return false;
    if (ag_ci_eq(s, "real")) { snprintf(out, 24, "real"); return true; }
    if (ag_ci_eq(s, "mock")) { snprintf(out, 24, "mock"); return true; }
    if (ag_ci_eq(s, "simulated")) { snprintf(out, 24, "simulated"); return true; }
    return false;
}

static bool norm_criticality(const char *s, bool qeg_relaxed, char out[24]) {
    if (!s) return false;
    if (ag_ci_eq(s, "critical") || (qeg_relaxed && (ag_ci_eq(s, "high") || ag_ci_eq(s, "p0")))) {
        snprintf(out, 24, "critical");
        return true;
    }
    if (ag_ci_eq(s, "standard") || (qeg_relaxed && (ag_ci_eq(s, "medium") || ag_ci_eq(s, "low") || ag_ci_eq(s, "p1") || ag_ci_eq(s, "p2")))) {
        snprintf(out, 24, "standard");
        return true;
    }
    return false;
}

static void ag_free(ag_graph_t *g) {
    if (!g) return;
    for (size_t i = 0; i < g->node_cnt; ++i) {
        free(g->nodes[i].id);
        free(g->nodes[i].label);
    }
    for (size_t i = 0; i < g->rule_cnt; ++i) {
        free(g->rules[i].in_list);
        free(g->rules[i].out_list);
    }
    for (size_t i = 0; i < g->ng_cnt; ++i) free(g->nogoods[i].nodes);
    free(g->nodes);
    free(g->rules);
    free(g->nogoods);
    memset(g, 0, sizeof(*g));
}

static int ag_find_node(const ag_graph_t *g, const char *id) {
    if (!g || !id || !*id) return -1;
    for (size_t i = 0; i < g->node_cnt; ++i) {
        if (g->nodes[i].id && strcmp(g->nodes[i].id, id) == 0) return (int)i;
    }
    return -1;
}

static int ag_add_node_owned(
    ag_graph_t *g,
    const char *id,
    const char *label,
    an_kind_t kind,
    const char *pstatus,
    const char *emode,
    bool ev_passed,
    const char *crit,
    int64_t entrenchment,
    bool reject_duplicate
) {
    if (!id || !*id) return -1;
    int ex = ag_find_node(g, id);
    if (ex >= 0) return reject_duplicate ? -1 : ex;
    if (g->node_cnt >= (size_t)INT_MAX - 1) return -1;
    if (g->node_cnt == g->node_cap) {
        size_t nc = g->node_cap ? g->node_cap * 2 : 32;
        if (nc < g->node_cap || nc > SIZE_MAX / sizeof(ag_node_t)) return -1;
        ag_node_t *nn = (ag_node_t *)realloc(g->nodes, nc * sizeof(ag_node_t));
        if (!nn) return -1;
        g->nodes = nn;
        g->node_cap = nc;
    }
    char *dup_id = ag_strdup(id);
    char *dup_lbl = ag_strdup((label && *label) ? label : id);
    if (!dup_id || !dup_lbl) {
        free(dup_id);
        free(dup_lbl);
        return -1;
    }
    ag_node_t *dst = &g->nodes[g->node_cnt];
    memset(dst, 0, sizeof(*dst));
    dst->id = dup_id;
    dst->label = dup_lbl;
    dst->kind = kind;
    snprintf(dst->premise_status, sizeof(dst->premise_status), "%s", pstatus ? pstatus : "valid");
    snprintf(dst->exec_mode, sizeof(dst->exec_mode), "%s", emode ? emode : "real");
    dst->ev_passed = ev_passed;
    snprintf(dst->criticality, sizeof(dst->criticality), "%s", crit ? crit : "critical");
    dst->entrenchment = entrenchment;
    return (int)(g->node_cnt++);
}

static bool ag_add_rule(ag_graph_t *g, int cons, const int *in_arr, size_t in_n, const int *out_arr, size_t out_n) {
    if (cons < 0 || (size_t)cons >= g->node_cnt || in_n == 0) return false;
    if (g->nodes[cons].kind != AN_CLAIM) return false;
    if (g->rule_cnt >= (size_t)INT_MAX - 1) return false;
    if (g->rule_cnt == g->rule_cap) {
        size_t nc = g->rule_cap ? g->rule_cap * 2 : 32;
        if (nc < g->rule_cap || nc > SIZE_MAX / sizeof(ag_rule_t)) return false;
        ag_rule_t *nr = (ag_rule_t *)realloc(g->rules, nc * sizeof(ag_rule_t));
        if (!nr) return false;
        g->rules = nr;
        g->rule_cap = nc;
    }
    if (in_n > SIZE_MAX / sizeof(int) || out_n > SIZE_MAX / sizeof(int)) return false;
    int *il = (int *)malloc(in_n * sizeof(int));
    int *ol = out_n ? (int *)malloc(out_n * sizeof(int)) : NULL;
    if (!il || (out_n && !ol)) {
        free(il);
        free(ol);
        return false;
    }
    memcpy(il, in_arr, in_n * sizeof(int));
    if (out_n) memcpy(ol, out_arr, out_n * sizeof(int));

    ag_rule_t *r = &g->rules[g->rule_cnt++];
    r->consequent = cons;
    r->in_cnt = in_n;
    r->in_list = il;
    r->out_cnt = out_n;
    r->out_list = ol;
    return true;
}

static bool ag_load_from_json(ag_graph_t *g, const ecsqm_json_t *payload) {
    memset(g, 0, sizeof(*g));
    if (!payload || payload->kind != ECSQM_JSON_OBJ) return false;

    const ecsqm_json_t *qgraph = ecsqm_json_get(payload, "graph");
    if (qgraph) {
        if (qgraph->kind != ECSQM_JSON_OBJ) return false;
        const ecsqm_json_t *qnodes = ecsqm_json_get(qgraph, "nodes");
        if (!qnodes || qnodes->kind != ECSQM_JSON_ARR) return false;

        /* QEG gate-input.json import */
        const ecsqm_json_t *meta = ecsqm_json_get(payload, "metadata");
        if (meta && meta->kind != ECSQM_JSON_OBJ) return false;
        const ecsqm_json_t *arts = meta ? ecsqm_json_get(meta, "inputArtifacts") : NULL;
        if (arts) {
            if (arts->kind != ECSQM_JSON_ARR) return false;
            for (size_t i = 0; i < arts->u.arr.count; ++i) {
                const ecsqm_json_t *a = arts->u.arr.items[i];
                if (!a || a->kind != ECSQM_JSON_OBJ) return false;
                const char *id = ecsqm_json_get_str(a, "id", "");
                if (!*id) return false;
                const char *lbl = ecsqm_json_get_str(a, "path", id);
                const char *em = ecsqm_json_get_str(a, "testExecutionMode", "");
                if (!*em) em = ecsqm_json_get_str(a, "executionMode", "real");
                char em_norm[24];
                if (!norm_exec_mode(em, em_norm)) return false;
                bool ev_p = true;
                if (ecsqm_json_get(a, "passed") && !ecsqm_json_get_bool_strict(a, "passed", &ev_p)) return false;
                if (ag_add_node_owned(g, id, lbl, AN_EVIDENCE, "valid", em_norm, ev_p, "standard", 1, true) < 0) return false;
            }
        }

        for (size_t i = 0; i < qnodes->u.arr.count; ++i) {
            const ecsqm_json_t *qn = qnodes->u.arr.items[i];
            if (!qn || qn->kind != ECSQM_JSON_OBJ) return false;
            const char *id = ecsqm_json_get_str(qn, "id", "");
            const char *qk = ecsqm_json_get_str(qn, "kind", "requirement");
            if (!*id) return false;
            if (strcmp(qk, "premise") == 0 || strcmp(qk, "assumption") == 0) {
                char pst_norm[24];
                if (!norm_premise_status(ecsqm_json_get_str(qn, "status", "valid"), pst_norm)) return false;
                if (ag_add_node_owned(g, id, ecsqm_json_get_str(qn, "label", id), AN_PREMISE, pst_norm, "real", true, "standard", 1, true) < 0) return false;
                continue;
            }
            char crit_norm[24];
            if (!norm_criticality(ecsqm_json_get_str(qn, "severity", "critical"), true, crit_norm)) return false;
            int c_idx = ag_add_node_owned(g, id, ecsqm_json_get_str(qn, "label", id), AN_CLAIM, "valid", "real", true, crit_norm, 1, true);
            if (c_idx < 0) return false;

            const ecsqm_json_t *sa = ecsqm_json_get(qn, "sourceArtifactIds");
            if (sa && sa->kind != ECSQM_JSON_ARR) return false;
            const ecsqm_json_t *tr = ecsqm_json_get(qn, "traceability");
            if (tr && tr->kind != ECSQM_JSON_OBJ) return false;
            const ecsqm_json_t *asms = tr ? ecsqm_json_get(tr, "assumptions") : NULL;
            if (asms && asms->kind != ECSQM_JSON_ARR) return false;

            size_t sa_cnt = sa ? sa->u.arr.count : 0;
            size_t as_cnt = asms ? asms->u.arr.count : 0;
            if (sa_cnt > SIZE_MAX - as_cnt || (sa_cnt + as_cnt) > SIZE_MAX / sizeof(int)) return false;
            size_t sup_cap = sa_cnt + as_cnt;
            int *sups = sup_cap ? (int *)malloc(sup_cap * sizeof(int)) : NULL;
            if (sup_cap && !sups) return false;

            size_t sup_n = 0, ev_sup_n = 0;
            bool q_claimed = false;
            if (ecsqm_json_get(qn, "claimed") && !ecsqm_json_get_bool_strict(qn, "claimed", &q_claimed)) {
                free(sups);
                return false;
            }
            for (size_t j = 0; j < sa_cnt; ++j) {
                if (sa->u.arr.items[j]->kind != ECSQM_JSON_STR || sa->u.arr.items[j]->u.s.len == 0) {
                    free(sups);
                    return false;
                }
                const char *aid = sa->u.arr.items[j]->u.s.ptr;
                int a_idx = ag_find_node(g, aid);
                if (a_idx < 0) {
                    a_idx = ag_add_node_owned(g, aid, aid, AN_EVIDENCE, "valid", "real", q_claimed, "standard", 1, false);
                    if (a_idx < 0) { free(sups); return false; }
                } else if (g->nodes[a_idx].kind != AN_EVIDENCE) {
                    free(sups);
                    return false;
                }
                sups[sup_n++] = a_idx;
                ev_sup_n++;
            }
            for (size_t j = 0; j < as_cnt; ++j) {
                const ecsqm_json_t *am = asms->u.arr.items[j];
                const char *pid = NULL;
                const char *pst = "valid";
                if (am && am->kind == ECSQM_JSON_OBJ) {
                    pid = ecsqm_json_get_str(am, "id", "");
                    pst = ecsqm_json_get_str(am, "status", "valid");
                } else if (am && am->kind == ECSQM_JSON_STR) {
                    pid = am->u.s.ptr;
                } else {
                    free(sups);
                    return false;
                }
                char pst_norm[24];
                if (!pid || !*pid || !norm_premise_status(pst, pst_norm)) {
                    free(sups);
                    return false;
                }
                int p_idx = ag_find_node(g, pid);
                if (p_idx < 0) {
                    p_idx = ag_add_node_owned(g, pid, pid, AN_PREMISE, pst_norm, "real", true, "standard", 1, false);
                    if (p_idx < 0) { free(sups); return false; }
                } else if (g->nodes[p_idx].kind != AN_PREMISE) {
                    free(sups);
                    return false;
                }
                sups[sup_n++] = p_idx;
            }
            /* Only add rule if claim is explicitly claimed AND backed by >=1 evidence artifact */
            if (q_claimed && ev_sup_n > 0 && sup_n > 0) {
                if (!ag_add_rule(g, c_idx, sups, sup_n, NULL, 0)) {
                    free(sups);
                    return false;
                }
            }
            free(sups);
        }
        return true;
    }

    /* Native E-CSQM assurance graph dict */
    const ecsqm_json_t *nodes = ecsqm_json_get(payload, "nodes");
    if (!nodes || nodes->kind != ECSQM_JSON_ARR || nodes->u.arr.count == 0) return false;
    for (size_t i = 0; i < nodes->u.arr.count; ++i) {
        const ecsqm_json_t *rn = nodes->u.arr.items[i];
        if (!rn || rn->kind != ECSQM_JSON_OBJ) return false;
        const char *id = ecsqm_json_get_str(rn, "id", "");
        if (!*id) return false;
        const char *lbl = ecsqm_json_get_str(rn, "label", id);
        const char *k = ecsqm_json_get_str(rn, "kind", "claim");
        an_kind_t kind;
        if (strcmp(k, "premise") == 0) kind = AN_PREMISE;
        else if (strcmp(k, "evidence") == 0) kind = AN_EVIDENCE;
        else if (strcmp(k, "claim") == 0) kind = AN_CLAIM;
        else return false;

        char pst_norm[24], em_norm[24], crit_norm[24];
        if (!norm_premise_status(ecsqm_json_get_str(rn, "status", "valid"), pst_norm)) return false;
        if (!norm_exec_mode(ecsqm_json_get_str(rn, "execution_mode", "real"), em_norm)) return false;
        if (!norm_criticality(ecsqm_json_get_str(rn, "criticality", "critical"), false, crit_norm)) return false;

        bool ev_p = true;
        if (ecsqm_json_get(rn, "passed") && !ecsqm_json_get_bool_strict(rn, "passed", &ev_p)) return false;
        int64_t ent = 1;
        if (ecsqm_json_get(rn, "entrenchment")) {
            if (!ecsqm_json_get_int(rn, "entrenchment", &ent) || ent < 0) return false;
        }
        if (ag_add_node_owned(g, id, lbl, kind, pst_norm, em_norm, ev_p, crit_norm, ent, true) < 0) return false;
    }

    const ecsqm_json_t *justs = ecsqm_json_get(payload, "justifications");
    if (justs) {
        if (justs->kind != ECSQM_JSON_ARR) return false;
        for (size_t i = 0; i < justs->u.arr.count; ++i) {
            const ecsqm_json_t *rj = justs->u.arr.items[i];
            if (!rj || rj->kind != ECSQM_JSON_OBJ) return false;
            int c_idx = ag_find_node(g, ecsqm_json_get_str(rj, "consequent", ""));
            if (c_idx < 0 || g->nodes[c_idx].kind != AN_CLAIM) return false;

            const ecsqm_json_t *il = ecsqm_json_get(rj, "in_list");
            const ecsqm_json_t *ol = ecsqm_json_get(rj, "out_list");
            if (!il || il->kind != ECSQM_JSON_ARR || il->u.arr.count == 0) return false;
            if (ol && ol->kind != ECSQM_JSON_ARR) return false;

            size_t in_cap = il->u.arr.count;
            size_t out_cap = ol ? ol->u.arr.count : 0;
            if (in_cap > SIZE_MAX / sizeof(int) || out_cap > SIZE_MAX / sizeof(int)) return false;
            int *in_a = (int *)malloc(in_cap * sizeof(int));
            int *out_a = out_cap ? (int *)malloc(out_cap * sizeof(int)) : NULL;
            if (!in_a || (out_cap && !out_a)) {
                free(in_a); free(out_a);
                return false;
            }
            for (size_t j = 0; j < in_cap; ++j) {
                if (il->u.arr.items[j]->kind != ECSQM_JSON_STR) { free(in_a); free(out_a); return false; }
                int idx = ag_find_node(g, il->u.arr.items[j]->u.s.ptr);
                if (idx < 0) { free(in_a); free(out_a); return false; }
                in_a[j] = idx;
            }
            for (size_t j = 0; j < out_cap; ++j) {
                if (ol->u.arr.items[j]->kind != ECSQM_JSON_STR) { free(in_a); free(out_a); return false; }
                int idx = ag_find_node(g, ol->u.arr.items[j]->u.s.ptr);
                if (idx < 0) { free(in_a); free(out_a); return false; }
                out_a[j] = idx;
            }
            bool ok = ag_add_rule(g, c_idx, in_a, in_cap, out_a, out_cap);
            free(in_a);
            free(out_a);
            if (!ok) return false;
        }
    }

    const ecsqm_json_t *ngs = ecsqm_json_get(payload, "nogoods");
    if (ngs) {
        if (ngs->kind != ECSQM_JSON_ARR) return false;
        if (ngs->u.arr.count > 0) {
            if (ngs->u.arr.count > SIZE_MAX / sizeof(ag_nogood_t)) return false;
            g->nogoods = (ag_nogood_t *)calloc(ngs->u.arr.count, sizeof(ag_nogood_t));
            if (!g->nogoods) return false;
            for (size_t i = 0; i < ngs->u.arr.count; ++i) {
                const ecsqm_json_t *ng = ngs->u.arr.items[i];
                if (!ng || ng->kind != ECSQM_JSON_ARR || ng->u.arr.count == 0) return false;
                if (ng->u.arr.count > SIZE_MAX / sizeof(int)) return false;
                int *arr = (int *)malloc(ng->u.arr.count * sizeof(int));
                if (!arr) return false;
                for (size_t j = 0; j < ng->u.arr.count; ++j) {
                    if (ng->u.arr.items[j]->kind != ECSQM_JSON_STR) { free(arr); return false; }
                    int idx = ag_find_node(g, ng->u.arr.items[j]->u.s.ptr);
                    if (idx < 0) { free(arr); return false; }
                    arr[j] = idx;
                }
                g->nogoods[g->ng_cnt].nodes = arr;
                g->nogoods[g->ng_cnt].cnt = ng->u.arr.count;
                g->ng_cnt++;
            }
        }
    }
    return true;
}

/* P1-1: O(|V|+|J|) Linear-Time Dowling-Gallier Horn Worklist Monotonic Closure (OOM-safe) */
static bool ag_horn_worklist_closure(
    const ag_graph_t *g,
    const bool *base_in,
    const bool *assumed_out,
    const bool *forced_out,
    int **adj_rules,
    const size_t *adj_cnt,
    bool *derived_out
) {
    size_t V = g->node_cnt, J = g->rule_cnt;
    if (V == 0) return true;
    for (size_t v = 0; v < V; ++v) {
        derived_out[v] = base_in[v] && !(forced_out && forced_out[v]);
    }

    int *queue = (int *)malloc(V * sizeof(int));
    size_t *rem = (size_t *)malloc((J ? J : 1) * sizeof(size_t));
    bool *rule_enabled = (bool *)calloc(J ? J : 1, sizeof(bool));
    if (!queue || !rem || !rule_enabled) {
        free(queue);
        free(rem);
        free(rule_enabled);
        return false;
    }

    size_t qh = 0, qt = 0;
    for (size_t v = 0; v < V; ++v) {
        if (derived_out[v]) queue[qt++] = (int)v;
    }

    for (size_t r = 0; r < J; ++r) {
        bool neg_ok = true;
        for (size_t k = 0; k < g->rules[r].out_cnt; ++k) {
            if (!assumed_out[g->rules[r].out_list[k]]) { neg_ok = false; break; }
        }
        if (!neg_ok) continue;
        rule_enabled[r] = true;
        rem[r] = g->rules[r].in_cnt;
        if (rem[r] == 0) {
            int c = g->rules[r].consequent;
            if (!(forced_out && forced_out[c]) && !derived_out[c]) {
                derived_out[c] = true;
                queue[qt++] = c;
            }
        }
    }

    while (qh < qt) {
        int u = queue[qh++];
        for (size_t i = 0; i < adj_cnt[u]; ++i) {
            int r = adj_rules[u][i];
            if (!rule_enabled[r] || rem[r] == 0) continue;
            rem[r]--;
            if (rem[r] == 0) {
                int c = g->rules[r].consequent;
                if (!(forced_out && forced_out[c]) && !derived_out[c]) {
                    derived_out[c] = true;
                    queue[qt++] = c;
                }
            }
        }
    }

    free(queue);
    free(rem);
    free(rule_enabled);
    return true;
}

typedef struct {
    char   verdict[24];
    bool  *is_in;
    bool  *is_out;
    size_t total_claims;
    size_t in_claims;
    size_t crit_unjust;
    size_t noncrit_unjust;
    size_t undecided_cnt;
    size_t mock_cnt;
    bool   nogood_violated;
} ag_eval_t;

static void ag_eval_free(ag_eval_t *ev) {
    if (!ev) return;
    free(ev->is_in);
    free(ev->is_out);
    memset(ev, 0, sizeof(*ev));
}

static bool ag_evaluate_wfs(const ag_graph_t *g, ag_eval_t *ev) {
    memset(ev, 0, sizeof(*ev));
    size_t V = g->node_cnt, J = g->rule_cnt;
    ev->is_in  = (bool *)calloc(V ? V : 1, sizeof(bool));
    ev->is_out = (bool *)calloc(V ? V : 1, sizeof(bool));
    if (!ev->is_in || !ev->is_out) {
        ag_eval_free(ev);
        return false;
    }
    if (V == 0) {
        snprintf(ev->verdict, sizeof(ev->verdict), "no_go");
        return true;
    }

    bool *tainted_ng = (bool *)calloc(V, sizeof(bool));
    bool *base_in    = (bool *)calloc(V, sizeof(bool));
    if (!tainted_ng || !base_in) {
        free(tainted_ng);
        free(base_in);
        ag_eval_free(ev);
        return false;
    }

    /* Stratified entrenchment contraction over pure-premise nogoods:
     * iteratively contract the globally lowest-entrenchment premise among currently active premise-nogoods.
     */
    while (true) {
        int64_t global_min_ent = INT64_MAX;
        bool found_active = false;
        for (size_t i = 0; i < g->ng_cnt; ++i) {
            bool all_active_prem = true;
            int64_t ng_min = INT64_MAX;
            for (size_t k = 0; k < g->nogoods[i].cnt; ++k) {
                int u = g->nogoods[i].nodes[k];
                if (g->nodes[u].kind != AN_PREMISE ||
                    strcmp(g->nodes[u].premise_status, "valid") != 0 ||
                    tainted_ng[u]) {
                    all_active_prem = false;
                    break;
                }
                if (g->nodes[u].entrenchment < ng_min) ng_min = g->nodes[u].entrenchment;
            }
            if (all_active_prem) {
                found_active = true;
                ev->nogood_violated = true;
                if (ng_min < global_min_ent) global_min_ent = ng_min;
            }
        }
        if (!found_active) break;
        for (size_t i = 0; i < g->ng_cnt; ++i) {
            bool all_active_prem = true;
            int64_t ng_min = INT64_MAX;
            for (size_t k = 0; k < g->nogoods[i].cnt; ++k) {
                int u = g->nogoods[i].nodes[k];
                if (g->nodes[u].kind != AN_PREMISE ||
                    strcmp(g->nodes[u].premise_status, "valid") != 0 ||
                    tainted_ng[u]) {
                    all_active_prem = false;
                    break;
                }
                if (g->nodes[u].entrenchment < ng_min) ng_min = g->nodes[u].entrenchment;
            }
            if (all_active_prem && ng_min == global_min_ent) {
                for (size_t k = 0; k < g->nogoods[i].cnt; ++k) {
                    int u = g->nogoods[i].nodes[k];
                    if (g->nodes[u].entrenchment == global_min_ent) tainted_ng[u] = true;
                }
            }
        }
    }

    for (size_t u = 0; u < V; ++u) {
        if (g->nodes[u].kind == AN_PREMISE) {
            if (strcmp(g->nodes[u].premise_status, "valid") == 0 && !tainted_ng[u]) base_in[u] = true;
        } else if (g->nodes[u].kind == AN_EVIDENCE) {
            if (strcmp(g->nodes[u].exec_mode, "real") != 0) ev->mock_cnt++;
            else if (g->nodes[u].ev_passed) base_in[u] = true;
        }
    }
    free(tainted_ng);

    /* Build antecedent -> rule adjacency once for O(|V|+|J|) passes */
    size_t *adj_cnt = (size_t *)calloc(V, sizeof(size_t));
    int **adj_rules = (int **)calloc(V, sizeof(int *));
    size_t *cur_pos = (size_t *)calloc(V, sizeof(size_t));
    if (!adj_cnt || !adj_rules || !cur_pos) {
        free(adj_cnt); free(adj_rules); free(cur_pos); free(base_in);
        ag_eval_free(ev);
        return false;
    }
    for (size_t r = 0; r < J; ++r) {
        for (size_t k = 0; k < g->rules[r].in_cnt; ++k) adj_cnt[g->rules[r].in_list[k]]++;
    }
    for (size_t u = 0; u < V; ++u) {
        if (adj_cnt[u] > 0) {
            adj_rules[u] = (int *)malloc(adj_cnt[u] * sizeof(int));
            if (!adj_rules[u]) {
                for (size_t z = 0; z < u; ++z) free(adj_rules[z]);
                free(adj_rules); free(adj_cnt); free(cur_pos); free(base_in);
                ag_eval_free(ev);
                return false;
            }
        }
    }
    for (size_t r = 0; r < J; ++r) {
        for (size_t k = 0; k < g->rules[r].in_cnt; ++k) {
            int u = g->rules[r].in_list[k];
            adj_rules[u][cur_pos[u]++] = (int)r;
        }
    }
    free(cur_pos);

    bool *opt_out    = (bool *)malloc(V * sizeof(bool));
    bool *poss_in    = (bool *)malloc(V * sizeof(bool));
    bool *new_out    = (bool *)malloc(V * sizeof(bool));
    bool *new_in     = (bool *)malloc(V * sizeof(bool));
    bool *forced_out = (bool *)calloc(V, sizeof(bool));
    if (!opt_out || !poss_in || !new_out || !new_in || !forced_out) {
        for (size_t u = 0; u < V; ++u) free(adj_rules[u]);
        free(adj_rules); free(adj_cnt); free(base_in);
        free(opt_out); free(poss_in); free(new_out); free(new_in); free(forced_out);
        ag_eval_free(ev);
        return false;
    }

    /* Alternating WFS fixpoint coupled with transitive ATMS nogood contraction across ALL node kinds
     * (premises, evidence, and derived claims), ensuring downstream claims dependent on violated nogoods
     * deterministically collapse to OUT!
     */
    bool closure_ok = true;
    for (;;) {
        memset(ev->is_in, 0, V * sizeof(bool));
        memset(ev->is_out, 0, V * sizeof(bool));
        while (true) {
            for (size_t u = 0; u < V; ++u) opt_out[u] = forced_out[u] || !ev->is_in[u];
            if (!ag_horn_worklist_closure(g, base_in, opt_out, forced_out, adj_rules, adj_cnt, poss_in)) { closure_ok = false; break; }
            for (size_t u = 0; u < V; ++u) new_out[u] = forced_out[u] || !poss_in[u];
            if (!ag_horn_worklist_closure(g, base_in, new_out, forced_out, adj_rules, adj_cnt, new_in)) { closure_ok = false; break; }

            if (memcmp(new_in, ev->is_in, V * sizeof(bool)) == 0 &&
                memcmp(new_out, ev->is_out, V * sizeof(bool)) == 0) {
                break;
            }
            memcpy(ev->is_in, new_in, V * sizeof(bool));
            memcpy(ev->is_out, new_out, V * sizeof(bool));
        }
        if (!closure_ok) break;

        bool newly_forced = false;
        for (size_t i = 0; i < g->ng_cnt; ++i) {
            bool all_in = true;
            for (size_t k = 0; k < g->nogoods[i].cnt; ++k) {
                int u = g->nogoods[i].nodes[k];
                if (!ev->is_in[u]) { all_in = false; break; }
            }
            if (all_in) {
                ev->nogood_violated = true;
                for (size_t k = 0; k < g->nogoods[i].cnt; ++k) {
                    int u = g->nogoods[i].nodes[k];
                    if (!forced_out[u]) {
                        forced_out[u] = true;
                        base_in[u] = false;
                        newly_forced = true;
                    }
                }
            }
        }
        if (!newly_forced) break;
    }

    for (size_t u = 0; u < V; ++u) free(adj_rules[u]);
    free(adj_rules); free(adj_cnt); free(base_in);
    free(opt_out); free(poss_in); free(new_out); free(new_in); free(forced_out);
    if (!closure_ok) {
        ag_eval_free(ev);
        return false;
    }

    for (size_t u = 0; u < V; ++u) {
        if (!ev->is_in[u] && !ev->is_out[u]) ev->undecided_cnt++;
        if (g->nodes[u].kind == AN_CLAIM) {
            ev->total_claims++;
            if (ev->is_in[u]) ev->in_claims++;
            else if (strcmp(g->nodes[u].criticality, "critical") == 0) ev->crit_unjust++;
            else ev->noncrit_unjust++;
        }
    }

    if (ev->total_claims == 0 || ev->crit_unjust > 0 || ev->nogood_violated) {
        snprintf(ev->verdict, sizeof(ev->verdict), "no_go");
    } else if (ev->noncrit_unjust > 0 || ev->undecided_cnt > 0) {
        snprintf(ev->verdict, sizeof(ev->verdict), "conditional_go");
    } else {
        snprintf(ev->verdict, sizeof(ev->verdict), "go");
    }
    return true;
}

static bool ag_emit_eval_json(const ag_graph_t *g, const ag_eval_t *ev, ecsqm_buf_t *out) {
    if (!ecsqm_buf_printf(out,
        "{\"gate_verdict\":\"%s\",\"total_claims\":%zu,\"justified_claim_count\":%zu,"
        "\"unjustified_critical_count\":%zu,\"undecided_cycle_count\":%zu,\"excluded_mock_count\":%zu,"
        "\"nogood_violated\":%s,\"justified_claims_in\":[",
        ev->verdict, ev->total_claims, ev->in_claims, ev->crit_unjust, ev->undecided_cnt, ev->mock_cnt,
        ev->nogood_violated ? "true" : "false")) return false;
    bool first = true;
    for (size_t u = 0; u < g->node_cnt; ++u) {
        if (g->nodes[u].kind == AN_CLAIM && ev->is_in[u]) {
            if (!first && !ecsqm_buf_puts(out, ",")) return false;
            if (!ecsqm_buf_append_json_str(out, g->nodes[u].id)) return false;
            first = false;
        }
    }
    if (!ecsqm_buf_puts(out, "],\"claims\":{")) return false;
    first = true;
    for (size_t u = 0; u < g->node_cnt; ++u) {
        if (g->nodes[u].kind != AN_CLAIM) continue;
        if (!first && !ecsqm_buf_puts(out, ",")) return false;
        first = false;
        const char *st = ev->is_in[u] ? "IN" : (ev->is_out[u] ? "OUT" : "UNDECIDED");
        if (!ecsqm_buf_append_json_str(out, g->nodes[u].id)) return false;
        if (!ecsqm_buf_printf(out, ":{\"status\":\"%s\",\"criticality\":", st)) return false;
        if (!ecsqm_buf_append_json_str(out, g->nodes[u].criticality)) return false;
        if (!ecsqm_buf_puts(out, "}")) return false;
    }
    return ecsqm_buf_puts(out, "}}");
}

static bool verify_existing_revocation_journal(const char *journal_path, char out_prev_sha[65]) {
    memset(out_prev_sha, '0', 64);
    out_prev_sha[64] = '\0';
    if (!journal_path || !*journal_path) return true;

    errno = 0;
    FILE *probe = fopen(journal_path, "rb");
    if (!probe) {
        return (errno == ENOENT);
    }
    fclose(probe);

    size_t jlen = 0;
    char *jraw = ecsqm_read_file_utf8(journal_path, &jlen);
    if (!jraw) return false;

    const char *p = jraw;
    const char *end = jraw + jlen;
    char perr[128];
    while (p < end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        size_t l = nl ? (size_t)(nl - p) : (size_t)(end - p);
        if (l > 0 && p[l - 1] == '\r') l--;
        size_t ws = 0;
        while (ws < l && isspace((unsigned char)p[ws])) ws++;
        if (ws < l) {
            ecsqm_json_t *jrow = ecsqm_json_parse(p + ws, l - ws, false, perr, sizeof(perr));
            if (!jrow || jrow->kind != ECSQM_JSON_OBJ) {
                ecsqm_json_free(jrow);
                free(jraw);
                return false;
            }
            const char *esha = ecsqm_json_get_str(jrow, "entry_sha256", "");
            const ecsqm_json_t *core = ecsqm_json_get(jrow, "core");
            if (strlen(esha) != 64 || !core || core->kind != ECSQM_JSON_OBJ) {
                ecsqm_json_free(jrow);
                free(jraw);
                return false;
            }
            const char *row_prev = ecsqm_json_get_str(core, "prev_entry_sha256", "");
            if (strcmp(row_prev, out_prev_sha) != 0) {
                ecsqm_json_free(jrow);
                free(jraw);
                return false;
            }
            ecsqm_buf_t cbuf;
            ecsqm_buf_init(&cbuf);
            bool cok = ecsqm_json_dump_canonical(core, &cbuf, false);
            char calc_sha[65] = "";
            if (cok) ecsqm_sha256_hex(cbuf.data ? cbuf.data : "", cbuf.len, calc_sha);
            ecsqm_buf_free(&cbuf);
            if (!cok || strcmp(calc_sha, esha) != 0) {
                ecsqm_json_free(jrow);
                free(jraw);
                return false;
            }
            memcpy(out_prev_sha, esha, 64);
            out_prev_sha[64] = '\0';
            ecsqm_json_free(jrow);
        }
        if (!nl) break;
        p = nl + 1;
    }
    free(jraw);
    return true;
}

int ecsqm_cmd_assurance_case_json(
    const ecsqm_json_t *payload,
    bool is_revoke,
    const char **falsify_ids,
    size_t falsify_count,
    const char *incident_ref,
    const char *journal_path,
    ecsqm_buf_t *json_out,
    char *err_buf,
    size_t err_cap
) {
    if (!payload || !json_out) {
        if (err_buf) snprintf(err_buf, err_cap, "NULL payload or json_out");
        return ECSQM_EXIT_USAGE;
    }
    ag_graph_t g;
    if (!ag_load_from_json(&g, payload)) {
        if (err_buf) snprintf(err_buf, err_cap, "Malformed assurance graph or QEG gate-input JSON");
        ag_free(&g);
        return ECSQM_EXIT_USAGE;
    }

    ag_eval_t ev_before;
    if (!ag_evaluate_wfs(&g, &ev_before)) {
        if (err_buf) snprintf(err_buf, err_cap, "Out of memory evaluating WFS assurance graph");
        ag_free(&g);
        return ECSQM_EXIT_FAIL;
    }

    if (!is_revoke) {
        ecsqm_buf_t tmp;
        ecsqm_buf_init(&tmp);
        if (!ag_emit_eval_json(&g, &ev_before, &tmp) || !ecsqm_buf_append(json_out, tmp.data, tmp.len)) {
            ecsqm_buf_free(&tmp);
            ag_eval_free(&ev_before);
            ag_free(&g);
            return ECSQM_EXIT_FAIL;
        }
        ecsqm_buf_free(&tmp);
        int rc = strcmp(ev_before.verdict, "go") == 0 ? ECSQM_EXIT_OK
               : (strcmp(ev_before.verdict, "conditional_go") == 0 ? ECSQM_EXIT_HOLD : ECSQM_EXIT_FAIL);
        ag_eval_free(&ev_before);
        ag_free(&g);
        return rc;
    }

    if (falsify_count == 0 || !falsify_ids) {
        if (err_buf) snprintf(err_buf, err_cap, "assurance-case revoke requires at least one --falsify <premise_id>");
        ag_eval_free(&ev_before);
        ag_free(&g);
        return ECSQM_EXIT_USAGE;
    }
    for (size_t i = 0; i < falsify_count; ++i) {
        if (!falsify_ids[i] || !*falsify_ids[i]) {
            if (err_buf) snprintf(err_buf, err_cap, "Empty premise_id in --falsify");
            ag_eval_free(&ev_before);
            ag_free(&g);
            return ECSQM_EXIT_USAGE;
        }
    }

    bool *seen_prem = (bool *)calloc(g.node_cnt ? g.node_cnt : 1, sizeof(bool));
    if (!seen_prem) {
        ag_eval_free(&ev_before);
        ag_free(&g);
        return ECSQM_EXIT_FAIL;
    }

    if (incident_ref && !ecsqm_utf8_validate(incident_ref, strlen(incident_ref), true)) {
        if (err_buf) snprintf(err_buf, err_cap, "incident_ref must be valid NUL-free UTF-8");
        free(seen_prem);
        ag_eval_free(&ev_before);
        ag_free(&g);
        return ECSQM_EXIT_USAGE;
    }

    ecsqm_buf_t fals_arr;
    ecsqm_buf_init(&fals_arr);
    bool fals_ok = ecsqm_buf_puts(&fals_arr, "[");
    size_t unknown_cnt = 0, applied_cnt = 0;
    for (size_t i = 0; i < falsify_count && fals_ok; ++i) {
        int idx = ag_find_node(&g, falsify_ids[i]);
        if (idx < 0 || g.nodes[idx].kind != AN_PREMISE) {
            unknown_cnt++;
        } else if (!seen_prem[idx]) {
            seen_prem[idx] = true;
            snprintf(g.nodes[idx].premise_status, sizeof(g.nodes[idx].premise_status), "falsified");
            if (applied_cnt > 0 && !ecsqm_buf_puts(&fals_arr, ",")) { fals_ok = false; break; }
            if (!ecsqm_buf_append_json_str(&fals_arr, g.nodes[idx].id)) { fals_ok = false; break; }
            applied_cnt++;
        }
    }
    if (fals_ok) fals_ok = ecsqm_buf_puts(&fals_arr, "]");
    free(seen_prem);
    if (!fals_ok) {
        ecsqm_buf_free(&fals_arr);
        ag_eval_free(&ev_before);
        ag_free(&g);
        return ECSQM_EXIT_FAIL;
    }

    ag_eval_t ev_after;
    if (!ag_evaluate_wfs(&g, &ev_after)) {
        ecsqm_buf_free(&fals_arr);
        ag_eval_free(&ev_before);
        ag_free(&g);
        return ECSQM_EXIT_FAIL;
    }

    ecsqm_buf_t rev_arr;
    ecsqm_buf_init(&rev_arr);
    bool rev_ok = ecsqm_buf_puts(&rev_arr, "[");
    size_t rev_cnt = 0;
    for (size_t u = 0; u < g.node_cnt && rev_ok; ++u) {
        if (g.nodes[u].kind == AN_CLAIM && ev_before.is_in[u] && !ev_after.is_in[u]) {
            if (rev_cnt > 0 && !ecsqm_buf_puts(&rev_arr, ",")) { rev_ok = false; break; }
            if (!ecsqm_buf_append_json_str(&rev_arr, g.nodes[u].id)) { rev_ok = false; break; }
            rev_cnt++;
        }
    }
    if (rev_ok) rev_ok = ecsqm_buf_puts(&rev_arr, "]");
    if (!rev_ok) {
        ecsqm_buf_free(&fals_arr);
        ecsqm_buf_free(&rev_arr);
        ag_eval_free(&ev_before);
        ag_eval_free(&ev_after);
        ag_free(&g);
        return ECSQM_EXIT_FAIL;
    }

    char prev_sha[65];
    memset(prev_sha, '0', 64);
    prev_sha[64] = '\0';
    char entry_sha[65];
    memset(entry_sha, '0', 64);
    entry_sha[64] = '\0';

    ecsqm_file_lock_t jlk;
    memset(&jlk, 0, sizeof(jlk));
    bool has_jlock = false;
    if (unknown_cnt == 0 && journal_path && *journal_path) {
        if (!ecsqm_file_lock_acquire(&jlk, journal_path)) {
            if (err_buf) snprintf(err_buf, err_cap, "Failed acquiring lock for revocation journal '%s'", journal_path);
            ecsqm_buf_free(&fals_arr);
            ecsqm_buf_free(&rev_arr);
            ag_eval_free(&ev_before);
            ag_eval_free(&ev_after);
            ag_free(&g);
            return ECSQM_EXIT_FAIL;
        }
        has_jlock = true;
        if (!verify_existing_revocation_journal(journal_path, prev_sha)) {
            ecsqm_file_lock_release(&jlk);
            if (err_buf) snprintf(err_buf, err_cap, "Existing revocation journal '%s' unreadable or hash-chain corrupted", journal_path);
            ecsqm_buf_free(&fals_arr);
            ecsqm_buf_free(&rev_arr);
            ag_eval_free(&ev_before);
            ag_eval_free(&ev_after);
            ag_free(&g);
            return ECSQM_EXIT_FAIL;
        }
    }

    /* Keys in exact lexicographical ASCII order so canonical dump matches jcore identically */
    ecsqm_buf_t jcore;
    ecsqm_buf_init(&jcore);
    bool jcore_ok = ecsqm_buf_printf(&jcore, "{\"falsified_premises\":%s,\"incident_ref\":", fals_arr.data) &&
                    ecsqm_buf_append_json_str(&jcore, incident_ref ? incident_ref : "") &&
                    ecsqm_buf_printf(&jcore, ",\"new_gate_verdict\":\"%s\",\"prev_entry_sha256\":\"%s\",\"previous_gate_verdict\":\"%s\",\"revoked_claims\":%s}",
                                     ev_after.verdict, prev_sha, ev_before.verdict, rev_arr.data);
    if (!jcore_ok || !jcore.data) {
        if (has_jlock) ecsqm_file_lock_release(&jlk);
        ecsqm_buf_free(&fals_arr);
        ecsqm_buf_free(&rev_arr);
        ecsqm_buf_free(&jcore);
        ag_eval_free(&ev_before);
        ag_eval_free(&ev_after);
        ag_free(&g);
        return ECSQM_EXIT_FAIL;
    }
    ecsqm_sha256_hex(jcore.data, jcore.len, entry_sha);

    /* Never pollute disk journal when unknown premises were rejected */
    if (unknown_cnt == 0 && journal_path && *journal_path) {
        ecsqm_buf_t jline;
        ecsqm_buf_init(&jline);
        bool lok = ecsqm_buf_printf(&jline, "{\"entry_sha256\":\"%s\",\"core\":%s}\n", entry_sha, jcore.data);
        bool wrote = lok && ecsqm_write_file_atomic_or_append(journal_path, jline.data, jline.len, true, true);
        ecsqm_buf_free(&jline);
        if (has_jlock) {
            ecsqm_file_lock_release(&jlk);
            has_jlock = false;
        }
        if (!wrote) {
            if (err_buf) snprintf(err_buf, err_cap, "Failed persisting fsynced revocation journal '%s'", journal_path);
            ecsqm_buf_free(&fals_arr);
            ecsqm_buf_free(&rev_arr);
            ecsqm_buf_free(&jcore);
            ag_eval_free(&ev_before);
            ag_eval_free(&ev_after);
            ag_free(&g);
            return ECSQM_EXIT_FAIL;
        }
    }
    if (has_jlock) ecsqm_file_lock_release(&jlk);

    ecsqm_buf_t tmp;
    ecsqm_buf_init(&tmp);
    bool ok = ecsqm_buf_puts(&tmp, "{\"incident_ref\":") &&
              ecsqm_buf_append_json_str(&tmp, incident_ref ? incident_ref : "") &&
              ecsqm_buf_printf(&tmp,
                  ",\"falsified_count\":%zu,\"unknown_premise_count\":%zu,\"previous_gate_verdict\":\"%s\","
                  "\"new_gate_verdict\":\"%s\",\"revoked_count\":%zu,\"revoked_claims\":%s,"
                  "\"journal_entry_sha256\":\"%s\",\"prev_entry_sha256\":\"%s\",\"post_revocation_state\":",
                  applied_cnt, unknown_cnt, ev_before.verdict, ev_after.verdict, rev_cnt,
                  rev_arr.data ? rev_arr.data : "[]", entry_sha, prev_sha) &&
              ag_emit_eval_json(&g, &ev_after, &tmp) &&
              ecsqm_buf_puts(&tmp, "}") &&
              ecsqm_buf_append(json_out, tmp.data, tmp.len);
    ecsqm_buf_free(&tmp);

    int rc = (!ok || unknown_cnt > 0) ? ECSQM_EXIT_FAIL
           : (strcmp(ev_after.verdict, "go") == 0 ? ECSQM_EXIT_OK
           : (strcmp(ev_after.verdict, "conditional_go") == 0 ? ECSQM_EXIT_HOLD : ECSQM_EXIT_FAIL));

    ecsqm_buf_free(&fals_arr);
    ecsqm_buf_free(&rev_arr);
    ecsqm_buf_free(&jcore);
    ag_eval_free(&ev_before);
    ag_eval_free(&ev_after);
    ag_free(&g);
    return rc;
}

/* ---------------- Non-Majority Multi-Agent Deliverable Synthesizer ---------------- */

typedef struct {
    const char *task_id;
    const char *topic;
    const char *position;
    bool        constraint_ok;
    int64_t     input_rev;
    size_t      real_ev_cnt;
    char        dedup_sha[65];
} syn_cand_t;

static int cmp_syn_cand_desc(const void *a, const void *b) {
    const syn_cand_t *x = (const syn_cand_t *)a, *y = (const syn_cand_t *)b;
    int cx = x->constraint_ok ? 1 : 0, cy = y->constraint_ok ? 1 : 0;
    if (cx != cy) return cy - cx;
    int ex = x->real_ev_cnt > 0 ? 1 : 0, ey = y->real_ev_cnt > 0 ? 1 : 0;
    if (ex != ey) return ey - ex;
    if (x->input_rev != y->input_rev) return (y->input_rev > x->input_rev) ? 1 : -1;
    if (x->real_ev_cnt != y->real_ev_cnt) return (y->real_ev_cnt > x->real_ev_cnt) ? 1 : -1;
    int pc = strcmp(x->position, y->position);
    if (pc != 0) return pc;
    return strcmp(x->task_id, y->task_id);
}

int ecsqm_cmd_synthesize_json(const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap) {
    if (!payload || !json_out) {
        if (err_buf) snprintf(err_buf, err_cap, "NULL payload or json_out");
        return ECSQM_EXIT_USAGE;
    }
    const ecsqm_json_t *dels = ecsqm_json_get(payload, "deliverables");
    const ecsqm_json_t *auth = ecsqm_json_get(payload, "authoritative_revisions");
    if (!dels || dels->kind != ECSQM_JSON_ARR || dels->u.arr.count == 0) {
        if (err_buf) snprintf(err_buf, err_cap, "synthesize requires non-empty 'deliverables' array");
        return ECSQM_EXIT_USAGE;
    }
    int64_t max_auth_rev = 0;
    bool has_auth = false;
    if (auth) {
        if (auth->kind != ECSQM_JSON_OBJ) {
            if (err_buf) snprintf(err_buf, err_cap, "authoritative_revisions must be a JSON object");
            return ECSQM_EXIT_USAGE;
        }
        has_auth = (auth->u.obj.count > 0);
        for (size_t k = 0; k < auth->u.obj.count; ++k) {
            const ecsqm_json_t *av = auth->u.obj.pairs[k].val;
            if (!av || av->kind != ECSQM_JSON_INT || av->u.i < 0) {
                if (err_buf) snprintf(err_buf, err_cap, "authoritative_revisions values must be non-negative integers");
                return ECSQM_EXIT_USAGE;
            }
            if (av->u.i > max_auth_rev) max_auth_rev = av->u.i;
        }
    }

    size_t n = dels->u.arr.count;
    if (n > SIZE_MAX / sizeof(syn_cand_t)) return ECSQM_EXIT_USAGE;
    syn_cand_t *cands = (syn_cand_t *)calloc(n, sizeof(syn_cand_t));
    if (!cands) return ECSQM_EXIT_FAIL;

    size_t cand_n = 0, dup_rm = 0, stale_rm = 0, counter_ev_cnt = 0;

    for (size_t i = 0; i < n; ++i) {
        const ecsqm_json_t *d = dels->u.arr.items[i];
        if (!d || d->kind != ECSQM_JSON_OBJ) {
            free(cands);
            if (err_buf) snprintf(err_buf, err_cap, "deliverables[%zu] must be a JSON object", i);
            return ECSQM_EXIT_USAGE;
        }
        const char *tid = ecsqm_json_get_str(d, "task_id", "");
        if (!*tid) tid = ecsqm_json_get_str(d, "worker_id", "");
        if (!*tid) {
            free(cands);
            if (err_buf) snprintf(err_buf, err_cap, "deliverables[%zu] requires non-empty task_id or worker_id", i);
            return ECSQM_EXIT_USAGE;
        }

        const char *topic = ecsqm_json_get_str(d, "topic", tid);
        const char *pos = ecsqm_json_get_str(d, "position", "");
        if (!*topic || !*pos) {
            free(cands);
            if (err_buf) snprintf(err_buf, err_cap, "deliverables[%zu] requires non-empty topic and position", i);
            return ECSQM_EXIT_USAGE;
        }

        bool c_ok = true;
        if (ecsqm_json_get(d, "constraint_satisfied") && !ecsqm_json_get_bool_strict(d, "constraint_satisfied", &c_ok)) {
            free(cands);
            if (err_buf) snprintf(err_buf, err_cap, "constraint_satisfied must be strict boolean");
            return ECSQM_EXIT_USAGE;
        }

        int64_t in_rev = 0;
        bool has_in_rev = (ecsqm_json_get(d, "input_revision") != NULL);
        if (has_in_rev && (!ecsqm_json_get_int(d, "input_revision", &in_rev) || in_rev < 0)) {
            free(cands);
            if (err_buf) snprintf(err_buf, err_cap, "input_revision must be non-negative integer");
            return ECSQM_EXIT_USAGE;
        }

        const ecsqm_json_t *rv = ecsqm_json_get(d, "read_versions");
        if (rv && rv->kind != ECSQM_JSON_OBJ) {
            free(cands);
            if (err_buf) snprintf(err_buf, err_cap, "read_versions must be a JSON object");
            return ECSQM_EXIT_USAGE;
        }

        bool is_stale = false;
        if (has_auth) {
            if (rv) {
                for (size_t k = 0; k < auth->u.obj.count; ++k) {
                    const char *ak = auth->u.obj.pairs[k].key;
                    int64_t ar = auth->u.obj.pairs[k].val->u.i;
                    int64_t obs = -1;
                    if (!ecsqm_json_get_int(rv, ak, &obs) || obs < ar) {
                        is_stale = true;
                        break;
                    }
                }
            } else if (has_in_rev) {
                if (in_rev < max_auth_rev) is_stale = true;
            } else {
                is_stale = true;
            }
        }
        if (is_stale) { stale_rm++; continue; }

        char em_norm[24];
        if (!norm_exec_mode(ecsqm_json_get_str(d, "execution_mode", "real"), em_norm)) {
            free(cands);
            if (err_buf) snprintf(err_buf, err_cap, "Invalid execution_mode in deliverables[%zu]", i);
            return ECSQM_EXIT_USAGE;
        }

        const ecsqm_json_t *evs = ecsqm_json_get(d, "evidence_refs");
        if (evs) {
            if (evs->kind != ECSQM_JSON_ARR) {
                free(cands);
                if (err_buf) snprintf(err_buf, err_cap, "evidence_refs must be a JSON array");
                return ECSQM_EXIT_USAGE;
            }
            for (size_t e = 0; e < evs->u.arr.count; ++e) {
                if (evs->u.arr.items[e]->kind != ECSQM_JSON_STR || evs->u.arr.items[e]->u.s.len == 0) {
                    free(cands);
                    if (err_buf) snprintf(err_buf, err_cap, "evidence_refs elements must be non-empty strings");
                    return ECSQM_EXIT_USAGE;
                }
            }
        }

        const ecsqm_json_t *ce = ecsqm_json_get(d, "counter_evidence");
        if (ce) {
            if (ce->kind != ECSQM_JSON_ARR) {
                free(cands);
                return ECSQM_EXIT_USAGE;
            }
            counter_ev_cnt += ce->u.arr.count;
        }

        /* Canonical unambiguous SHA-256 deduplication over [topic, position, evidence_refs] */
        ecsqm_buf_t sigb;
        ecsqm_buf_init(&sigb);
        bool sok = ecsqm_buf_puts(&sigb, "[") &&
                   ecsqm_buf_append_json_str(&sigb, topic) &&
                   ecsqm_buf_puts(&sigb, ",") &&
                   ecsqm_buf_append_json_str(&sigb, pos) &&
                   ecsqm_buf_puts(&sigb, ",") &&
                   (evs ? ecsqm_json_dump_canonical(evs, &sigb, false) : ecsqm_buf_puts(&sigb, "[]")) &&
                   ecsqm_buf_puts(&sigb, "]");
        if (!sok) {
            ecsqm_buf_free(&sigb);
            free(cands);
            return ECSQM_EXIT_FAIL;
        }
        syn_cand_t cur;
        memset(&cur, 0, sizeof(cur));
        cur.task_id = tid;
        cur.topic = topic;
        cur.position = pos;
        cur.constraint_ok = c_ok;
        cur.input_rev = in_rev;
        cur.real_ev_cnt = (strcmp(em_norm, "real") == 0 && evs) ? evs->u.arr.count : 0;
        ecsqm_sha256_hex(sigb.data, sigb.len, cur.dedup_sha);
        ecsqm_buf_free(&sigb);

        bool seen = false;
        for (size_t k = 0; k < cand_n; ++k) {
            if (strcmp(cands[k].dedup_sha, cur.dedup_sha) == 0) {
                seen = true;
                dup_rm++;
                /* Retain higher-ranked copy if duplicate has higher revision/constraint status */
                if (cmp_syn_cand_desc(&cur, &cands[k]) < 0) cands[k] = cur;
                break;
            }
        }
        if (!seen) cands[cand_n++] = cur;
    }

    if (cand_n == 0) {
        free(cands);
        if (!ecsqm_buf_printf(json_out,
            "{\"verdict\":\"HOLD_ALL_DELIVERABLES_STALE\",\"resolved_topic_count\":0,\"held_topic_count\":0,"
            "\"duplicates_eliminated\":%zu,\"stale_rejected_count\":%zu,"
            "\"preserved_dissent_count\":%zu,\"resolved_topics\":{}}",
            dup_rm, stale_rm, counter_ev_cnt)) {
            return ECSQM_EXIT_FAIL;
        }
        return ECSQM_EXIT_HOLD;
    }

    bool *used = (bool *)calloc(cand_n, sizeof(bool));
    syn_cand_t *grp = (syn_cand_t *)malloc(cand_n * sizeof(syn_cand_t));
    if (!used || !grp) {
        free(cands); free(used); free(grp);
        return ECSQM_EXIT_FAIL;
    }
    size_t resolved_cnt = 0, held_cnt = 0, dissent_cnt = counter_ev_cnt;

    ecsqm_buf_t topics_json;
    ecsqm_buf_init(&topics_json);
    bool tj_ok = ecsqm_buf_puts(&topics_json, "{");
    bool first_topic = true;

    for (size_t i = 0; i < cand_n && tj_ok; ++i) {
        if (used[i]) continue;
        size_t gn = 0;
        for (size_t j = i; j < cand_n; ++j) {
            if (!used[j] && strcmp(cands[j].topic, cands[i].topic) == 0) {
                used[j] = true;
                grp[gn++] = cands[j];
            }
        }
        qsort(grp, gn, sizeof(syn_cand_t), cmp_syn_cand_desc);

        int ru_idx = -1;
        for (size_t j = 1; j < gn; ++j) {
            if (strcmp(grp[j].position, grp[0].position) != 0) {
                if (ru_idx < 0) ru_idx = (int)j;
                dissent_cnt++;
            }
        }

        if (!first_topic) tj_ok = tj_ok && ecsqm_buf_puts(&topics_json, ",");
        first_topic = false;
        tj_ok = tj_ok && ecsqm_buf_append_json_str(&topics_json, grp[0].topic);

        bool top_valid = (grp[0].constraint_ok && grp[0].real_ev_cnt > 0);
        bool strictly_beats_ru = true;
        if (ru_idx >= 0) {
            const syn_cand_t *t = &grp[0], *r = &grp[ru_idx];
            if (t->constraint_ok == r->constraint_ok &&
                (t->real_ev_cnt > 0) == (r->real_ev_cnt > 0) &&
                t->input_rev == r->input_rev) {
                strictly_beats_ru = false;
            }
        }

        if (top_valid && strictly_beats_ru) {
            resolved_cnt++;
            tj_ok = tj_ok &&
                    ecsqm_buf_puts(&topics_json, ":{\"status\":\"resolved_by_evidence_and_revision_not_votes\",\"winner\":{\"task_id\":") &&
                    ecsqm_buf_append_json_str(&topics_json, grp[0].task_id) &&
                    ecsqm_buf_puts(&topics_json, ",\"position\":") &&
                    ecsqm_buf_append_json_str(&topics_json, grp[0].position) &&
                    ecsqm_buf_printf(&topics_json, ",\"input_revision\":%lld}}", (long long)grp[0].input_rev);
        } else {
            held_cnt++;
            tj_ok = tj_ok && ecsqm_buf_puts(&topics_json, ":{\"status\":\"unresolved_tie_or_unverified_held\",\"vote_counts_ignored\":true}");
        }
    }
    tj_ok = tj_ok && ecsqm_buf_puts(&topics_json, "}");

    bool all_ok = (resolved_cnt > 0 && held_cnt == 0);
    ecsqm_buf_t tmp_out;
    ecsqm_buf_init(&tmp_out);
    bool eok = tj_ok && topics_json.data != NULL &&
        ecsqm_buf_printf(&tmp_out,
        "{\"verdict\":\"%s\",\"resolved_topic_count\":%zu,\"held_topic_count\":%zu,"
        "\"duplicates_eliminated\":%zu,\"stale_rejected_count\":%zu,"
        "\"preserved_dissent_count\":%zu,\"resolved_topics\":%s}",
        all_ok ? "SYNTHESIZED_VERIFIED" : "HOLD_UNRESOLVED_CONFLICTS",
        resolved_cnt, held_cnt, dup_rm, stale_rm, dissent_cnt, topics_json.data) &&
        ecsqm_buf_append(json_out, tmp_out.data, tmp_out.len);

    ecsqm_buf_free(&tmp_out);
    ecsqm_buf_free(&topics_json);
    free(grp); free(cands); free(used);
    if (!eok) return ECSQM_EXIT_FAIL;
    return all_ok ? ECSQM_EXIT_OK : ECSQM_EXIT_HOLD;
}
