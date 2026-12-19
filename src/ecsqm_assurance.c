/*
 * SPDX-License-Identifier: LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 R_N_A (Original developer: RNA4219)
 *
 * Stage 4 (C11 Native + P1-1 O(|V|+|J|) Dowling-Gallier Horn-Worklist Optimization):
 *   - 3-Valued Well-Founded Semantics JTMS/ATMS Living Assurance Graph (Unbounded dynamic antecedent lists)
 *   - QEG `gate-input.json` Import & Fail-Closed Round-Trip Export + GAH Export
 *   - SHA-256 Hash-Chained Premise Revocation Journal with Fail-Closed Disk Write Verification
 *   - Non-Majority Multi-Agent Deliverable Synthesizer (Unbounded dynamic per-topic grouping)
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "ecsqm.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef enum { AN_PREMISE = 0, AN_EVIDENCE = 1, AN_CLAIM = 2 } an_kind_t;

typedef struct {
    char      id[96];
    char      label[128];
    an_kind_t kind;
    char      premise_status[24]; /* "valid" | "falsified" | "unverified" */
    char      exec_mode[24];      /* "real" | "mock" | "simulated" */
    bool      ev_passed;
    char      criticality[24];    /* "critical" | "standard" */
    int64_t   entrenchment;
} ag_node_t;

typedef struct {
    int   consequent;
    int  *in_list;
    size_t in_cnt;
    int  *out_list;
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

static void ag_free(ag_graph_t *g) {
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
    for (size_t i = 0; i < g->node_cnt; ++i) {
        if (strcmp(g->nodes[i].id, id) == 0) return (int)i;
    }
    return -1;
}

static int ag_add_node(ag_graph_t *g, const ag_node_t *n) {
    int ex = ag_find_node(g, n->id);
    if (ex >= 0) return ex;
    if (g->node_cnt == g->node_cap) {
        size_t nc = g->node_cap ? g->node_cap * 2 : 32;
        ag_node_t *nn = (ag_node_t *)realloc(g->nodes, nc * sizeof(ag_node_t));
        if (!nn) return -1;
        g->nodes = nn;
        g->node_cap = nc;
    }
    g->nodes[g->node_cnt] = *n;
    return (int)(g->node_cnt++);
}

static bool ag_add_rule(ag_graph_t *g, int cons, const int *in_arr, size_t in_n, const int *out_arr, size_t out_n) {
    if (cons < 0) return false;
    if (g->rule_cnt == g->rule_cap) {
        size_t nc = g->rule_cap ? g->rule_cap * 2 : 32;
        ag_rule_t *nr = (ag_rule_t *)realloc(g->rules, nc * sizeof(ag_rule_t));
        if (!nr) return false;
        g->rules = nr;
        g->rule_cap = nc;
    }
    int *il = in_n ? (int *)malloc(in_n * sizeof(int)) : NULL;
    int *ol = out_n ? (int *)malloc(out_n * sizeof(int)) : NULL;
    if ((in_n && !il) || (out_n && !ol)) {
        free(il);
        free(ol);
        return false;
    }
    if (in_n) memcpy(il, in_arr, in_n * sizeof(int));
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
    const ecsqm_json_t *qgraph = ecsqm_json_get(payload, "graph");
    if (qgraph && qgraph->kind == ECSQM_JSON_OBJ && ecsqm_json_get(qgraph, "nodes")) {
        /* QEG gate-input.json import */
        const ecsqm_json_t *meta = ecsqm_json_get(payload, "metadata");
        const ecsqm_json_t *arts = meta ? ecsqm_json_get(meta, "inputArtifacts") : NULL;
        if (arts && arts->kind == ECSQM_JSON_ARR) {
            for (size_t i = 0; i < arts->u.arr.count; ++i) {
                const ecsqm_json_t *a = arts->u.arr.items[i];
                ag_node_t n; memset(&n, 0, sizeof(n));
                snprintf(n.id, sizeof(n.id), "%s", ecsqm_json_get_str(a, "id", ""));
                snprintf(n.label, sizeof(n.label), "%s", ecsqm_json_get_str(a, "path", n.id));
                n.kind = AN_EVIDENCE;
                const char *em = ecsqm_json_get_str(a, "testExecutionMode", "");
                if (!*em) em = ecsqm_json_get_str(a, "executionMode", "real");
                snprintf(n.exec_mode, sizeof(n.exec_mode), "%s", em);
                n.ev_passed = true;
                (void)ecsqm_json_get_bool_strict(a, "passed", &n.ev_passed);
                if (*n.id && ag_add_node(g, &n) < 0) return false;
            }
        }
        const ecsqm_json_t *qnodes = ecsqm_json_get(qgraph, "nodes");
        if (qnodes && qnodes->kind == ECSQM_JSON_ARR) {
            for (size_t i = 0; i < qnodes->u.arr.count; ++i) {
                const ecsqm_json_t *qn = qnodes->u.arr.items[i];
                const char *id = ecsqm_json_get_str(qn, "id", "");
                const char *qk = ecsqm_json_get_str(qn, "kind", "requirement");
                if (!*id) continue;
                if (strcmp(qk, "premise") == 0 || strcmp(qk, "assumption") == 0) {
                    ag_node_t n; memset(&n, 0, sizeof(n));
                    snprintf(n.id, sizeof(n.id), "%s", id);
                    snprintf(n.label, sizeof(n.label), "%s", ecsqm_json_get_str(qn, "label", id));
                    n.kind = AN_PREMISE;
                    snprintf(n.premise_status, sizeof(n.premise_status), "%s", ecsqm_json_get_str(qn, "status", "valid"));
                    n.entrenchment = 1;
                    if (ag_add_node(g, &n) < 0) return false;
                    continue;
                }
                ag_node_t cn; memset(&cn, 0, sizeof(cn));
                snprintf(cn.id, sizeof(cn.id), "%s", id);
                snprintf(cn.label, sizeof(cn.label), "%s", ecsqm_json_get_str(qn, "label", id));
                cn.kind = AN_CLAIM;
                const char *sev = ecsqm_json_get_str(qn, "severity", "critical");
                snprintf(cn.criticality, sizeof(cn.criticality), "%s",
                         (strcmp(sev, "critical") == 0 || strcmp(sev, "high") == 0 || strcmp(sev, "P0") == 0) ? "critical" : "standard");
                int c_idx = ag_add_node(g, &cn);
                if (c_idx < 0) return false;

                const ecsqm_json_t *sa = ecsqm_json_get(qn, "sourceArtifactIds");
                const ecsqm_json_t *tr = ecsqm_json_get(qn, "traceability");
                const ecsqm_json_t *asms = tr ? ecsqm_json_get(tr, "assumptions") : NULL;
                size_t sa_cnt = (sa && sa->kind == ECSQM_JSON_ARR) ? sa->u.arr.count : 0;
                size_t as_cnt = (asms && asms->kind == ECSQM_JSON_ARR) ? asms->u.arr.count : 0;
                size_t sup_cap = sa_cnt + as_cnt;
                int *sups = sup_cap ? (int *)malloc(sup_cap * sizeof(int)) : NULL;
                if (sup_cap && !sups) return false;

                size_t sup_n = 0;
                bool q_claimed = false;
                (void)ecsqm_json_get_bool_strict(qn, "claimed", &q_claimed);
                for (size_t j = 0; j < sa_cnt; ++j) {
                    const char *aid = sa->u.arr.items[j]->kind == ECSQM_JSON_STR ? sa->u.arr.items[j]->u.s.ptr : "";
                    if (!*aid) continue;
                    int a_idx = ag_find_node(g, aid);
                    if (a_idx < 0) {
                        ag_node_t en; memset(&en, 0, sizeof(en));
                        snprintf(en.id, sizeof(en.id), "%s", aid);
                        snprintf(en.label, sizeof(en.label), "%s", aid);
                        en.kind = AN_EVIDENCE;
                        snprintf(en.exec_mode, sizeof(en.exec_mode), "real");
                        en.ev_passed = q_claimed;
                        a_idx = ag_add_node(g, &en);
                        if (a_idx < 0) { free(sups); return false; }
                    }
                    sups[sup_n++] = a_idx;
                }
                for (size_t j = 0; j < as_cnt; ++j) {
                    const ecsqm_json_t *am = asms->u.arr.items[j];
                    const char *pid = am->kind == ECSQM_JSON_OBJ ? ecsqm_json_get_str(am, "id", "") : (am->kind == ECSQM_JSON_STR ? am->u.s.ptr : "");
                    const char *pst = am->kind == ECSQM_JSON_OBJ ? ecsqm_json_get_str(am, "status", "valid") : "valid";
                    if (!*pid) continue;
                    int p_idx = ag_find_node(g, pid);
                    if (p_idx < 0) {
                        ag_node_t pn; memset(&pn, 0, sizeof(pn));
                        snprintf(pn.id, sizeof(pn.id), "%s", pid);
                        snprintf(pn.label, sizeof(pn.label), "%s", pid);
                        pn.kind = AN_PREMISE;
                        snprintf(pn.premise_status, sizeof(pn.premise_status), "%s", pst);
                        pn.entrenchment = 1;
                        p_idx = ag_add_node(g, &pn);
                        if (p_idx < 0) { free(sups); return false; }
                    }
                    sups[sup_n++] = p_idx;
                }
                if (sup_n > 0 && !ag_add_rule(g, c_idx, sups, sup_n, NULL, 0)) {
                    free(sups);
                    return false;
                }
                free(sups);
            }
        }
        return true;
    }

    /* Native E-CSQM assurance graph dict */
    const ecsqm_json_t *nodes = ecsqm_json_get(payload, "nodes");
    if (!nodes || nodes->kind != ECSQM_JSON_ARR) return false;
    for (size_t i = 0; i < nodes->u.arr.count; ++i) {
        const ecsqm_json_t *rn = nodes->u.arr.items[i];
        ag_node_t n; memset(&n, 0, sizeof(n));
        snprintf(n.id, sizeof(n.id), "%s", ecsqm_json_get_str(rn, "id", ""));
        snprintf(n.label, sizeof(n.label), "%s", ecsqm_json_get_str(rn, "label", n.id));
        const char *k = ecsqm_json_get_str(rn, "kind", "claim");
        if (strcmp(k, "premise") == 0) n.kind = AN_PREMISE;
        else if (strcmp(k, "evidence") == 0) n.kind = AN_EVIDENCE;
        else if (strcmp(k, "claim") == 0) n.kind = AN_CLAIM;
        else return false;
        snprintf(n.premise_status, sizeof(n.premise_status), "%s", ecsqm_json_get_str(rn, "status", "valid"));
        snprintf(n.exec_mode, sizeof(n.exec_mode), "%s", ecsqm_json_get_str(rn, "execution_mode", "real"));
        n.ev_passed = true;
        if (ecsqm_json_get(rn, "passed")) (void)ecsqm_json_get_bool_strict(rn, "passed", &n.ev_passed);
        snprintf(n.criticality, sizeof(n.criticality), "%s", ecsqm_json_get_str(rn, "criticality", "critical"));
        n.entrenchment = 1;
        (void)ecsqm_json_get_int(rn, "entrenchment", &n.entrenchment);
        if (!*n.id) return false;
        if (ag_add_node(g, &n) < 0) return false;
    }

    const ecsqm_json_t *justs = ecsqm_json_get(payload, "justifications");
    if (justs && justs->kind == ECSQM_JSON_ARR) {
        for (size_t i = 0; i < justs->u.arr.count; ++i) {
            const ecsqm_json_t *rj = justs->u.arr.items[i];
            int c_idx = ag_find_node(g, ecsqm_json_get_str(rj, "consequent", ""));
            if (c_idx < 0) return false;
            const ecsqm_json_t *il = ecsqm_json_get(rj, "in_list");
            const ecsqm_json_t *ol = ecsqm_json_get(rj, "out_list");
            if (il && il->kind != ECSQM_JSON_ARR) return false;
            if (ol && ol->kind != ECSQM_JSON_ARR) return false;

            size_t in_cap = il ? il->u.arr.count : 0;
            size_t out_cap = ol ? ol->u.arr.count : 0;
            int *in_a = in_cap ? (int *)malloc(in_cap * sizeof(int)) : NULL;
            int *out_a = out_cap ? (int *)malloc(out_cap * sizeof(int)) : NULL;
            if ((in_cap && !in_a) || (out_cap && !out_a)) {
                free(in_a); free(out_a);
                return false;
            }
            size_t in_n = 0, out_n = 0;
            for (size_t j = 0; j < in_cap; ++j) {
                int idx = ag_find_node(g, il->u.arr.items[j]->kind == ECSQM_JSON_STR ? il->u.arr.items[j]->u.s.ptr : "");
                if (idx < 0) { free(in_a); free(out_a); return false; }
                in_a[in_n++] = idx;
            }
            for (size_t j = 0; j < out_cap; ++j) {
                int idx = ag_find_node(g, ol->u.arr.items[j]->kind == ECSQM_JSON_STR ? ol->u.arr.items[j]->u.s.ptr : "");
                if (idx < 0) { free(in_a); free(out_a); return false; }
                out_a[out_n++] = idx;
            }
            bool ok = ag_add_rule(g, c_idx, in_a, in_n, out_a, out_n);
            free(in_a);
            free(out_a);
            if (!ok) return false;
        }
    }

    const ecsqm_json_t *ngs = ecsqm_json_get(payload, "nogoods");
    if (ngs && ngs->kind == ECSQM_JSON_ARR) {
        g->nogoods = (ag_nogood_t *)calloc(ngs->u.arr.count, sizeof(ag_nogood_t));
        if (ngs->u.arr.count > 0 && !g->nogoods) return false;
        for (size_t i = 0; i < ngs->u.arr.count; ++i) {
            const ecsqm_json_t *ng = ngs->u.arr.items[i];
            if (ng->kind != ECSQM_JSON_ARR || ng->u.arr.count == 0) continue;
            g->nogoods[g->ng_cnt].nodes = (int *)malloc(ng->u.arr.count * sizeof(int));
            if (!g->nogoods[g->ng_cnt].nodes) return false;
            size_t k = 0;
            for (size_t j = 0; j < ng->u.arr.count; ++j) {
                int idx = ag_find_node(g, ng->u.arr.items[j]->kind == ECSQM_JSON_STR ? ng->u.arr.items[j]->u.s.ptr : "");
                if (idx >= 0) g->nogoods[g->ng_cnt].nodes[k++] = idx;
            }
            if (k > 0) { g->nogoods[g->ng_cnt].cnt = k; g->ng_cnt++; }
            else free(g->nogoods[g->ng_cnt].nodes);
        }
    }
    return true;
}

/* P1-1: O(|V|+|J|) Linear-Time Dowling-Gallier Horn Worklist Monotonic Closure */
static void ag_horn_worklist_closure(
    const ag_graph_t *g,
    const bool *base_in,
    const bool *assumed_out,
    int **adj_rules,
    const size_t *adj_cnt,
    bool *derived_out
) {
    size_t V = g->node_cnt, J = g->rule_cnt;
    memcpy(derived_out, base_in, V * sizeof(bool));
    if (V == 0) return;

    int *queue = (int *)malloc(V * sizeof(int));
    size_t qh = 0, qt = 0;
    for (size_t v = 0; v < V; ++v) {
        if (derived_out[v]) queue[qt++] = (int)v;
    }

    size_t *rem = (size_t *)malloc((J ? J : 1) * sizeof(size_t));
    bool *rule_enabled = (bool *)calloc(J ? J : 1, sizeof(bool));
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
            if (!derived_out[c]) {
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
                if (!derived_out[c]) {
                    derived_out[c] = true;
                    queue[qt++] = c;
                }
            }
        }
    }

    free(queue);
    free(rem);
    free(rule_enabled);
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

static void ag_evaluate_wfs(const ag_graph_t *g, ag_eval_t *ev) {
    memset(ev, 0, sizeof(*ev));
    size_t V = g->node_cnt, J = g->rule_cnt;
    ev->is_in  = (bool *)calloc(V ? V : 1, sizeof(bool));
    ev->is_out = (bool *)calloc(V ? V : 1, sizeof(bool));
    if (V == 0) {
        snprintf(ev->verdict, sizeof(ev->verdict), "go");
        return;
    }

    bool *tainted_ng = (bool *)calloc(V, sizeof(bool));
    for (size_t i = 0; i < g->ng_cnt; ++i) {
        bool all_valid = true;
        int64_t min_ent = INT64_MAX;
        for (size_t k = 0; k < g->nogoods[i].cnt; ++k) {
            int u = g->nogoods[i].nodes[k];
            if (g->nodes[u].kind != AN_PREMISE || strcmp(g->nodes[u].premise_status, "valid") != 0) {
                all_valid = false;
                break;
            }
            if (g->nodes[u].entrenchment < min_ent) min_ent = g->nodes[u].entrenchment;
        }
        if (all_valid) {
            ev->nogood_violated = true;
            for (size_t k = 0; k < g->nogoods[i].cnt; ++k) {
                int u = g->nogoods[i].nodes[k];
                if (g->nodes[u].entrenchment == min_ent) tainted_ng[u] = true;
            }
        }
    }

    bool *base_in = (bool *)calloc(V, sizeof(bool));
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
    for (size_t r = 0; r < J; ++r) {
        for (size_t k = 0; k < g->rules[r].in_cnt; ++k) adj_cnt[g->rules[r].in_list[k]]++;
    }
    int **adj_rules = (int **)calloc(V, sizeof(int *));
    size_t *cur_pos = (size_t *)calloc(V, sizeof(size_t));
    for (size_t u = 0; u < V; ++u) {
        if (adj_cnt[u] > 0) adj_rules[u] = (int *)malloc(adj_cnt[u] * sizeof(int));
    }
    for (size_t r = 0; r < J; ++r) {
        for (size_t k = 0; k < g->rules[r].in_cnt; ++k) {
            int u = g->rules[r].in_list[k];
            adj_rules[u][cur_pos[u]++] = (int)r;
        }
    }
    free(cur_pos);

    bool *opt_out  = (bool *)malloc(V * sizeof(bool));
    bool *poss_in  = (bool *)malloc(V * sizeof(bool));
    bool *new_out  = (bool *)malloc(V * sizeof(bool));
    bool *new_in   = (bool *)malloc(V * sizeof(bool));

    while (true) {
        for (size_t u = 0; u < V; ++u) opt_out[u] = !ev->is_in[u];
        ag_horn_worklist_closure(g, base_in, opt_out, adj_rules, adj_cnt, poss_in);
        for (size_t u = 0; u < V; ++u) new_out[u] = !poss_in[u];
        ag_horn_worklist_closure(g, base_in, new_out, adj_rules, adj_cnt, new_in);

        if (memcmp(new_in, ev->is_in, V * sizeof(bool)) == 0 &&
            memcmp(new_out, ev->is_out, V * sizeof(bool)) == 0) {
            break;
        }
        memcpy(ev->is_in, new_in, V * sizeof(bool));
        memcpy(ev->is_out, new_out, V * sizeof(bool));
    }

    for (size_t u = 0; u < V; ++u) {
        free(adj_rules[u]);
        if (!ev->is_in[u] && !ev->is_out[u]) ev->undecided_cnt++;
        if (g->nodes[u].kind == AN_CLAIM) {
            ev->total_claims++;
            if (ev->is_in[u]) ev->in_claims++;
            else if (strcmp(g->nodes[u].criticality, "critical") == 0) ev->crit_unjust++;
            else ev->noncrit_unjust++;
        }
    }
    free(adj_rules); free(adj_cnt); free(base_in);
    free(opt_out); free(poss_in); free(new_out); free(new_in);

    if (ev->crit_unjust > 0 || ev->nogood_violated) snprintf(ev->verdict, sizeof(ev->verdict), "no_go");
    else if (ev->noncrit_unjust > 0 || ev->undecided_cnt > 0) snprintf(ev->verdict, sizeof(ev->verdict), "conditional_go");
    else snprintf(ev->verdict, sizeof(ev->verdict), "go");
}

static void ag_emit_eval_json(const ag_graph_t *g, const ag_eval_t *ev, ecsqm_buf_t *out) {
    ecsqm_buf_printf(out,
        "{\"gate_verdict\":\"%s\",\"total_claims\":%zu,\"justified_claim_count\":%zu,"
        "\"unjustified_critical_count\":%zu,\"undecided_cycle_count\":%zu,\"excluded_mock_count\":%zu,"
        "\"justified_claims_in\":[",
        ev->verdict, ev->total_claims, ev->in_claims, ev->crit_unjust, ev->undecided_cnt, ev->mock_cnt);
    bool first = true;
    for (size_t u = 0; u < g->node_cnt; ++u) {
        if (g->nodes[u].kind == AN_CLAIM && ev->is_in[u]) {
            if (!first) ecsqm_buf_puts(out, ",");
            ecsqm_buf_append_json_str(out, g->nodes[u].id);
            first = false;
        }
    }
    ecsqm_buf_puts(out, "],\"claims\":{");
    first = true;
    for (size_t u = 0; u < g->node_cnt; ++u) {
        if (g->nodes[u].kind != AN_CLAIM) continue;
        if (!first) ecsqm_buf_puts(out, ",");
        first = false;
        const char *st = ev->is_in[u] ? "IN" : (ev->is_out[u] ? "OUT" : "UNDECIDED");
        ecsqm_buf_append_json_str(out, g->nodes[u].id);
        ecsqm_buf_printf(out, ":{\"status\":\"%s\",\"criticality\":", st);
        ecsqm_buf_append_json_str(out, g->nodes[u].criticality);
        ecsqm_buf_puts(out, "}");
    }
    ecsqm_buf_puts(out, "}}");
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
    ag_graph_t g;
    if (!ag_load_from_json(&g, payload)) {
        if (err_buf) snprintf(err_buf, err_cap, "Malformed assurance graph or QEG gate-input JSON");
        ag_free(&g);
        return ECSQM_EXIT_USAGE;
    }

    ag_eval_t ev_before;
    ag_evaluate_wfs(&g, &ev_before);

    if (!is_revoke) {
        ag_emit_eval_json(&g, &ev_before, json_out);
        int rc = strcmp(ev_before.verdict, "go") == 0 ? ECSQM_EXIT_OK
               : (strcmp(ev_before.verdict, "conditional_go") == 0 ? ECSQM_EXIT_HOLD : ECSQM_EXIT_FAIL);
        free(ev_before.is_in); free(ev_before.is_out);
        ag_free(&g);
        return rc;
    }

    if (falsify_count == 0) {
        if (err_buf) snprintf(err_buf, err_cap, "assurance-case revoke requires at least one --falsify <premise_id>");
        free(ev_before.is_in); free(ev_before.is_out);
        ag_free(&g);
        return ECSQM_EXIT_USAGE;
    }

    size_t unknown_cnt = 0, applied_cnt = 0;
    for (size_t i = 0; i < falsify_count; ++i) {
        int idx = ag_find_node(&g, falsify_ids[i]);
        if (idx < 0 || g.nodes[idx].kind != AN_PREMISE) {
            unknown_cnt++;
        } else {
            snprintf(g.nodes[idx].premise_status, sizeof(g.nodes[idx].premise_status), "falsified");
            applied_cnt++;
        }
    }

    ag_eval_t ev_after;
    ag_evaluate_wfs(&g, &ev_after);

    ecsqm_buf_t rev_arr;
    ecsqm_buf_init(&rev_arr);
    ecsqm_buf_puts(&rev_arr, "[");
    size_t rev_cnt = 0;
    for (size_t u = 0; u < g.node_cnt; ++u) {
        if (g.nodes[u].kind == AN_CLAIM && ev_before.is_in[u] && !ev_after.is_in[u]) {
            if (rev_cnt > 0) ecsqm_buf_puts(&rev_arr, ",");
            ecsqm_buf_append_json_str(&rev_arr, g.nodes[u].id);
            rev_cnt++;
        }
    }
    ecsqm_buf_puts(&rev_arr, "]");

    /* Hash-chained append-only revocation journal (line-by-line JSON parse for tamper-free prev_sha) */
    char prev_sha[65];
    memset(prev_sha, '0', 64);
    prev_sha[64] = '\0';
    if (journal_path && *journal_path) {
        size_t jlen = 0;
        char *jraw = ecsqm_read_file_utf8(journal_path, &jlen);
        if (jraw) {
            const char *p = jraw;
            char perr[128];
            while (*p) {
                const char *nl = strchr(p, '\n');
                size_t l = nl ? (size_t)(nl - p) : strlen(p);
                if (l > 0 && p[l - 1] == '\r') l--;
                if (l > 2) {
                    ecsqm_json_t *jrow = ecsqm_json_parse(p, l, false, perr, sizeof(perr));
                    if (jrow && jrow->kind == ECSQM_JSON_OBJ) {
                        const char *esha = ecsqm_json_get_str(jrow, "entry_sha256", "");
                        if (strlen(esha) == 64) {
                            memcpy(prev_sha, esha, 64);
                            prev_sha[64] = '\0';
                        }
                    }
                    ecsqm_json_free(jrow);
                }
                if (!nl) break;
                p = nl + 1;
            }
            free(jraw);
        }
    }

    ecsqm_buf_t jcore;
    ecsqm_buf_init(&jcore);
    ecsqm_buf_printf(&jcore, "{\"incident_ref\":");
    ecsqm_buf_append_json_str(&jcore, incident_ref ? incident_ref : "");
    ecsqm_buf_printf(&jcore, ",\"new_gate_verdict\":\"%s\",\"prev_entry_sha256\":\"%s\",\"previous_gate_verdict\":\"%s\",\"revoked_claims\":%s}",
                     ev_after.verdict, prev_sha, ev_before.verdict, rev_arr.data);
    char entry_sha[65];
    ecsqm_sha256_hex(jcore.data, jcore.len, entry_sha);

    if (journal_path && *journal_path) {
        ecsqm_buf_t jline;
        ecsqm_buf_init(&jline);
        ecsqm_buf_printf(&jline, "{\"entry_sha256\":\"%s\",\"core\":%s}\n", entry_sha, jcore.data);
        bool wrote = ecsqm_write_file_atomic_or_append(journal_path, jline.data, jline.len, true, true);
        ecsqm_buf_free(&jline);
        if (!wrote) {
            if (err_buf) snprintf(err_buf, err_cap, "Failed persisting fsynced revocation journal '%s'", journal_path);
            ecsqm_buf_free(&rev_arr);
            ecsqm_buf_free(&jcore);
            free(ev_before.is_in); free(ev_before.is_out);
            free(ev_after.is_in); free(ev_after.is_out);
            ag_free(&g);
            return ECSQM_EXIT_FAIL;
        }
    }

    ecsqm_buf_printf(json_out,
        "{\"incident_ref\":");
    ecsqm_buf_append_json_str(json_out, incident_ref ? incident_ref : "");
    ecsqm_buf_printf(json_out,
        ",\"falsified_count\":%zu,\"unknown_premise_count\":%zu,\"previous_gate_verdict\":\"%s\","
        "\"new_gate_verdict\":\"%s\",\"revoked_count\":%zu,\"revoked_claims\":%s,"
        "\"journal_entry_sha256\":\"%s\",\"prev_entry_sha256\":\"%s\",\"post_revocation_state\":",
        applied_cnt, unknown_cnt, ev_before.verdict, ev_after.verdict, rev_cnt, rev_arr.data, entry_sha, prev_sha);
    ag_emit_eval_json(&g, &ev_after, json_out);
    ecsqm_buf_puts(json_out, "}");

    int rc = (unknown_cnt > 0) ? ECSQM_EXIT_FAIL
           : (strcmp(ev_after.verdict, "go") == 0 ? ECSQM_EXIT_OK
           : (strcmp(ev_after.verdict, "conditional_go") == 0 ? ECSQM_EXIT_HOLD : ECSQM_EXIT_FAIL));

    ecsqm_buf_free(&rev_arr);
    ecsqm_buf_free(&jcore);
    free(ev_before.is_in); free(ev_before.is_out);
    free(ev_after.is_in); free(ev_after.is_out);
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
} syn_cand_t;

static int cmp_syn_cand_desc(const void *a, const void *b) {
    const syn_cand_t *x = (const syn_cand_t *)a, *y = (const syn_cand_t *)b;
    int cx = x->constraint_ok ? 1 : 0, cy = y->constraint_ok ? 1 : 0;
    if (cx != cy) return cy - cx;
    int ex = x->real_ev_cnt > 0 ? 1 : 0, ey = y->real_ev_cnt > 0 ? 1 : 0;
    if (ex != ey) return ey - ex;
    if (x->input_rev != y->input_rev) return (y->input_rev > x->input_rev) ? 1 : -1;
    if (x->real_ev_cnt != y->real_ev_cnt) return (y->real_ev_cnt > x->real_ev_cnt) ? 1 : -1;
    return 0;
}

int ecsqm_cmd_synthesize_json(const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap) {
    const ecsqm_json_t *dels = ecsqm_json_get(payload, "deliverables");
    const ecsqm_json_t *auth = ecsqm_json_get(payload, "authoritative_revisions");
    if (!dels || dels->kind != ECSQM_JSON_ARR) {
        if (err_buf) snprintf(err_buf, err_cap, "synthesize requires 'deliverables' array");
        return ECSQM_EXIT_USAGE;
    }

    size_t n = dels->u.arr.count;
    syn_cand_t *cands = (syn_cand_t *)calloc(n ? n : 1, sizeof(syn_cand_t));
    uint64_t *dedup = (uint64_t *)calloc(n ? n : 1, sizeof(uint64_t));
    if (!cands || !dedup) {
        free(cands); free(dedup);
        return ECSQM_EXIT_USAGE;
    }
    size_t cand_n = 0, dup_rm = 0, stale_rm = 0, counter_ev_cnt = 0;

    for (size_t i = 0; i < n; ++i) {
        const ecsqm_json_t *d = dels->u.arr.items[i];
        const char *tid = ecsqm_json_get_str(d, "task_id", "");
        if (!*tid) tid = ecsqm_json_get_str(d, "worker_id", "unknown");

        /* Filter stale read_versions */
        const ecsqm_json_t *rv = ecsqm_json_get(d, "read_versions");
        bool is_stale = false;
        if (rv && rv->kind == ECSQM_JSON_OBJ && auth && auth->kind == ECSQM_JSON_OBJ) {
            for (size_t k = 0; k < rv->u.obj.count; ++k) {
                const char *rk = rv->u.obj.pairs[k].key;
                int64_t obs = 0, ar = 0;
                if (ecsqm_json_get_int(rv, rk, &obs) && ecsqm_json_get_int(auth, rk, &ar) && obs < ar) {
                    is_stale = true;
                    break;
                }
            }
        }
        if (is_stale) { stale_rm++; continue; }

        const char *topic = ecsqm_json_get_str(d, "topic", tid);
        const char *pos = ecsqm_json_get_str(d, "position", "");
        const ecsqm_json_t *evs = ecsqm_json_get(d, "evidence_refs");
        ecsqm_buf_t sigb; ecsqm_buf_init(&sigb);
        ecsqm_buf_printf(&sigb, "%s|%s|", topic, pos);
        ecsqm_json_dump_canonical(evs, &sigb, false);
        uint64_t h = ecsqm_fnv1a64(sigb.data, sigb.len);
        ecsqm_buf_free(&sigb);

        bool seen = false;
        for (size_t k = 0; k < cand_n; ++k) if (dedup[k] == h) { seen = true; break; }
        if (seen) { dup_rm++; continue; }
        dedup[cand_n] = h;

        const ecsqm_json_t *ce = ecsqm_json_get(d, "counter_evidence");
        if (ce && ce->kind == ECSQM_JSON_ARR) counter_ev_cnt += ce->u.arr.count;

        bool c_ok = true;
        if (ecsqm_json_get(d, "constraint_satisfied")) (void)ecsqm_json_get_bool_strict(d, "constraint_satisfied", &c_ok);
        int64_t in_rev = 0;
        (void)ecsqm_json_get_int(d, "input_revision", &in_rev);
        const char *emode = ecsqm_json_get_str(d, "execution_mode", "real");
        size_t ev_cnt = (strcmp(emode, "real") == 0 && evs && evs->kind == ECSQM_JSON_ARR) ? evs->u.arr.count : 0;

        cands[cand_n].task_id = tid;
        cands[cand_n].topic = topic;
        cands[cand_n].position = pos;
        cands[cand_n].constraint_ok = c_ok;
        cands[cand_n].input_rev = in_rev;
        cands[cand_n].real_ev_cnt = ev_cnt;
        cand_n++;
    }

    /* Group by distinct topics dynamically (never overflowing into duplicate JSON topic keys!) */
    bool *used = (bool *)calloc(cand_n ? cand_n : 1, sizeof(bool));
    syn_cand_t *grp = (syn_cand_t *)malloc((cand_n ? cand_n : 1) * sizeof(syn_cand_t));
    if (!used || !grp) {
        free(cands); free(dedup); free(used); free(grp);
        return ECSQM_EXIT_USAGE;
    }
    size_t resolved_cnt = 0, held_cnt = 0, dissent_cnt = counter_ev_cnt;

    ecsqm_buf_t topics_json;
    ecsqm_buf_init(&topics_json);
    ecsqm_buf_puts(&topics_json, "{");
    bool first_topic = true;

    for (size_t i = 0; i < cand_n; ++i) {
        if (used[i]) continue;
        size_t gn = 0;
        for (size_t j = i; j < cand_n; ++j) {
            if (!used[j] && strcmp(cands[j].topic, cands[i].topic) == 0) {
                used[j] = true;
                grp[gn++] = cands[j];
            }
        }
        qsort(grp, gn, sizeof(syn_cand_t), cmp_syn_cand_desc);

        /* Find highest-ranked runner-up with a DIFFERENT position (vote counts completely ignored!) */
        int ru_idx = -1;
        for (size_t j = 1; j < gn; ++j) {
            if (strcmp(grp[j].position, grp[0].position) != 0) {
                if (ru_idx < 0) ru_idx = (int)j;
                dissent_cnt++;
            }
        }

        if (!first_topic) ecsqm_buf_puts(&topics_json, ",");
        first_topic = false;
        ecsqm_buf_append_json_str(&topics_json, grp[0].topic);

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
            ecsqm_buf_puts(&topics_json, ":{\"status\":\"resolved_by_evidence_and_revision_not_votes\",\"winner\":{\"task_id\":");
            ecsqm_buf_append_json_str(&topics_json, grp[0].task_id);
            ecsqm_buf_puts(&topics_json, ",\"position\":");
            ecsqm_buf_append_json_str(&topics_json, grp[0].position);
            ecsqm_buf_printf(&topics_json, ",\"input_revision\":%lld}}", (long long)grp[0].input_rev);
        } else {
            held_cnt++;
            ecsqm_buf_puts(&topics_json, ":{\"status\":\"unresolved_tie_or_unverified_held\",\"vote_counts_ignored\":true}");
        }
    }
    ecsqm_buf_puts(&topics_json, "}");

    ecsqm_buf_printf(json_out,
        "{\"verdict\":\"%s\",\"resolved_topic_count\":%zu,\"held_topic_count\":%zu,"
        "\"duplicates_eliminated\":%zu,\"stale_rejected_count\":%zu,"
        "\"preserved_dissent_count\":%zu,\"resolved_topics\":%s}",
        held_cnt == 0 ? "SYNTHESIZED_VERIFIED" : "HOLD_UNRESOLVED_CONFLICTS",
        resolved_cnt, held_cnt, dup_rm, stale_rm, dissent_cnt, topics_json.data);

    ecsqm_buf_free(&topics_json);
    free(grp); free(cands); free(dedup); free(used);
    return held_cnt == 0 ? ECSQM_EXIT_OK : ECSQM_EXIT_HOLD;
}
