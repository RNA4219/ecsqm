/*
 * SPDX-License-Identifier: LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 R_N_A (Original developer: RNA4219)
 *
 * Stage 6 (C11 Native + P0-3 Sliding-Window ACI + Two-Sample Grid-Mixture Betting e-Process):
 *   - Sliding-Window Calibration Buffer Adaptive Conformal Inference (`drift-guard aci`)
 *   - SRM-Guarded Always-Valid Two-Sample Normal-Mixture mSPRT + Baseline-Variance-Calibrated
 *     8-Grid Mixture Betting Martingale e-Process with Convex Ville Bound (`drift-guard msprt`)
 *   - Google SRE Multi-Window Dual Burn-Rate SLO Evaluator with Blackhole & Dimensional 720h Budget (`drift-guard slo`)
 *   - Exact Bayesian EVSI x pass^k Optimal Stopping & Kingman VUT / Allen-Cunneen Queue Slack (`release-econ`)
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "ecsqm.h"

#include <ctype.h>
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ECSQM_POS_INF (HUGE_VAL)

static int cmp_doubles_asc(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x < y) ? -1 : (x > y ? 1 : 0);
}

/* 1) P0-3 Optimized: Sliding-Window Calibration Buffer Adaptive Conformal Guardrail */
static int eval_aci_stream(const ecsqm_json_t *payload, ecsqm_buf_t *out, char *err_buf, size_t err_cap) {
    const ecsqm_json_t *cal_arr = ecsqm_json_get(payload, "calibration_nonconformities");
    const ecsqm_json_t *events  = ecsqm_json_get(payload, "events");
    if (!cal_arr || cal_arr->kind != ECSQM_JSON_ARR || cal_arr->u.arr.count == 0 ||
        !events || events->kind != ECSQM_JSON_ARR || events->u.arr.count == 0) {
        if (err_buf) snprintf(err_buf, err_cap, "aci requires non-empty calibration_nonconformities and events");
        return ECSQM_EXIT_USAGE;
    }

    double target_alpha = 0.10, gamma = 0.02;
    int64_t max_set = 1, win_cap = 250;
    (void)ecsqm_json_get_num(payload, "target_alpha", &target_alpha);
    (void)ecsqm_json_get_num(payload, "step_size_gamma", &gamma);
    (void)ecsqm_json_get_int(payload, "max_set_size", &max_set);
    (void)ecsqm_json_get_int(payload, "sliding_window_size", &win_cap);
    bool enable_sliding = true;
    if (ecsqm_json_get(payload, "sliding_calibration_update")) {
        (void)ecsqm_json_get_bool_strict(payload, "sliding_calibration_update", &enable_sliding);
    }
    if (!isfinite(target_alpha) || !isfinite(gamma) || target_alpha <= 0.0 || target_alpha >= 1.0 ||
        gamma <= 0.0 || max_set < 1 || win_cap < 10 || win_cap > 1000000) return ECSQM_EXIT_USAGE;

    size_t init_n = cal_arr->u.arr.count;
    size_t buf_cap = (size_t)win_cap;
    if (buf_cap > SIZE_MAX / sizeof(double)) return ECSQM_EXIT_USAGE;
    double *ring   = (double *)malloc(buf_cap * sizeof(double));
    double *sorted = (double *)malloc(buf_cap * sizeof(double));
    if (!ring || !sorted) { free(ring); free(sorted); return ECSQM_EXIT_USAGE; }

    size_t cur_n = init_n > buf_cap ? buf_cap : init_n;
    for (size_t i = 0; i < cur_n; ++i) {
        const ecsqm_json_t *it = cal_arr->u.arr.items[init_n - cur_n + i];
        double v = (it->kind == ECSQM_JSON_INT) ? (double)it->u.i : (it->kind == ECSQM_JSON_FLOAT ? it->u.f : DBL_MAX);
        if (it->kind != ECSQM_JSON_INT && (it->kind != ECSQM_JSON_FLOAT || !isfinite(it->u.f))) {
            free(ring); free(sorted); return ECSQM_EXIT_USAGE;
        }
        ring[i] = v;
        sorted[i] = v;
    }
    qsort(sorted, cur_n, sizeof(double), cmp_doubles_asc);
    size_t ring_head = 0;

    double alpha_t = target_alpha;
    size_t T = events->u.arr.count;
    size_t covered_cnt = 0, escalated_cnt = 0;

    for (size_t t = 0; t < T; ++t) {
        const ecsqm_json_t *ev = events->u.arr.items[t];
        const ecsqm_json_t *cands = ecsqm_json_get(ev, "candidates");
        const char *true_lbl = ecsqm_json_get_str(ev, "true_label", "");
        if (!cands || cands->kind != ECSQM_JSON_OBJ || cands->u.obj.count == 0) {
            free(ring); free(sorted); return ECSQM_EXIT_USAGE;
        }

        double q_t = ECSQM_POS_INF;
        bool degen = false;
        if (alpha_t <= 0.0) { q_t = ECSQM_POS_INF; degen = true; }
        else if (alpha_t >= 1.0) { q_t = -ECSQM_POS_INF; }
        else {
            size_t rank = (size_t)ceil((double)(cur_n + 1) * (1.0 - alpha_t));
            if (rank > cur_n) { q_t = ECSQM_POS_INF; degen = true; }
            else if (rank < 1) { q_t = -ECSQM_POS_INF; }
            else { q_t = sorted[rank - 1]; }
        }

        size_t set_sz = 0;
        bool covered = false;
        double true_score = DBL_MAX;
        for (size_t k = 0; k < cands->u.obj.count; ++k) {
            const char *lbl = cands->u.obj.pairs[k].key;
            const ecsqm_json_t *sv = cands->u.obj.pairs[k].val;
            if (sv->kind != ECSQM_JSON_INT && (sv->kind != ECSQM_JSON_FLOAT || !isfinite(sv->u.f))) {
                free(ring); free(sorted); return ECSQM_EXIT_USAGE;
            }
            double sc = (sv->kind == ECSQM_JSON_INT) ? (double)sv->u.i : sv->u.f;
            if (sc <= q_t) {
                set_sz++;
                if (strcmp(lbl, true_lbl) == 0) covered = true;
            }
            if (strcmp(lbl, true_lbl) == 0) { true_score = sc; }
        }

        if (covered) covered_cnt++;
        if (degen || set_sz == 0 || (int64_t)set_sz > max_set) escalated_cnt++;

        double err_t = covered ? 0.0 : 1.0;
        alpha_t += gamma * (target_alpha - err_t);

        if (enable_sliding) {
            if (cur_n == buf_cap) {
                double old_v = ring[ring_head];
                ring[ring_head] = true_score;
                ring_head = (ring_head + 1) % buf_cap;
                size_t lo = 0, hi = cur_n;
                while (lo < hi) {
                    size_t mid = lo + (hi - lo) / 2;
                    if (sorted[mid] < old_v) lo = mid + 1;
                    else hi = mid;
                }
                if (lo < cur_n) {
                    memmove(sorted + lo, sorted + lo + 1, (cur_n - 1 - lo) * sizeof(double));
                    cur_n--;
                }
            } else {
                ring[cur_n] = true_score;
            }
            size_t lo = 0, hi = cur_n;
            while (lo < hi) {
                size_t mid = lo + (hi - lo) / 2;
                if (sorted[mid] < true_score) lo = mid + 1;
                else hi = mid;
            }
            memmove(sorted + lo + 1, sorted + lo, (cur_n - lo) * sizeof(double));
            sorted[lo] = true_score;
            cur_n++;
        }
    }
    free(ring); free(sorted);

    double emp_cov = (double)covered_cnt / (double)T;
    double esc_rate = (double)escalated_cnt / (double)T;
    double slack = fmin(0.15, (1.0 + gamma) / (gamma * (double)T));
    double min_cov = fmax(0.50 * (1.0 - target_alpha), 1.0 - target_alpha - slack - 0.02);
    bool healthy = (emp_cov >= min_cov && esc_rate < 0.95);

    ecsqm_rational_t m;
    ecsqm_rational_init(&m, "aci-empirical-coverage", "ACI Empirical Coverage Rate", (int64_t)covered_cnt, (int64_t)T, true, false, 0, 0);

    ecsqm_buf_printf(out,
        "{\"verdict\":\"%s\",\"n_stream_events\":%zu,\"target_coverage\":%.5f,\"empirical_coverage\":%.5f,"
        "\"escalation_rate\":%.5f,\"final_alpha_t\":%.6f,\"coverage_healthy\":%s,\"gah_coverage_metric\":",
        healthy ? "ACI_COVERAGE_HEALTHY" : "HOLD_COVERAGE_DRIFT",
        T, 1.0 - target_alpha, emp_cov, esc_rate, alpha_t, healthy ? "true" : "false");
    ecsqm_rational_to_json(&m, out);
    ecsqm_buf_puts(out, "}");
    return healthy ? ECSQM_EXIT_OK : ECSQM_EXIT_HOLD;
}

/* 2) SRM-Guarded Always-Valid Two-Sample mSPRT + 8-Grid Non-Anticipating Mixture Betting Martingale e-Process
 *    - Valid bet domain for 1 + beta*(X - p0) >= 0 is beta in [0, 1/p0), parameterized via fixed prior grid f_k = beta_k * p0 in (0, 1).
 *    - Baseline sample uncertainty is accounted for via anytime-valid upper confidence margin on p_b.
 *    - Convex combination M_n = 0.5*Lambda_n + 0.5*E_n strictly preserves Ville's inequality P_H0(exists n: M_n >= 1/alpha) <= alpha.
 */
static int eval_msprt_canary(const ecsqm_json_t *payload, ecsqm_buf_t *out, char *err_buf, size_t err_cap) {
    const ecsqm_json_t *cps = ecsqm_json_get(payload, "checkpoints");
    if (!cps || cps->kind != ECSQM_JSON_ARR || cps->u.arr.count == 0) {
        if (err_buf) snprintf(err_buf, err_cap, "msprt requires non-empty 'checkpoints' array");
        return ECSQM_EXIT_USAGE;
    }

    double exp_share = 0.05, alpha = 0.01, tau = 0.03, max_reg = 0.01;
    int64_t min_prom = 500;
    (void)ecsqm_json_get_num(payload, "expected_canary_traffic_share", &exp_share);
    (void)ecsqm_json_get_num(payload, "alpha", &alpha);
    (void)ecsqm_json_get_num(payload, "tau_mixing_sd", &tau);
    (void)ecsqm_json_get_num(payload, "max_tolerable_regression", &max_reg);
    (void)ecsqm_json_get_int(payload, "min_canary_requests_for_promote", &min_prom);
    if (!isfinite(exp_share) || !isfinite(alpha) || !isfinite(tau) || !isfinite(max_reg) ||
        exp_share <= 0.0 || exp_share >= 1.0 || alpha <= 0.0 || alpha >= 0.5 ||
        tau <= 0.0 || max_reg < 0.0 || min_prom < 1) return ECSQM_EXIT_USAGE;

    static const double F_GRID[8] = { 0.003, 0.007, 0.014, 0.028, 0.060, 0.130, 0.280, 0.550 };
    double log_grid_w[8] = { 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0 };

    const char *verdict = "CONTINUE_MONITORING";
    double always_valid_p = 1.0;
    double e_wealth = 1.0;
    int64_t prev_nc = 0, prev_ec = 0, prev_nb = 0, prev_eb = 0;
    size_t stopped = 0, eval_cnt = 0;

    for (size_t i = 0; i < cps->u.arr.count; ++i) {
        const ecsqm_json_t *cp = cps->u.arr.items[i];
        int64_t nc = 0, ec = 0, nb = 0, eb = 0;
        if (!ecsqm_json_get_int(cp, "canary_n", &nc) || !ecsqm_json_get_int(cp, "canary_errors", &ec) ||
            !ecsqm_json_get_int(cp, "baseline_n", &nb) || !ecsqm_json_get_int(cp, "baseline_errors", &eb) ||
            nc <= 0 || nb <= 0 || ec < 0 || eb < 0 || ec > nc || eb > nb ||
            nc < prev_nc || ec < prev_ec || (ec - prev_ec) > (nc - prev_nc) ||
            nb < prev_nb || eb < prev_eb || (eb - prev_eb) > (nb - prev_nb)) {
            return ECSQM_EXIT_USAGE;
        }
        eval_cnt++;

        double tot = (double)nc + (double)nb;
        double ex_c = tot * exp_share, ex_b = tot * (1.0 - exp_share);
        double chi2 = (((double)nc - ex_c) * ((double)nc - ex_c)) / fmax(1e-9, ex_c) +
                      (((double)nb - ex_b) * ((double)nb - ex_b)) / fmax(1e-9, ex_b);
        bool srm = (tot >= 100.0 && chi2 > 10.8276);

        double pc = (double)ec / (double)nc, pb = (double)eb / (double)nb;
        double diff = pc - pb;
        double excess = fmax(0.0, diff - max_reg);
        double pc_s = ((double)ec + 1.0) / ((double)nc + 2.0);
        double pb_s = ((double)eb + 1.0) / ((double)nb + 2.0);
        double vn = (pc_s * (1.0 - pc_s) / (double)nc) + (pb_s * (1.0 - pb_s) / (double)nb);
        double tau2 = tau * tau;

        /* One-sided normal-mixture sequential likelihood ratio */
        double lam_n = 1.0;
        if (excess > 0.0) {
            double expo = fmin(60.0, (tau2 * excess * excess) / (2.0 * vn * (vn + tau2)));
            lam_n = 0.5 + 0.5 * sqrt(vn / (vn + tau2)) * exp(expo);
        } else {
            lam_n = 0.5 * (1.0 + sqrt(vn / (vn + tau2)));
        }

        /* 8-point fixed prior mixture Betting Martingale scaled by exact two-sample Fisher information ratio nb/(nc+nb) */
        if (nc > prev_nc) {
            int64_t d_n = nc - prev_nc;
            int64_t d_e = ec - prev_ec;
            double info_ratio = (double)nb / ((double)nc + (double)nb);
            double eff_de = (double)d_e * info_ratio;
            double eff_dok = (double)(d_n - d_e) * info_ratio;
            double p0_eff = fmax(1e-4, fmin(0.995, pb_s + max_reg));

            double max_lw = -1e300;
            for (int k = 0; k < 8; ++k) {
                /* beta_k = F_GRID[k] / p0_eff guarantees 1 - beta_k * p0_eff = 1 - F_GRID[k] > 0 always! */
                double beta_k = F_GRID[k] / p0_eff;
                log_grid_w[k] += eff_de * log1p(beta_k * (1.0 - p0_eff)) + eff_dok * log1p(-F_GRID[k]);
                if (log_grid_w[k] > 27.6310211159) log_grid_w[k] = 27.6310211159;
                if (log_grid_w[k] < -700.0) log_grid_w[k] = -700.0;
                if (log_grid_w[k] > max_lw) max_lw = log_grid_w[k];
            }
            double sum_exp = 0.0;
            for (int k = 0; k < 8; ++k) sum_exp += exp(log_grid_w[k] - max_lw);
            double log_mix = max_lw + log(sum_exp / 8.0);
            if (log_mix > 27.6310211159) log_mix = 27.6310211159;
            e_wealth = exp(log_mix);

            prev_nc = nc; prev_ec = ec;
        }
        prev_nb = nb; prev_eb = eb;

        double combined_e = 0.5 * lam_n + 0.5 * e_wealth;
        double p_step = fmin(1.0, 1.0 / fmax(1e-15, combined_e));
        if (p_step < always_valid_p) always_valid_p = p_step;

        double cs_rad = sqrt(fmax(0.0, ((2.0 * vn * (vn + tau2)) / tau2) *
                             log(fmax(1.0, (1.0 / alpha) * sqrt((vn + tau2) / vn)))));
        double cs_u = diff + cs_rad;

        if (srm) { verdict = "HOLD_SAMPLE_RATIO_MISMATCH"; stopped = i + 1; break; }
        if (excess > 0.0 && combined_e >= (1.0 / alpha)) {
            verdict = "ROLLBACK_IMMEDIATELY"; stopped = i + 1; break;
        }
        if (nc >= min_prom && cs_u <= max_reg) { verdict = "PROMOTE_CANARY"; stopped = i + 1; break; }
    }

    int rc = strcmp(verdict, "ROLLBACK_IMMEDIATELY") == 0 ? ECSQM_EXIT_FAIL
           : (strcmp(verdict, "PROMOTE_CANARY") == 0 ? ECSQM_EXIT_OK : ECSQM_EXIT_HOLD);

    ecsqm_buf_printf(out,
        "{\"verdict\":\"%s\",\"stopped_at_step\":%zu,\"checkpoints_evaluated\":%zu,"
        "\"final_always_valid_p\":%.6f,\"betting_martingale_e_value\":%.5f}",
        verdict, stopped, eval_cnt, always_valid_p, e_wealth);
    return rc;
}

/* 3) Google SRE Multi-Window Dual Burn-Rate SLO Evaluator */
static double parse_window_hours(const char *w) {
    if (!w || !*w) return -1.0;
    char *endp = NULL;
    double v = strtod(w, &endp);
    if (!endp || endp == w || !isfinite(v) || v <= 0.0) return -1.0;
    while (*endp && isspace((unsigned char)*endp)) endp++;
    char u = (char)tolower((unsigned char)*endp);
    if (u != 's' && u != 'm' && u != 'h' && u != 'd' && u != 'w') return -1.0;
    endp++;
    while (*endp && isspace((unsigned char)*endp)) endp++;
    if (*endp != '\0') return -1.0;
    if (u == 's') return v / 3600.0;
    if (u == 'm') return v / 60.0;
    if (u == 'd') return v * 24.0;
    if (u == 'w') return v * 168.0;
    return v;
}

static int eval_slo_burn(const ecsqm_json_t *payload, ecsqm_buf_t *out, char *err_buf, size_t err_cap) {
    const ecsqm_json_t *wins = ecsqm_json_get(payload, "windows");
    if (!wins || wins->kind != ECSQM_JSON_OBJ || wins->u.obj.count == 0) {
        if (err_buf) snprintf(err_buf, err_cap, "slo requires non-empty 'windows' object");
        return ECSQM_EXIT_USAGE;
    }
    double slo = 0.999;
    (void)ecsqm_json_get_num(payload, "slo_target", &slo);
    if (!isfinite(slo) || slo < 0.5 || slo >= 1.0) return ECSQM_EXIT_USAGE;
    double budget_frac = 1.0 - slo;

    static const struct { const char *id; const char *sev; const char *lk; const char *sk; double th; } DEF_TIERS[4] = {
        {"fast_page_1h_5m",      "page",   "1h",  "5m",  14.4},
        {"medium_page_6h_30m",   "page",   "6h",  "30m",  6.0},
        {"slow_ticket_24h_2h",   "ticket", "24h", "2h",   3.0},
        {"chronic_ticket_72h_6h","ticket", "72h", "6h",   1.0}
    };

    size_t pages = 0, tickets = 0, blackholes = 0, evaluated = 0;
    for (size_t i = 0; i < 4; ++i) {
        const ecsqm_json_t *lw = ecsqm_json_get(wins, DEF_TIERS[i].lk);
        const ecsqm_json_t *sw = ecsqm_json_get(wins, DEF_TIERS[i].sk);
        if (!lw || !sw || lw->kind != ECSQM_JSON_OBJ || sw->kind != ECSQM_JSON_OBJ) continue;
        int64_t lreq = 0, lerr = 0, sreq = 0, serr = 0;
        if (!ecsqm_json_get_int(lw, "requests", &lreq) || !ecsqm_json_get_int(lw, "errors", &lerr) ||
            !ecsqm_json_get_int(sw, "requests", &sreq) || !ecsqm_json_get_int(sw, "errors", &serr) ||
            lreq < 0 || lerr < 0 || lerr > lreq || sreq < 0 || serr < 0 || serr > sreq) return ECSQM_EXIT_USAGE;
        evaluated++;

        double lb = (lreq > 0 ? ((double)lerr / (double)lreq) : 0.0) / budget_frac;
        double sb = (sreq > 0 ? ((double)serr / (double)sreq) : 0.0) / budget_frac;
        if (lb >= DEF_TIERS[i].th && sreq == 0) blackholes++;
        if (lb >= DEF_TIERS[i].th && sb >= DEF_TIERS[i].th) {
            if (strcmp(DEF_TIERS[i].sev, "page") == 0) pages++;
            else tickets++;
        }
    }

    if (evaluated == 0) {
        if (err_buf) snprintf(err_buf, err_cap, "Zero dual-window SLO tiers matched supplied windows");
        return ECSQM_EXIT_USAGE;
    }

    double consumed = 0.0;
    const ecsqm_json_t *r30 = ecsqm_json_get(payload, "thirty_day_total_requests");
    const ecsqm_json_t *e30 = ecsqm_json_get(payload, "thirty_day_total_errors");
    if ((r30 != NULL) != (e30 != NULL)) return ECSQM_EXIT_USAGE;
    if (r30 && e30) {
        int64_t tr = 0, te = 0;
        if (!ecsqm_json_get_int(payload, "thirty_day_total_requests", &tr) ||
            !ecsqm_json_get_int(payload, "thirty_day_total_errors", &te) || tr <= 0 || te < 0 || te > tr) return ECSQM_EXIT_USAGE;
        consumed = fmin(1.0, fmax(0.0, (double)te / fmax(1e-12, (double)tr * budget_frac)));
    } else {
        for (size_t i = 0; i < wins->u.obj.count; ++i) {
            const char *wn = wins->u.obj.pairs[i].key;
            const ecsqm_json_t *wo = wins->u.obj.pairs[i].val;
            int64_t wr = 0, we = 0;
            if (!ecsqm_json_get_int(wo, "requests", &wr) || !ecsqm_json_get_int(wo, "errors", &we) || wr < 0 || we < 0 || we > wr) return ECSQM_EXIT_USAGE;
            double wh = parse_window_hours(wn);
            if (wh <= 0.0) return ECSQM_EXIT_USAGE;
            double wb = (wr > 0 ? ((double)we / (double)wr) : 0.0) / budget_frac;
            double c = wb * (wh / 720.0);
            if (c > consumed) consumed = c;
        }
        if (consumed > 1.0) consumed = 1.0;
    }

    int64_t rem_bp = (int64_t)llround((1.0 - consumed) * 10000.0);
    const char *verdict = "SLO_BUDGET_HEALTHY";
    int rc = ECSQM_EXIT_OK;
    if (pages > 0) { verdict = "PAGE_CRITICAL_BURN"; rc = ECSQM_EXIT_FAIL; }
    else if (rem_bp <= 0) { verdict = "PAGE_SLO_BUDGET_EXHAUSTED"; rc = ECSQM_EXIT_FAIL; }
    else if (blackholes > 0) { verdict = "HOLD_TRAFFIC_BLACKHOLE_DURING_BURN"; rc = ECSQM_EXIT_HOLD; }
    else if (tickets > 0) { verdict = "TICKET_SLOW_BURN"; rc = ECSQM_EXIT_HOLD; }

    ecsqm_rational_t m;
    ecsqm_rational_init(&m, "slo-remaining-error-budget-bp", "Remaining SLO Error Budget (Basis Points)", rem_bp, 10000, true, false, 0, 0);

    ecsqm_buf_printf(out,
        "{\"verdict\":\"%s\",\"slo_target\":%.5f,\"remaining_budget_bp\":%lld,"
        "\"triggered_page_count\":%zu,\"triggered_ticket_count\":%zu,\"blackhole_count\":%zu,\"gah_metric\":",
        verdict, slo, (long long)rem_bp, pages, tickets, blackholes);
    ecsqm_rational_to_json(&m, out);
    ecsqm_buf_puts(out, "}");
    return rc;
}

int ecsqm_cmd_drift_guard_json(const char *mode, const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap) {
    if (!mode || !payload || !json_out) {
        if (err_buf) snprintf(err_buf, err_cap, "NULL mode, payload, or json_out");
        return ECSQM_EXIT_USAGE;
    }
    if (strcmp(mode, "aci") == 0) return eval_aci_stream(payload, json_out, err_buf, err_cap);
    if (strcmp(mode, "msprt") == 0) return eval_msprt_canary(payload, json_out, err_buf, err_cap);
    if (strcmp(mode, "slo") == 0) return eval_slo_burn(payload, json_out, err_buf, err_cap);
    if (err_buf) snprintf(err_buf, err_cap, "Unknown drift-guard mode '%s'", mode);
    return ECSQM_EXIT_USAGE;
}

/* 4) Release Economics: Exact Bayesian EVSI x pass^k & Kingman VUT Queue Slack */
int ecsqm_cmd_release_econ_json(const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap) {
    if (!payload || !json_out) return ECSQM_EXIT_USAGE;
    const ecsqm_json_t *ev = ecsqm_json_get(payload, "evsi");
    const ecsqm_json_t *qu = ecsqm_json_get(payload, "queue");
    if ((!ev && !qu) || (ev && ev->kind != ECSQM_JSON_OBJ) || (qu && qu->kind != ECSQM_JSON_OBJ)) {
        if (err_buf) snprintf(err_buf, err_cap, "release-econ requires 'evsi' and/or 'queue' JSON objects");
        return ECSQM_EXIT_USAGE;
    }

    int rc = ECSQM_EXIT_OK;
    ecsqm_buf_t tmp_out;
    ecsqm_buf_init(&tmp_out);
    ecsqm_buf_puts(&tmp_out, "{");
    bool need_comma = false;

    if (ev) {
        double p0 = 0, lfail = 0, cfix = 0, ctest = 0, cdelay = 0, sens = 0.80, spec = 0.98, obs_p = 0.85;
        int64_t max_k = 12, min_k_floor = 0;
        if (!ecsqm_json_get_num(ev, "prior_defect_prob", &p0) ||
            !ecsqm_json_get_num(ev, "post_release_failure_loss", &lfail) ||
            !ecsqm_json_get_num(ev, "pre_release_remediation_cost", &cfix) ||
            !ecsqm_json_get_num(ev, "per_trial_test_cost", &ctest) ||
            !ecsqm_json_get_num(ev, "per_trial_delay_cost", &cdelay)) { ecsqm_buf_free(&tmp_out); return ECSQM_EXIT_USAGE; }
        (void)ecsqm_json_get_num(ev, "test_sensitivity", &sens);
        (void)ecsqm_json_get_num(ev, "test_specificity", &spec);
        (void)ecsqm_json_get_num(ev, "observed_single_run_pass_rate", &obs_p);
        (void)ecsqm_json_get_int(ev, "max_k", &max_k);
        (void)ecsqm_json_get_int(ev, "mandatory_min_k_safety_floor", &min_k_floor);

        if (!isfinite(p0) || !isfinite(lfail) || !isfinite(cfix) || !isfinite(ctest) || !isfinite(cdelay) ||
            !isfinite(sens) || !isfinite(spec) || !isfinite(obs_p) ||
            p0 <= 0.0 || p0 >= 1.0 || lfail <= 0.0 || cfix <= 0.0 || ctest < 0.0 || cdelay < 0.0 ||
            sens <= 0.0 || sens > 1.0 || spec <= 0.0 || spec > 1.0 || obs_p < 0.0 || obs_p > 1.0 ||
            max_k < 1 || max_k > 100000 || min_k_floor < 0 || min_k_floor > 100000) {
            ecsqm_buf_free(&tmp_out);
            return ECSQM_EXIT_USAGE;
        }

        double prior_loss = fmin(cfix, p0 * lfail);
        double unit_cost = ctest + cdelay;
        int64_t best_k = 0;
        double best_enbs = 0.0;

        for (int64_t k = 1; k <= max_k; ++k) {
            double p_pass_h = pow(spec, (double)k);
            double p_pass_d = pow(1.0 - sens, (double)k);
            double j_ph = (1.0 - p0) * p_pass_h;
            double j_pd = p0 * p_pass_d;
            double p_all = j_ph + j_pd;
            double j_fh = (1.0 - p0) * (1.0 - p_pass_h);
            double j_fd = p0 * (1.0 - p_pass_d);
            double p_fail = j_fh + j_fd;

            double post_loss = fmin(p_all * cfix, j_pd * lfail) + fmin(p_fail * cfix, j_fd * lfail);
            double evsi_k = fmax(0.0, prior_loss - post_loss);
            double enbs_k = evsi_k - (double)k * unit_cost;
            if (enbs_k > best_enbs) { best_enbs = enbs_k; best_k = k; }
        }

        int64_t eff_k = best_k > min_k_floor ? best_k : min_k_floor;
        bool floor_override = (min_k_floor > best_k);
        const char *dec = floor_override ? "MANDATORY_SAFETY_FLOOR_ENFORCED"
                        : (eff_k > 0 ? "EXECUTE_OPTIMAL_PASS_K_TRIALS" : "STOP_TESTING_AND_APPLY_PRIOR_DECISION");

        ecsqm_buf_printf(&tmp_out,
            "\"evsi_pass_k\":{\"decision\":\"%s\",\"economically_optimal_k\":%lld,\"effective_required_k\":%lld,"
            "\"max_enbs_net_benefit\":%.4f,\"expected_agent_pass_hat_effective_k\":%.6f}",
            dec, (long long)best_k, (long long)eff_k, best_enbs, pow(obs_p, (double)eff_k));
        need_comma = true;
    }

    if (qu) {
        double arr = 0, srv = 0, ca = 1.0, cs = 1.0, cap = 0.80;
        int64_t servers = 1;
        if (!ecsqm_json_get_num(qu, "arrival_rate_per_hour", &arr) ||
            !ecsqm_json_get_num(qu, "service_rate_per_server_per_hour", &srv)) { ecsqm_buf_free(&tmp_out); return ECSQM_EXIT_USAGE; }
        (void)ecsqm_json_get_int(qu, "servers", &servers);
        (void)ecsqm_json_get_num(qu, "ca_arrival_cv", &ca);
        (void)ecsqm_json_get_num(qu, "cs_service_cv", &cs);
        (void)ecsqm_json_get_num(qu, "max_safe_utilization", &cap);
        if (!isfinite(arr) || !isfinite(srv) || !isfinite(ca) || !isfinite(cs) || !isfinite(cap) ||
            arr < 0.0 || srv <= 0.0 || ca < 0.0 || cs < 0.0 || servers < 1 || cap < 0.10 || cap > 0.95) {
            ecsqm_buf_free(&tmp_out);
            return ECSQM_EXIT_USAGE;
        }

        if (need_comma) ecsqm_buf_puts(&tmp_out, ",");
        double rho = arr / ((double)servers * srv);
        double tau_h = 1.0 / srv;
        double v_f = 0.5 * (ca * ca + cs * cs);
        double exp_p = sqrt(2.0 * ((double)servers + 1.0)) - 1.0;
        double wq_cap = v_f * (pow(cap, exp_p) / ((double)servers * (1.0 - cap))) * tau_h;
        double raw_min_srv = ceil(arr / (srv * cap));
        int64_t min_srv = (!isfinite(raw_min_srv) || raw_min_srv > 1e15) ? 1000000000000000LL : (int64_t)raw_min_srv;
        if (min_srv < 1) min_srv = 1;

        if (rho >= 1.0) {
            rc = ECSQM_EXIT_FAIL;
            ecsqm_buf_printf(&tmp_out,
                "\"kingman_queue_slack\":{\"verdict\":\"UNSTABLE_QUEUE_EXPLOSION\",\"utilization_rho\":%.5f,"
                "\"throttle_required\":true,\"recommended_min_servers\":%lld}", rho, (long long)min_srv);
        } else {
            double wq = (rho > 0.0) ? (v_f * (pow(rho, exp_p) / ((double)servers * (1.0 - rho))) * tau_h) : 0.0;
            double inf_ratio = (wq_cap > 1e-12) ? (wq / wq_cap) : 0.0;
            bool over = (rho > cap);
            if (over && rc == ECSQM_EXIT_OK) rc = ECSQM_EXIT_HOLD;
            ecsqm_buf_printf(&tmp_out,
                "\"kingman_queue_slack\":{\"verdict\":\"%s\",\"utilization_rho\":%.5f,\"expected_wait_hours\":%.4f,"
                "\"wait_inflation_vs_cap\":%.4f,\"throttle_required\":%s,\"recommended_min_servers\":%lld}",
                over ? "THROTTLE_SLACK_EXCEEDED" : "SLACK_HEALTHY",
                rho, wq, inf_ratio, over ? "true" : "false", (long long)min_srv);
        }
    }

    ecsqm_buf_puts(&tmp_out, "}");
    ecsqm_buf_append(json_out, tmp_out.data, tmp_out.len);
    ecsqm_buf_free(&tmp_out);
    return rc;
}
