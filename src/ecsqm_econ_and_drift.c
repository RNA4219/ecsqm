/*
 * SPDX-License-Identifier: LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 R_N_A (Original developer: RNA4219)
 *
 * Stage 6 (C11 Native + P0-3 Sliding-Window ACI + Two-Sample Grid-Mixture Betting e-Process):
 *   - Sliding-Window Calibration Buffer Adaptive Conformal Inference (`drift-guard aci`)
 *   - Binomial-KL SRM-Guarded Always-Valid Two-Sample Normal-Mixture mSPRT + Pooled-Variance
 *     8-Grid Mixture Betting Martingale e-Process (`drift-guard msprt`)
 *   - Google SRE Multi-Window Dual Burn-Rate SLO Evaluator with Nested Monotonicity & Blackhole Guard (`drift-guard slo`)
 *   - Exact Bayesian EVSI x pass^k Optimal Stopping & Log-Space Kingman VUT / Allen-Cunneen Queue Slack (`release-econ`)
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

#define ECSQM_POS_INF (HUGE_VAL)

static int cmp_doubles_asc(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x < y) ? -1 : (x > y ? 1 : 0);
}

static bool get_opt_num_strict(const ecsqm_json_t *obj, const char *key, double *out) {
    if (!ecsqm_json_get(obj, key)) return true;
    return ecsqm_json_get_num(obj, key, out);
}

static bool get_opt_int_strict(const ecsqm_json_t *obj, const char *key, int64_t *out) {
    if (!ecsqm_json_get(obj, key)) return true;
    return ecsqm_json_get_int(obj, key, out);
}

static bool get_opt_bool_strict(const ecsqm_json_t *obj, const char *key, bool *out) {
    if (!ecsqm_json_get(obj, key)) return true;
    return ecsqm_json_get_bool_strict(obj, key, out);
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

    double target_alpha = 0.10, gamma = 0.02, max_esc_rate = 0.50;
    int64_t max_set = 1, win_cap = 250;
    bool enable_sliding = true;
    if (!get_opt_num_strict(payload, "target_alpha", &target_alpha) ||
        !get_opt_num_strict(payload, "step_size_gamma", &gamma) ||
        !get_opt_num_strict(payload, "max_escalation_rate", &max_esc_rate) ||
        !get_opt_int_strict(payload, "max_set_size", &max_set) ||
        !get_opt_int_strict(payload, "sliding_window_size", &win_cap) ||
        !get_opt_bool_strict(payload, "sliding_calibration_update", &enable_sliding)) {
        if (err_buf) snprintf(err_buf, err_cap, "aci optional parameters have invalid types");
        return ECSQM_EXIT_USAGE;
    }
    if (!isfinite(target_alpha) || !isfinite(gamma) || !isfinite(max_esc_rate) ||
        target_alpha <= 0.0 || target_alpha >= 1.0 ||
        gamma <= 0.0 || gamma > 1.0 ||
        max_esc_rate <= 0.0 || max_esc_rate >= 1.0 ||
        max_set < 1 || max_set > 100000 || win_cap < 10 || win_cap > 1000000) {
        if (err_buf) snprintf(err_buf, err_cap, "aci hyperparameters out of valid range");
        return ECSQM_EXIT_USAGE;
    }

    size_t init_n = cal_arr->u.arr.count;
    size_t buf_cap = (size_t)win_cap;
    if (buf_cap > SIZE_MAX / sizeof(double)) return ECSQM_EXIT_USAGE;
    double *ring   = (double *)malloc(buf_cap * sizeof(double));
    double *sorted = (double *)malloc(buf_cap * sizeof(double));
    if (!ring || !sorted) { free(ring); free(sorted); return ECSQM_EXIT_FAIL; }

    size_t cur_n = init_n > buf_cap ? buf_cap : init_n;
    for (size_t i = 0; i < cur_n; ++i) {
        const ecsqm_json_t *it = cal_arr->u.arr.items[init_n - cur_n + i];
        if (!it || (it->kind != ECSQM_JSON_INT && (it->kind != ECSQM_JSON_FLOAT || !isfinite(it->u.f)))) {
            free(ring); free(sorted);
            if (err_buf) snprintf(err_buf, err_cap, "Non-finite calibration nonconformity score");
            return ECSQM_EXIT_USAGE;
        }
        double v = (it->kind == ECSQM_JSON_INT) ? (double)it->u.i : it->u.f;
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
        if (!ev || ev->kind != ECSQM_JSON_OBJ) {
            free(ring); free(sorted);
            if (err_buf) snprintf(err_buf, err_cap, "events[%zu] must be a JSON object", t);
            return ECSQM_EXIT_USAGE;
        }
        const ecsqm_json_t *cands = ecsqm_json_get(ev, "candidates");
        const char *true_lbl = ecsqm_json_get_str(ev, "true_label", "");
        if (!*true_lbl || !cands || cands->kind != ECSQM_JSON_OBJ || cands->u.obj.count == 0) {
            free(ring); free(sorted);
            if (err_buf) snprintf(err_buf, err_cap, "events[%zu] requires non-empty true_label and candidates object", t);
            return ECSQM_EXIT_USAGE;
        }

        double q_t = ECSQM_POS_INF;
        bool degen = false;
        if (!isfinite(alpha_t) || alpha_t <= 0.0) { q_t = ECSQM_POS_INF; degen = true; }
        else if (alpha_t >= 1.0) { q_t = -ECSQM_POS_INF; }
        else {
            double raw_rank = ceil((double)(cur_n + 1) * (1.0 - alpha_t));
            if (!isfinite(raw_rank) || raw_rank > (double)cur_n) { q_t = ECSQM_POS_INF; degen = true; }
            else if (raw_rank < 1.0) { q_t = -ECSQM_POS_INF; }
            else { q_t = sorted[(size_t)raw_rank - 1]; }
        }

        size_t set_sz = 0;
        bool covered = false;
        bool found_true = false;
        double true_score = 0.0;
        for (size_t k = 0; k < cands->u.obj.count; ++k) {
            const char *lbl = cands->u.obj.pairs[k].key;
            const ecsqm_json_t *sv = cands->u.obj.pairs[k].val;
            if (!sv || (sv->kind != ECSQM_JSON_INT && (sv->kind != ECSQM_JSON_FLOAT || !isfinite(sv->u.f)))) {
                free(ring); free(sorted);
                if (err_buf) snprintf(err_buf, err_cap, "Non-finite candidate score in events[%zu]", t);
                return ECSQM_EXIT_USAGE;
            }
            double sc = (sv->kind == ECSQM_JSON_INT) ? (double)sv->u.i : sv->u.f;
            if (sc <= q_t) {
                set_sz++;
                if (strcmp(lbl, true_lbl) == 0) covered = true;
            }
            if (strcmp(lbl, true_lbl) == 0) {
                found_true = true;
                true_score = sc;
            }
        }
        if (!found_true) {
            free(ring); free(sorted);
            if (err_buf) snprintf(err_buf, err_cap, "events[%zu] true_label '%s' missing from candidates", t, true_lbl);
            return ECSQM_EXIT_USAGE;
        }

        if (covered) covered_cnt++;
        if (degen || set_sz == 0 || (int64_t)set_sz > max_set) escalated_cnt++;

        double err_t = covered ? 0.0 : 1.0;
        alpha_t += gamma * (target_alpha - err_t);
        if (alpha_t < -gamma) alpha_t = -gamma;
        if (alpha_t > 1.0 + gamma) alpha_t = 1.0 + gamma;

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
    bool healthy = (emp_cov >= min_cov && esc_rate <= max_esc_rate);

    ecsqm_rational_t m;
    ecsqm_rational_init(&m, "aci-empirical-coverage", "ACI Empirical Coverage Rate", (int64_t)covered_cnt, (int64_t)T, true, false, 0, 0);

    ecsqm_buf_t tmp;
    ecsqm_buf_init(&tmp);
    bool ok = ecsqm_buf_printf(&tmp,
        "{\"verdict\":\"%s\",\"n_stream_events\":%zu,\"target_coverage\":%.5f,\"empirical_coverage\":%.5f,"
        "\"escalation_rate\":%.5f,\"final_alpha_t\":%.6f,\"coverage_healthy\":%s,\"gah_coverage_metric\":",
        healthy ? "ACI_COVERAGE_HEALTHY" : "HOLD_COVERAGE_DRIFT",
        T, 1.0 - target_alpha, emp_cov, esc_rate, alpha_t, healthy ? "true" : "false") &&
        ecsqm_rational_to_json(&m, &tmp) &&
        ecsqm_buf_puts(&tmp, "}") &&
        ecsqm_buf_append(out, tmp.data, tmp.len);
    ecsqm_buf_free(&tmp);
    if (!ok) return ECSQM_EXIT_FAIL;
    return healthy ? ECSQM_EXIT_OK : ECSQM_EXIT_HOLD;
}

/* 2) Binomial-KL SRM-Guarded Always-Valid Two-Sample mSPRT + Pooled-Variance 8-Grid Mixture Betting Martingale */
static int eval_msprt_canary(const ecsqm_json_t *payload, ecsqm_buf_t *out, char *err_buf, size_t err_cap) {
    const ecsqm_json_t *cps = ecsqm_json_get(payload, "checkpoints");
    if (!cps || cps->kind != ECSQM_JSON_ARR || cps->u.arr.count == 0) {
        if (err_buf) snprintf(err_buf, err_cap, "msprt requires non-empty 'checkpoints' array");
        return ECSQM_EXIT_USAGE;
    }

    double exp_share = 0.05, alpha = 0.01, tau = 0.03, max_reg = 0.01;
    int64_t min_prom = 500;
    if (!get_opt_num_strict(payload, "expected_canary_traffic_share", &exp_share) ||
        !get_opt_num_strict(payload, "alpha", &alpha) ||
        !get_opt_num_strict(payload, "tau_mixing_sd", &tau) ||
        !get_opt_num_strict(payload, "max_tolerable_regression", &max_reg) ||
        !get_opt_int_strict(payload, "min_canary_requests_for_promote", &min_prom)) {
        if (err_buf) snprintf(err_buf, err_cap, "msprt optional parameters have invalid types");
        return ECSQM_EXIT_USAGE;
    }
    if (!isfinite(exp_share) || !isfinite(alpha) || !isfinite(tau) || !isfinite(max_reg) ||
        exp_share <= 0.0 || exp_share >= 1.0 || alpha < 1e-12 || alpha >= 0.5 ||
        tau < 1e-6 || tau > 10.0 || max_reg < 0.0 || max_reg >= 1.0 || min_prom < 1) {
        if (err_buf) snprintf(err_buf, err_cap, "msprt hyperparameters out of valid domain");
        return ECSQM_EXIT_USAGE;
    }

    static const double F_GRID[8] = { 0.003, 0.007, 0.014, 0.028, 0.060, 0.130, 0.280, 0.550 };
    double log_grid_w[8] = { 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0 };

    const char *verdict = "CONTINUE_MONITORING";
    double always_valid_p = 1.0;
    double e_wealth = 1.0;
    int64_t prev_nc = 0, prev_ec = 0, prev_nb = 0, prev_eb = 0;
    size_t stopped = 0, eval_cnt = 0, promote_candidate_step = 0;
    bool last_cp_promote_eligible = false;

    for (size_t i = 0; i < cps->u.arr.count; ++i) {
        const ecsqm_json_t *cp = cps->u.arr.items[i];
        if (!cp || cp->kind != ECSQM_JSON_OBJ) {
            if (err_buf) snprintf(err_buf, err_cap, "checkpoints[%zu] must be a JSON object", i);
            return ECSQM_EXIT_USAGE;
        }
        int64_t nc = 0, ec = 0, nb = 0, eb = 0;
        if (!ecsqm_json_get_int(cp, "canary_n", &nc) || !ecsqm_json_get_int(cp, "canary_errors", &ec) ||
            !ecsqm_json_get_int(cp, "baseline_n", &nb) || !ecsqm_json_get_int(cp, "baseline_errors", &eb) ||
            nc <= 0 || nb <= 0 || nc > INT64_MAX - nb || ec < 0 || eb < 0 || ec > nc || eb > nb ||
            nc < prev_nc || ec < prev_ec || (ec - prev_ec) > (nc - prev_nc) ||
            nb < prev_nb || eb < prev_eb || (eb - prev_eb) > (nb - prev_nb)) {
            if (err_buf) snprintf(err_buf, err_cap, "Non-monotonic or invalid cumulative counts at checkpoints[%zu]", i);
            return ECSQM_EXIT_USAGE;
        }
        eval_cnt++;

        /* Exact Binomial KL likelihood-ratio G-test for Sample Ratio Mismatch BEFORE e-wealth mutation */
        double tot = (double)nc + (double)nb;
        double s_hat = (double)nc / tot;
        double kl = (s_hat > 0.0 ? s_hat * log(s_hat / exp_share) : 0.0) +
                    (s_hat < 1.0 ? (1.0 - s_hat) * log((1.0 - s_hat) / (1.0 - exp_share)) : 0.0);
        double g2 = 2.0 * tot * fmax(0.0, kl);
        if (tot >= 20.0 && g2 > 13.8155) {
            verdict = "HOLD_SAMPLE_RATIO_MISMATCH";
            stopped = i + 1;
            promote_candidate_step = 0;
            break;
        }

        double pc = (double)ec / (double)nc, pb = (double)eb / (double)nb;
        double diff = pc - pb;
        double excess = fmax(0.0, diff - max_reg);
        double pc_s = ((double)ec + 1.0) / ((double)nc + 2.0);
        double qc_s = ((double)(nc - ec) + 1.0) / ((double)nc + 2.0);
        double pb_s = ((double)eb + 1.0) / ((double)nb + 2.0);
        double qb_s = ((double)(nb - eb) + 1.0) / ((double)nb + 2.0);
        double p_pool = ((double)ec + (double)eb + 1.0) / ((double)nc + (double)nb + 2.0);
        double q_pool = ((double)(nc - ec) + (double)(nb - eb) + 1.0) / ((double)nc + (double)nb + 2.0);
        double vn_unpooled = (pc_s * qc_s / (double)nc) + (pb_s * qb_s / (double)nb);
        double vn_pooled   = p_pool * q_pool * (1.0 / (double)nc + 1.0 / (double)nb);
        double vn_floor    = 1.0 / ((double)nc * ((double)nc + 2.0)) + 1.0 / ((double)nb * ((double)nb + 2.0));
        double vn = fmax(vn_floor, fmax(vn_unpooled, vn_pooled));
        double tau2 = tau * tau;

        double lam_n = 1.0;
        if (excess > 0.0) {
            double expo = fmin(60.0, (tau2 * excess * excess) / (2.0 * vn * (vn + tau2)));
            lam_n = 0.5 + 0.5 * sqrt(vn / (vn + tau2)) * exp(expo);
        } else {
            lam_n = 0.5 * (1.0 + sqrt(vn / (vn + tau2)));
        }

        if (nc > prev_nc) {
            int64_t d_n = nc - prev_nc;
            int64_t d_e = ec - prev_ec;
            double info_ratio = (double)nb / ((double)nc + (double)nb);
            double eff_de = (double)d_e * info_ratio;
            double eff_dok = (double)(d_n - d_e) * info_ratio;
            /* Predictable pre-step baseline when available; small-nb finite-sample guard otherwise */
            double base_ref = (prev_nb > 0)
                            ? (((double)prev_eb + 1.0) / ((double)prev_nb + 2.0))
                            : (pb_s + (nb < 100 ? (0.5 / (double)(nb + 2)) : 0.0));
            double p0_eff = fmax(1e-4, fmin(0.995, base_ref + max_reg));

            double max_lw = -1e300;
            for (int k = 0; k < 8; ++k) {
                double beta_k = F_GRID[k] / p0_eff;
                log_grid_w[k] += eff_de * log1p(beta_k * (1.0 - p0_eff)) + eff_dok * log1p(-F_GRID[k]);
                if (log_grid_w[k] > 700.0) log_grid_w[k] = 700.0;
                if (log_grid_w[k] < -700.0) log_grid_w[k] = -700.0;
                if (log_grid_w[k] > max_lw) max_lw = log_grid_w[k];
            }
            double sum_exp = 0.0;
            for (int k = 0; k < 8; ++k) sum_exp += exp(log_grid_w[k] - max_lw);
            double log_mix = max_lw + log(sum_exp / 8.0);
            if (log_mix > 700.0) log_mix = 700.0;
            e_wealth = exp(log_mix);

            prev_nc = nc;
            prev_ec = ec;
        }
        prev_nb = nb;
        prev_eb = eb;

        double combined_e = 0.5 * lam_n + 0.5 * e_wealth;
        double p_step = fmin(1.0, 1.0 / fmax(1e-15, combined_e));
        if (p_step < always_valid_p) always_valid_p = p_step;

        double cs_rad = sqrt(fmax(0.0, ((2.0 * vn * (vn + tau2)) / tau2) *
                             log(fmax(1.0, (1.0 / alpha) * sqrt((vn + tau2) / vn)))));
        double cs_u = diff + cs_rad;

        if (excess > 0.0 && combined_e >= (1.0 / alpha)) {
            verdict = "ROLLBACK_IMMEDIATELY";
            stopped = i + 1;
            promote_candidate_step = 0;
            break;
        }
        last_cp_promote_eligible = (nc >= min_prom && cs_u <= max_reg);
        if (last_cp_promote_eligible && promote_candidate_step == 0) {
            promote_candidate_step = i + 1;
        }
    }

    if (strcmp(verdict, "CONTINUE_MONITORING") == 0 && promote_candidate_step > 0 && last_cp_promote_eligible) {
        verdict = "PROMOTE_CANARY";
        stopped = promote_candidate_step;
    }

    int rc = strcmp(verdict, "ROLLBACK_IMMEDIATELY") == 0 ? ECSQM_EXIT_FAIL
           : (strcmp(verdict, "PROMOTE_CANARY") == 0 ? ECSQM_EXIT_OK : ECSQM_EXIT_HOLD);

    if (!ecsqm_buf_printf(out,
        "{\"verdict\":\"%s\",\"stopped_at_step\":%zu,\"checkpoints_evaluated\":%zu,"
        "\"final_always_valid_p\":%.6f,\"betting_martingale_e_value\":%.5f}",
        verdict, stopped, eval_cnt, always_valid_p, e_wealth)) {
        return ECSQM_EXIT_FAIL;
    }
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
    double hrs = v;
    if (u == 's') hrs = v / 3600.0;
    else if (u == 'm') hrs = v / 60.0;
    else if (u == 'd') hrs = v * 24.0;
    else if (u == 'w') hrs = v * 168.0;
    if (!isfinite(hrs) || hrs <= 0.0 || hrs > 720.0) return -1.0;
    return hrs;
}

static int eval_slo_burn(const ecsqm_json_t *payload, ecsqm_buf_t *out, char *err_buf, size_t err_cap) {
    const ecsqm_json_t *wins = ecsqm_json_get(payload, "windows");
    if (!wins || wins->kind != ECSQM_JSON_OBJ || wins->u.obj.count == 0) {
        if (err_buf) snprintf(err_buf, err_cap, "slo requires non-empty 'windows' object");
        return ECSQM_EXIT_USAGE;
    }
    double slo = 0.999;
    if (!get_opt_num_strict(payload, "slo_target", &slo) || !isfinite(slo) || slo < 0.5 || slo > 0.999999) {
        if (err_buf) snprintf(err_buf, err_cap, "slo_target must be finite number in [0.5, 0.999999]");
        return ECSQM_EXIT_USAGE;
    }
    long double budget_frac = 1.0L - (long double)slo;
    const long double BURN_EPS = 1e-9L;

    const ecsqm_json_t *r30 = ecsqm_json_get(payload, "thirty_day_total_requests");
    const ecsqm_json_t *e30 = ecsqm_json_get(payload, "thirty_day_total_errors");
    if ((r30 != NULL) != (e30 != NULL)) {
        if (err_buf) snprintf(err_buf, err_cap, "thirty_day_total_requests and thirty_day_total_errors must be provided together");
        return ECSQM_EXIT_USAGE;
    }
    int64_t tr30 = 0, te30 = 0;
    bool has_30d = (r30 && e30);
    if (has_30d) {
        if (!ecsqm_json_get_int(payload, "thirty_day_total_requests", &tr30) ||
            !ecsqm_json_get_int(payload, "thirty_day_total_errors", &te30) ||
            tr30 <= 0 || te30 < 0 || te30 > tr30) {
            if (err_buf) snprintf(err_buf, err_cap, "Invalid thirty_day_total_requests/errors");
            return ECSQM_EXIT_USAGE;
        }
    }

    /* Validate all supplied windows up front (no silent skipping of malformed window objects!) */
    double max_win_consumed = 0.0;
    int64_t max_win_requests = 0;
    for (size_t i = 0; i < wins->u.obj.count; ++i) {
        const char *wn = wins->u.obj.pairs[i].key;
        const ecsqm_json_t *wo = wins->u.obj.pairs[i].val;
        double wh = parse_window_hours(wn);
        int64_t wr = 0, we = 0;
        if (wh <= 0.0 || !wo || wo->kind != ECSQM_JSON_OBJ ||
            !ecsqm_json_get_int(wo, "requests", &wr) || !ecsqm_json_get_int(wo, "errors", &we) ||
            wr < 0 || we < 0 || we > wr ||
            (has_30d && (wr > tr30 || we > te30))) {
            if (err_buf) snprintf(err_buf, err_cap, "Malformed or inconsistent SLO window '%s'", wn ? wn : "");
            return ECSQM_EXIT_USAGE;
        }
        if (wr > max_win_requests) max_win_requests = wr;
        long double wb = (wr > 0 ? ((long double)we / (long double)wr) : 0.0L) / budget_frac;
        double c = (double)(wb * ((long double)wh / 720.0L));
        if (c > max_win_consumed) max_win_consumed = c;
    }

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
        if (!lw || !sw) continue;
        int64_t lreq = 0, lerr = 0, sreq = 0, serr = 0;
        ecsqm_json_get_int(lw, "requests", &lreq);
        ecsqm_json_get_int(lw, "errors", &lerr);
        ecsqm_json_get_int(sw, "requests", &sreq);
        ecsqm_json_get_int(sw, "errors", &serr);
        /* Short window is nested inside long window on the same rolling clock */
        if (sreq > lreq || serr > lerr) {
            if (err_buf) snprintf(err_buf, err_cap, "Short SLO window '%s' exceeds enclosing long window '%s'", DEF_TIERS[i].sk, DEF_TIERS[i].lk);
            return ECSQM_EXIT_USAGE;
        }
        evaluated++;

        long double lb = (lreq > 0 ? ((long double)lerr / (long double)lreq) : 0.0L) / budget_frac;
        long double sb = (sreq > 0 ? ((long double)serr / (long double)sreq) : 0.0L) / budget_frac;
        long double th = (long double)DEF_TIERS[i].th;
        if (lb + BURN_EPS >= th && sreq == 0) blackholes++;
        if (lb + BURN_EPS >= th && sb + BURN_EPS >= th) {
            if (strcmp(DEF_TIERS[i].sev, "page") == 0) pages++;
            else tickets++;
        }
    }

    if (evaluated == 0) {
        if (err_buf) snprintf(err_buf, err_cap, "Zero dual-window SLO tiers matched supplied windows");
        return ECSQM_EXIT_USAGE;
    }

    /* Zero total traffic across all evaluated windows is a complete telemetry/traffic blackhole */
    if (max_win_requests == 0) blackholes++;

    double consumed = max_win_consumed;
    if (has_30d) {
        double c30 = (double)((long double)te30 / fmaxl(1e-12L, (long double)tr30 * budget_frac));
        if (c30 > consumed) consumed = c30;
    }
    bool budget_exhausted = (consumed >= 1.0 - 1e-9);
    if (consumed > 1.0) consumed = 1.0;
    if (consumed < 0.0) consumed = 0.0;

    int64_t rem_bp = budget_exhausted ? 0 : (int64_t)floor((1.0 - consumed) * 10000.0 + 1e-9);
    if (rem_bp <= 0) {
        rem_bp = 0;
        budget_exhausted = true;
    }

    const char *verdict = "SLO_BUDGET_HEALTHY";
    int rc = ECSQM_EXIT_OK;
    if (pages > 0) { verdict = "PAGE_CRITICAL_BURN"; rc = ECSQM_EXIT_FAIL; }
    else if (budget_exhausted) { verdict = "PAGE_SLO_BUDGET_EXHAUSTED"; rc = ECSQM_EXIT_FAIL; }
    else if (blackholes > 0) { verdict = "HOLD_TRAFFIC_BLACKHOLE_DURING_BURN"; rc = ECSQM_EXIT_HOLD; }
    else if (tickets > 0) { verdict = "TICKET_SLOW_BURN"; rc = ECSQM_EXIT_HOLD; }

    ecsqm_rational_t m;
    ecsqm_rational_init(&m, "slo-remaining-error-budget-bp", "Remaining SLO Error Budget (Basis Points)", rem_bp, 10000, true, false, 0, 0);

    ecsqm_buf_t tmp;
    ecsqm_buf_init(&tmp);
    bool ok = ecsqm_buf_printf(&tmp,
        "{\"verdict\":\"%s\",\"slo_target\":%.5f,\"remaining_budget_bp\":%lld,"
        "\"triggered_page_count\":%zu,\"triggered_ticket_count\":%zu,\"blackhole_count\":%zu,\"gah_metric\":",
        verdict, slo, (long long)rem_bp, pages, tickets, blackholes) &&
        ecsqm_rational_to_json(&m, &tmp) &&
        ecsqm_buf_puts(&tmp, "}") &&
        ecsqm_buf_append(out, tmp.data, tmp.len);
    ecsqm_buf_free(&tmp);
    if (!ok) return ECSQM_EXIT_FAIL;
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
    if (!payload || !json_out) {
        if (err_buf) snprintf(err_buf, err_cap, "NULL payload or json_out");
        return ECSQM_EXIT_USAGE;
    }
    const ecsqm_json_t *ev = ecsqm_json_get(payload, "evsi");
    const ecsqm_json_t *qu = ecsqm_json_get(payload, "queue");
    if ((!ev && !qu) || (ev && ev->kind != ECSQM_JSON_OBJ) || (qu && qu->kind != ECSQM_JSON_OBJ)) {
        if (err_buf) snprintf(err_buf, err_cap, "release-econ requires 'evsi' and/or 'queue' JSON objects");
        return ECSQM_EXIT_USAGE;
    }

    int rc = ECSQM_EXIT_OK;
    ecsqm_buf_t tmp_out;
    ecsqm_buf_init(&tmp_out);
    bool buf_ok = ecsqm_buf_puts(&tmp_out, "{");
    bool need_comma = false;

    if (ev) {
        double p0 = 0, lfail = 0, cfix = 0, ctest = 0, cdelay = 0, sens = 0.80, spec = 0.98, obs_p = 0.85;
        int64_t max_k = 12, min_k_floor = 0;
        if (!ecsqm_json_get_num(ev, "prior_defect_prob", &p0) ||
            !ecsqm_json_get_num(ev, "post_release_failure_loss", &lfail) ||
            !ecsqm_json_get_num(ev, "pre_release_remediation_cost", &cfix) ||
            !ecsqm_json_get_num(ev, "per_trial_test_cost", &ctest) ||
            !ecsqm_json_get_num(ev, "per_trial_delay_cost", &cdelay) ||
            !get_opt_num_strict(ev, "test_sensitivity", &sens) ||
            !get_opt_num_strict(ev, "test_specificity", &spec) ||
            !get_opt_num_strict(ev, "observed_single_run_pass_rate", &obs_p) ||
            !get_opt_int_strict(ev, "max_k", &max_k) ||
            !get_opt_int_strict(ev, "mandatory_min_k_safety_floor", &min_k_floor)) {
            ecsqm_buf_free(&tmp_out);
            if (err_buf) snprintf(err_buf, err_cap, "Missing or wrongly typed evsi parameter");
            return ECSQM_EXIT_USAGE;
        }

        double unit_cost = ctest + cdelay;
        double exp_fail_loss = p0 * lfail;
        if (!isfinite(p0) || !isfinite(lfail) || !isfinite(cfix) || !isfinite(ctest) || !isfinite(cdelay) ||
            !isfinite(sens) || !isfinite(spec) || !isfinite(obs_p) ||
            !isfinite(unit_cost) || !isfinite(exp_fail_loss) ||
            p0 <= 0.0 || p0 >= 1.0 || lfail <= 0.0 || cfix <= 0.0 || ctest < 0.0 || cdelay < 0.0 ||
            sens <= 0.0 || sens > 1.0 || spec <= 0.0 || spec > 1.0 ||
            (sens + spec) <= 1.0 + 1e-9 ||
            obs_p < 0.0 || obs_p > 1.0 ||
            max_k < 1 || max_k > 100000 || min_k_floor < 0 || min_k_floor > 100000) {
            ecsqm_buf_free(&tmp_out);
            if (err_buf) snprintf(err_buf, err_cap, "Invalid evsi domain (requires sens + spec > 1.0 and finite costs)");
            return ECSQM_EXIT_USAGE;
        }

        double prior_loss = fmin(cfix, exp_fail_loss);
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
            if (isfinite(enbs_k) && enbs_k > best_enbs) { best_enbs = enbs_k; best_k = k; }
        }

        int64_t eff_k = best_k > min_k_floor ? best_k : min_k_floor;
        bool floor_override = (min_k_floor > best_k);
        const char *dec = floor_override ? "MANDATORY_SAFETY_FLOOR_ENFORCED"
                        : (eff_k > 0 ? "EXECUTE_OPTIMAL_PASS_K_TRIALS" : "STOP_TESTING_AND_APPLY_PRIOR_DECISION");

        buf_ok = buf_ok && ecsqm_buf_printf(&tmp_out,
            "\"evsi_pass_k\":{\"decision\":\"%s\",\"economically_optimal_k\":%lld,\"effective_required_k\":%lld,"
            "\"max_enbs_net_benefit\":%.4f,\"expected_agent_pass_hat_effective_k\":%.6f}",
            dec, (long long)best_k, (long long)eff_k, best_enbs, pow(obs_p, (double)eff_k));
        need_comma = true;
    }

    if (qu) {
        double arr = 0, srv = 0, ca = 1.0, cs = 1.0, cap = 0.80;
        int64_t servers = 1;
        if (!ecsqm_json_get_num(qu, "arrival_rate_per_hour", &arr) ||
            !ecsqm_json_get_num(qu, "service_rate_per_server_per_hour", &srv) ||
            !get_opt_int_strict(qu, "servers", &servers) ||
            !get_opt_num_strict(qu, "ca_arrival_cv", &ca) ||
            !get_opt_num_strict(qu, "cs_service_cv", &cs) ||
            !get_opt_num_strict(qu, "max_safe_utilization", &cap)) {
            ecsqm_buf_free(&tmp_out);
            if (err_buf) snprintf(err_buf, err_cap, "Missing or wrongly typed queue parameter");
            return ECSQM_EXIT_USAGE;
        }
        if (!isfinite(arr) || !isfinite(srv) || !isfinite(ca) || !isfinite(cs) || !isfinite(cap) ||
            arr < 0.0 || srv <= 0.0 || ca < 0.0 || ca > 1e6 || cs < 0.0 || cs > 1e6 ||
            servers < 1 || servers > 1000000000LL || cap < 0.10 || cap > 0.95) {
            ecsqm_buf_free(&tmp_out);
            if (err_buf) snprintf(err_buf, err_cap, "Queue parameters out of valid range");
            return ECSQM_EXIT_USAGE;
        }

        if (need_comma) buf_ok = buf_ok && ecsqm_buf_puts(&tmp_out, ",");
        double traffic_erlangs = arr / srv;
        double rho = traffic_erlangs / (double)servers;
        if (!isfinite(rho)) {
            ecsqm_buf_free(&tmp_out);
            return ECSQM_EXIT_USAGE;
        }
        double tau_h = 1.0 / srv;
        double v_f = 0.5 * (ca * ca + cs * cs);
        double exp_p = sqrt(2.0 * ((double)servers + 1.0)) - 1.0;
        double raw_min_srv = ceil(traffic_erlangs / cap);
        int64_t min_srv = (!isfinite(raw_min_srv) || raw_min_srv > 1e15) ? 1000000000000000LL : (int64_t)raw_min_srv;
        if (min_srv < 1) min_srv = 1;

        if (rho >= 1.0) {
            rc = ECSQM_EXIT_FAIL;
            buf_ok = buf_ok && ecsqm_buf_printf(&tmp_out,
                "\"kingman_queue_slack\":{\"verdict\":\"UNSTABLE_QUEUE_EXPLOSION\",\"utilization_rho\":%.5f,"
                "\"throttle_required\":true,\"recommended_min_servers\":%lld}", rho, (long long)min_srv);
        } else {
            double wq = (rho > 0.0 && v_f > 0.0)
                      ? (v_f * (exp(exp_p * log(rho)) / ((double)servers * (1.0 - rho))) * tau_h)
                      : 0.0;
            if (!isfinite(wq)) wq = DBL_MAX;
            double inf_ratio = 0.0;
            if (rho > 0.0 && v_f > 0.0) {
                double log_ir = exp_p * log(rho / cap) + log((1.0 - cap) / (1.0 - rho));
                inf_ratio = (log_ir > 600.0) ? 1e260 : exp(log_ir);
            }
            bool over = (rho > cap);
            if (over && rc == ECSQM_EXIT_OK) rc = ECSQM_EXIT_HOLD;
            buf_ok = buf_ok && ecsqm_buf_printf(&tmp_out,
                "\"kingman_queue_slack\":{\"verdict\":\"%s\",\"utilization_rho\":%.5f,\"expected_wait_hours\":%.4f,"
                "\"wait_inflation_vs_cap\":%.4f,\"throttle_required\":%s,\"recommended_min_servers\":%lld}",
                over ? "THROTTLE_SLACK_EXCEEDED" : "SLACK_HEALTHY",
                rho, wq, inf_ratio, over ? "true" : "false", (long long)min_srv);
        }
    }

    if (!buf_ok || !ecsqm_buf_puts(&tmp_out, "}") || !ecsqm_buf_append(json_out, tmp_out.data, tmp_out.len)) {
        ecsqm_buf_free(&tmp_out);
        return ECSQM_EXIT_FAIL;
    }
    ecsqm_buf_free(&tmp_out);
    return rc;
}
