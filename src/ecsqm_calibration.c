/*
 * SPDX-License-Identifier: LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 R_N_A (Original developer: RNA4219)
 *
 * Stage 3 (C11 Hardened + P0-2 O(1) Sufficient-Statistic Optimization):
 *   - NaN/Extreme-Tail-Safe Inverse Standard Normal & Student-t Quantile
 *   - Canonical Stem Same-Family Blocker & Full-Token Bidirectional Position-Swap Debiaser
 *   - Optimal Power-Tuned PPI/PPI++ with Wilson Zero-Variance Finite-Sample SE Floor
 *   - Overflow-Guarded & Anchor-Centered Crossed 3-Facet (Model x Harness x Task) G-Theory ANOVA
 *   - O(1) Agresti-Min + Symmetric Wilson Zero-Discordance Floor 3-Arm Non-Inferiority & Biocreep Gate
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

static unsigned char ascii_lc_u8(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + ('a' - 'A')) : c;
}

double ecsqm_inv_normal_cdf(double p) {
    if (isnan(p)) return NAN;
    static const double a[6] = {
        -3.969683028665376e+01,  2.209460984245205e+02, -2.759285104469687e+02,
         1.383577518672690e+02, -3.066479806614716e+01,  2.506628277459239e+00
    };
    static const double b[5] = {
        -5.447609879822406e+01,  1.615858368580409e+02, -1.556989798598866e+02,
         6.680131188771972e+01, -1.328068155288572e+01
    };
    static const double c[6] = {
        -7.784894002430293e-03, -3.223964580411365e-01, -2.400758277161838e+00,
        -2.549732539343734e+00,  4.374664141464968e+00,  2.938163982698783e+00
    };
    static const double d[4] = {
         7.784695709041462e-03,  3.224671290700398e-01,  2.445134137142996e+00,
         3.754408661907416e+00
    };
    if (p <= 0.0) return -38.0;
    if (p >= 1.0) return 38.0;
    double plow = 0.02425, phigh = 1.0 - plow;
    if (p < plow) {
        double q = sqrt(-2.0 * log(p));
        return (((((c[0]*q+c[1])*q+c[2])*q+c[3])*q+c[4])*q+c[5]) /
               ((((d[0]*q+d[1])*q+d[2])*q+d[3])*q+1.0);
    }
    if (p <= phigh) {
        double q = p - 0.5;
        double r = q * q;
        return (((((a[0]*r+a[1])*r+a[2])*r+a[3])*r+a[4])*r+a[5])*q /
               (((((b[0]*r+b[1])*r+b[2])*r+b[3])*r+b[4])*r+1.0);
    }
    double q = sqrt(-2.0 * log(1.0 - p));
    return -(((((c[0]*q+c[1])*q+c[2])*q+c[3])*q+c[4])*q+c[5]) /
             ((((d[0]*q+d[1])*q+d[2])*q+d[3])*q+1.0);
}

/* Compute two-sided critical z in the lower tail to avoid `1.0 - alpha/2 == 1.0` precision loss */
static double two_sided_z_crit(double alpha) {
    return -ecsqm_inv_normal_cdf(alpha * 0.5);
}

static double student_t_two_sided_crit(double alpha, size_t df) {
    double z = two_sided_z_crit(alpha);
    if (df == 0 || df >= 120) return z;
    if (df == 1) return tan(3.14159265358979323846 * (0.5 - alpha * 0.5));
    if (df == 2) return sqrt(2.0 / (alpha * (2.0 - alpha)) - 2.0);
    double v = (double)df;
    double z2 = z * z, z3 = z2 * z, z5 = z3 * z2;
    return z + (z3 + z) / (4.0 * v) + (5.0 * z5 + 16.0 * z3 + 3.0 * z) / (96.0 * v * v);
}

/* Canonicalize vendor/model-family string (e.g. "openai/gpt-4o" -> "gpt", "claude-3.5-sonnet" -> "claude") */
static bool canonical_model_family(const ecsqm_json_t *v, char out_stem[64]) {
    if (!v || v->kind != ECSQM_JSON_STR || !v->u.s.ptr || strlen(v->u.s.ptr) != v->u.s.len) return false;
    const char *s = v->u.s.ptr;
    const char *end = s + v->u.s.len;
    while (s < end && isspace((unsigned char)*s)) s++;
    while (end > s && (isspace((unsigned char)end[-1]) || end[-1] == '/')) end--;
    for (const char *p = end; p > s; --p) {
        if (p[-1] == '/') {
            s = p;
            break;
        }
    }

    char clean[64];
    size_t w = 0;
    for (; s < end && w + 1 < sizeof(clean); ++s) {
        unsigned char c = (unsigned char)*s;
        if (isalnum(c)) clean[w++] = (char)ascii_lc_u8(c);
    }
    clean[w] = '\0';
    if (w == 0) return false;

    static const char *const KNOWN_FAMILIES[] = {
        "qwen", "llama", "deepseek", "mistral", "commandr", "phi", "yi"
    };
    if (strncmp(clean, "gpt", 3) == 0 || strncmp(clean, "chatgpt", 7) == 0 || strncmp(clean, "openai", 6) == 0 ||
        strncmp(clean, "o1", 2) == 0 || strncmp(clean, "o3", 2) == 0 || strncmp(clean, "o4", 2) == 0) {
        snprintf(out_stem, 64, "openai_gpt");
        return true;
    }
    if (strncmp(clean, "claude", 6) == 0 || strncmp(clean, "anthropic", 9) == 0) {
        snprintf(out_stem, 64, "anthropic_claude");
        return true;
    }
    if (strncmp(clean, "gemini", 6) == 0 || strncmp(clean, "gemma", 5) == 0 || strncmp(clean, "google", 6) == 0) {
        snprintf(out_stem, 64, "google_gemini");
        return true;
    }
    if (strncmp(clean, "mistral", 7) == 0 || strncmp(clean, "mixtral", 7) == 0) {
        snprintf(out_stem, 64, "mistral");
        return true;
    }
    for (size_t i = 0; i < sizeof(KNOWN_FAMILIES) / sizeof(KNOWN_FAMILIES[0]); ++i) {
        size_t fl = strlen(KNOWN_FAMILIES[i]);
        if (strncmp(clean, KNOWN_FAMILIES[i], fl) == 0) {
            snprintf(out_stem, 64, "%s", KNOWN_FAMILIES[i]);
            return true;
        }
    }
    snprintf(out_stem, 64, "%s", clean);
    return true;
}

/* Parse explicit winner label -> 'A', 'B', 'T', or '\0' on invalid */
static char parse_pair_winner_strict(const char *raw) {
    if (!raw) return '\0';
    while (*raw && isspace((unsigned char)*raw)) raw++;
    char buf[32];
    size_t w = 0;
    for (const char *p = raw; *p && w + 1 < sizeof(buf); ++p) {
        if (!isspace((unsigned char)*p)) buf[w++] = (char)ascii_lc_u8((unsigned char)*p);
    }
    buf[w] = '\0';
    if (strcmp(buf, "a") == 0 || strcmp(buf, "model_a") == 0 || strcmp(buf, "modela") == 0 ||
        strcmp(buf, "candidate_a") == 0 || strcmp(buf, "option_a") == 0) return 'A';
    if (strcmp(buf, "b") == 0 || strcmp(buf, "model_b") == 0 || strcmp(buf, "modelb") == 0 ||
        strcmp(buf, "candidate_b") == 0 || strcmp(buf, "option_b") == 0) return 'B';
    if (strcmp(buf, "tie") == 0 || strcmp(buf, "t") == 0 || strcmp(buf, "draw") == 0 ||
        strcmp(buf, "both_good") == 0 || strcmp(buf, "both_bad") == 0 || strcmp(buf, "equal") == 0) return 'T';
    return '\0';
}

/* 1) Bidirectional Position-Swap + PPI/PPI++ Judge Calibration */
int ecsqm_cmd_calibrate_judge_json(const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap) {
    if (err_buf && err_cap > 0) err_buf[0] = '\0';
    if (!payload || payload->kind != ECSQM_JSON_OBJ || !json_out) {
        if (err_buf) snprintf(err_buf, err_cap, "calibrate-judge requires JSON object payload");
        return ECSQM_EXIT_USAGE;
    }

    const ecsqm_json_t *hy = ecsqm_json_get(payload, "human_gold_y");
    const ecsqm_json_t *jf = ecsqm_json_get(payload, "judge_on_gold_f");
    const ecsqm_json_t *uf = ecsqm_json_get(payload, "judge_unlabeled_f");
    if (!hy || !jf || !uf || hy->kind != ECSQM_JSON_ARR || jf->kind != ECSQM_JSON_ARR || uf->kind != ECSQM_JSON_ARR) {
        if (err_buf) snprintf(err_buf, err_cap, "calibrate-judge requires human_gold_y, judge_on_gold_f, judge_unlabeled_f arrays");
        return ECSQM_EXIT_USAGE;
    }
    size_t n = hy->u.arr.count, N = uf->u.arr.count;
    if (n != jf->u.arr.count || n < 3 || N < 2 || n > SIZE_MAX / sizeof(double) || N > SIZE_MAX / sizeof(double)) {
        if (err_buf) snprintf(err_buf, err_cap, "Gold arrays must match length >= 3 and unlabeled length >= 2");
        return ECSQM_EXIT_USAGE;
    }

    double alpha = 0.05;
    if (ecsqm_json_get(payload, "alpha") && (!ecsqm_json_get_num(payload, "alpha", &alpha) || !isfinite(alpha) || alpha < 1e-12 || alpha >= 1.0)) {
        if (err_buf) snprintf(err_buf, err_cap, "alpha must be finite in [1e-12, 1)");
        return ECSQM_EXIT_USAGE;
    }
    bool power_tuning = true;
    if (ecsqm_json_get(payload, "power_tuning") && !ecsqm_json_get_bool_strict(payload, "power_tuning", &power_tuning)) {
        if (err_buf) snprintf(err_buf, err_cap, "power_tuning must be strict bool");
        return ECSQM_EXIT_USAGE;
    }
    int64_t min_gold_n = 15;
    if (ecsqm_json_get(payload, "min_gold_n") && (!ecsqm_json_get_int(payload, "min_gold_n", &min_gold_n) || min_gold_n < 5)) {
        if (err_buf) snprintf(err_buf, err_cap, "min_gold_n must be integer >= 5");
        return ECSQM_EXIT_USAGE;
    }

    char j_stem[64], e_stem[64];
    if (!canonical_model_family(ecsqm_json_get(payload, "judge_family"), j_stem) ||
        !canonical_model_family(ecsqm_json_get(payload, "evaluated_model_family"), e_stem)) {
        if (err_buf) snprintf(err_buf, err_cap, "judge_family and evaluated_model_family must be non-empty NUL-free strings");
        return ECSQM_EXIT_USAGE;
    }
    bool same_fam = (strcmp(j_stem, e_stem) == 0);

    double *y = (double *)malloc(n * sizeof(double));
    double *fg = (double *)malloc(n * sizeof(double));
    double *fu = (double *)malloc(N * sizeof(double));
    if (!y || !fg || !fu) { free(y); free(fg); free(fu); return ECSQM_EXIT_USAGE; }

    double sum_y = 0, sum_fg = 0, sum_fu = 0;
    size_t ka = 0, kb = 0, kc = 0, kd = 0;
    for (size_t i = 0; i < n; ++i) {
        const ecsqm_json_t *yi = hy->u.arr.items[i], *fi = jf->u.arr.items[i];
        if (!yi || !fi ||
            (yi->kind != ECSQM_JSON_INT && yi->kind != ECSQM_JSON_FLOAT) ||
            (fi->kind != ECSQM_JSON_INT && fi->kind != ECSQM_JSON_FLOAT)) {
            free(y); free(fg); free(fu);
            if (err_buf) snprintf(err_buf, err_cap, "Gold calibration scores must be finite numbers in [0, 1]");
            return ECSQM_EXIT_USAGE;
        }
        y[i]  = (yi->kind == ECSQM_JSON_INT) ? (double)yi->u.i : yi->u.f;
        fg[i] = (fi->kind == ECSQM_JSON_INT) ? (double)fi->u.i : fi->u.f;
        if (!isfinite(y[i]) || !isfinite(fg[i]) || y[i] < 0.0 || y[i] > 1.0 || fg[i] < 0.0 || fg[i] > 1.0) {
            free(y); free(fg); free(fu);
            if (err_buf) snprintf(err_buf, err_cap, "Gold calibration scores must be normalized in [0.0, 1.0]");
            return ECSQM_EXIT_USAGE;
        }
        sum_y += y[i]; sum_fg += fg[i];
        int by = y[i] >= 0.5 ? 1 : 0, bf = fg[i] >= 0.5 ? 1 : 0;
        if (by && bf) ka++; else if (by && !bf) kb++; else if (!by && bf) kc++; else kd++;
    }
    for (size_t i = 0; i < N; ++i) {
        const ecsqm_json_t *ui = uf->u.arr.items[i];
        if (!ui || (ui->kind != ECSQM_JSON_INT && ui->kind != ECSQM_JSON_FLOAT)) {
            free(y); free(fg); free(fu);
            if (err_buf) snprintf(err_buf, err_cap, "judge_unlabeled_f elements must be numbers in [0, 1]");
            return ECSQM_EXIT_USAGE;
        }
        fu[i] = (ui->kind == ECSQM_JSON_INT) ? (double)ui->u.i : ui->u.f;
        if (!isfinite(fu[i]) || fu[i] < 0.0 || fu[i] > 1.0) {
            free(y); free(fg); free(fu);
            if (err_buf) snprintf(err_buf, err_cap, "judge_unlabeled_f elements must be normalized in [0.0, 1.0]");
            return ECSQM_EXIT_USAGE;
        }
        sum_fu += fu[i];
    }

    double my = sum_y / (double)n, mfg = sum_fg / (double)n, mfu = sum_fu / (double)N;
    double cov_yf = 0, vfg = 0, vfu = 0, vy = 0;
    for (size_t i = 0; i < n; ++i) {
        cov_yf += (y[i] - my) * (fg[i] - mfg);
        vfg += (fg[i] - mfg) * (fg[i] - mfg);
        vy += (y[i] - my) * (y[i] - my);
    }
    cov_yf /= (double)(n - 1); vfg /= (double)(n - 1); vy /= (double)(n - 1);
    for (size_t i = 0; i < N; ++i) vfu += (fu[i] - mfu) * (fu[i] - mfu);
    vfu /= (double)(N - 1);

    /* Exact Angelopoulos et al. (2023) PPI++ optimal power-tuning lambda* = Cov(Y,f) / (Var(f_g) + (n/N)*Var(f_u)) */
    double lam = 1.0;
    if (power_tuning) {
        double den = vfg + (((double)n / (double)N) * vfu);
        lam = (den > 1e-12) ? (cov_yf / den) : 0.0;
        if (lam < 0.0) lam = 0.0;
        if (lam > 1.0) lam = 1.0;
    }

    double theta = my + lam * (mfu - mfg);
    double mean_r = my - lam * mfg;
    double var_r = 0;
    for (size_t i = 0; i < n; ++i) {
        double r = (y[i] - lam * fg[i]) - mean_r;
        var_r += r * r;
    }
    var_r /= (double)(n - 1);
    free(y); free(fg); free(fu);

    double z = two_sided_z_crit(alpha);
    size_t df_ppi = (power_tuning && n > 2) ? (n - 2) : (n - 1);
    double t_crit = student_t_two_sided_crit(alpha, df_ppi);
    double se_ppi = sqrt(fmax(0.0, (var_r / (double)n) + ((lam * lam * vfu) / (double)N)));

    /* Finite-sample Wilson-equivalent uncertainty floor when empirical residual variance collapses to 0 */
    double wilson_half = (z * z) / (2.0 * ((double)n + z * z));
    double half_width = fmax(t_crit * se_ppi, (var_r < 1e-12) ? wilson_half : 0.0);
    double ci_l = theta - half_width;
    double ci_u = theta + half_width;

    double se_naive = sqrt(fmax(1e-12, vfu / (double)N));
    double nl = mfu - z * se_naive, nu = mfu + z * se_naive;
    double po = (double)(ka + kd) / (double)n;
    double pe = (((double)(ka + kb) / (double)n) * ((double)(ka + kc) / (double)n)) +
                (((double)(kc + kd) / (double)n) * ((double)(kb + kd) / (double)n));
    double kappa = (fabs(1.0 - pe) < 1e-12) ? (fabs(1.0 - po) < 1e-12 ? 1.0 : 0.0) : ((po - pe) / (1.0 - pe));
    bool trap = (kappa >= 0.75 && (theta < nl || theta > nu));
    double se_cls = sqrt(fmax(0.0, vy / (double)n));

    const char *ppi_verdict = same_fam ? "DISQUALIFIED_SELF_ENHANCEMENT_FAMILY"
                            : ((int64_t)n < min_gold_n ? "HOLD_INSUFFICIENT_GOLD_CALIBRATION" : "CALIBRATED_READY");

    int64_t est_bp = (int64_t)llround(fmax(0.0, fmin(1.0, theta)) * 10000.0);
    int64_t lcb_bp = (int64_t)llround(fmax(0.0, fmin(1.0, ci_l)) * 10000.0);
    ecsqm_rational_t gah_m[3];
    size_t gah_n = 0;

    const ecsqm_json_t *pairs = ecsqm_json_get(payload, "pairs");
    bool has_swap = false, swap_stable = true;
    size_t npairs = 0, a_wins = 0, b_wins = 0, ties = 0, flips = 0;
    double max_flip = 0.25;
    if (ecsqm_json_get(payload, "max_flip_rate") &&
        (!ecsqm_json_get_num(payload, "max_flip_rate", &max_flip) || !isfinite(max_flip) || max_flip < 0.0 || max_flip > 1.0)) {
        if (err_buf) snprintf(err_buf, err_cap, "max_flip_rate must be finite in [0.0, 1.0]");
        return ECSQM_EXIT_USAGE;
    }

    if (pairs && pairs->kind != ECSQM_JSON_NULL) {
        if (pairs->kind != ECSQM_JSON_ARR || pairs->u.arr.count == 0) {
            if (err_buf) snprintf(err_buf, err_cap, "pairs must be a non-empty array when provided");
            return ECSQM_EXIT_USAGE;
        }
        has_swap = true;
        npairs = pairs->u.arr.count;
        for (size_t i = 0; i < npairs; ++i) {
            const ecsqm_json_t *pr = pairs->u.arr.items[i];
            if (!pr || pr->kind != ECSQM_JSON_OBJ) {
                if (err_buf) snprintf(err_buf, err_cap, "pairs entries must be JSON objects");
                return ECSQM_EXIT_USAGE;
            }
            const char *ab = ecsqm_json_get_str(pr, "ab_winner", "");
            const char *abs_w = ecsqm_json_get_str(pr, "ab_slot_winner", "");
            const char *ba = ecsqm_json_get_str(pr, "ba_winner", "");
            const char *bas = ecsqm_json_get_str(pr, "ba_slot_winner", "");

            char ab_c = '\0';
            if (*ab) ab_c = parse_pair_winner_strict(ab);
            else if (strcmp(abs_w, "first") == 0) ab_c = 'A';
            else if (strcmp(abs_w, "second") == 0) ab_c = 'B';
            else if (strcmp(abs_w, "tie") == 0) ab_c = 'T';

            char ba_c = '\0';
            if (*ba) ba_c = parse_pair_winner_strict(ba);
            else if (strcmp(bas, "first") == 0) ba_c = 'B';
            else if (strcmp(bas, "second") == 0) ba_c = 'A';
            else if (strcmp(bas, "tie") == 0) ba_c = 'T';

            if (ab_c == '\0' || ba_c == '\0') {
                if (err_buf) snprintf(err_buf, err_cap, "Invalid position-swap winner label (use A/B/tie or slot first/second/tie)");
                return ECSQM_EXIT_USAGE;
            }

            if (ab_c == ba_c) {
                if (ab_c == 'A') a_wins++;
                else if (ab_c == 'B') b_wins++;
                else ties++;
            } else {
                ties++;
                flips++;
            }
        }
        swap_stable = ((double)flips / (double)npairs) <= max_flip;
        ecsqm_rational_init(&gah_m[gah_n++], "judge-position-stability-rate", "Bidirectional Position-Swap Consistent Pairs",
                            (int64_t)(npairs - flips), (int64_t)npairs, true, false, 0, 0);
    }

    ecsqm_rational_init(&gah_m[gah_n++], "ppi-calibrated-pass-rate-bp", "PPI++ Bias-Rectified Pass Rate (Basis Points)",
                        est_bp, 10000, true, false, 0, 0);
    ecsqm_rational_init(&gah_m[gah_n++], "ppi-calibrated-lcb-bp", "PPI++ Lower Confidence Bound (Basis Points)",
                        lcb_bp, 10000, true, false, 0, 0);

    int rc = ECSQM_EXIT_OK;
    const char *final_v = ppi_verdict;
    if (same_fam) rc = ECSQM_EXIT_FAIL;
    else if (strcmp(ppi_verdict, "CALIBRATED_READY") != 0) rc = ECSQM_EXIT_HOLD;
    else if (has_swap && !swap_stable) { rc = ECSQM_EXIT_HOLD; final_v = "HOLD_EXCESSIVE_POSITION_FLIP"; }

    ecsqm_buf_t gah_buf, tmp;
    ecsqm_buf_init(&gah_buf);
    ecsqm_buf_init(&tmp);
    if (!ecsqm_build_gah_request_json("c11-calibrate-judge", "{\"module\":\"calibration\"}", gah_m, gah_n,
                                      false, false, false, same_fam, false, (rc == ECSQM_EXIT_HOLD), 0, &gah_buf) ||
        !gah_buf.data) {
        ecsqm_buf_free(&gah_buf);
        return ECSQM_EXIT_FAIL;
    }

    bool ok = ecsqm_buf_printf(&tmp,
        "{\"verdict\":\"%s\",\"ppi\":{\"verdict\":\"%s\",\"n_gold_human\":%zu,\"n_unlabeled_judge\":%zu,"
        "\"power_tuning_lambda\":%.5f,\"ppi_estimate\":%.5f,\"ppi_ci_lower\":%.5f,\"ppi_ci_upper\":%.5f,"
        "\"ppi_standard_error\":%.5f,\"classical_human_only_mean\":%.5f,\"classical_human_only_se\":%.5f,"
        "\"naive_uncalibrated_judge_mean\":%.5f,\"naive_uncalibrated_ci\":[%.5f,%.5f],"
        "\"estimated_judge_systematic_bias\":%.5f,\"cohens_kappa_on_gold\":%.5f,"
        "\"high_agreement_trap_detected\":%s,\"same_family_violation\":%s}",
        final_v, ppi_verdict, n, N, lam, theta, ci_l, ci_u, se_ppi, my, se_cls, mfu, nl, nu,
        (mfg - my), kappa, trap ? "true" : "false", same_fam ? "true" : "false");

    if (ok && has_swap) {
        ok = ecsqm_buf_printf(&tmp,
            ",\"position_swap\":{\"n_pairs\":%zu,\"a_wins\":%zu,\"b_wins\":%zu,\"ties\":%zu,"
            "\"debiased_a_win_rate\":%.5f,\"position_flip_count\":%zu,\"position_flip_rate\":%.5f,"
            "\"judge_position_stable\":%s}",
            npairs, a_wins, b_wins, ties, ((double)a_wins + 0.5 * (double)ties) / (double)npairs,
            flips, (double)flips / (double)npairs, swap_stable ? "true" : "false");
    }
    if (ok) ok = ecsqm_buf_printf(&tmp, ",\"gah_assess_request\":%s}", gah_buf.data);
    ecsqm_buf_free(&gah_buf);
    if (!ok || !ecsqm_buf_append(json_out, tmp.data, tmp.len)) {
        ecsqm_buf_free(&tmp);
        return ECSQM_EXIT_FAIL;
    }
    ecsqm_buf_free(&tmp);
    return rc;
}

/* 2) Crossed 3-Facet (Model x Harness x Task) Generalizability Theory ANOVA */
int ecsqm_cmd_g_theory_json(const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap) {
    if (err_buf && err_cap > 0) err_buf[0] = '\0';
    if (!payload || payload->kind != ECSQM_JSON_OBJ || !json_out) {
        if (err_buf) snprintf(err_buf, err_cap, "g-theory requires JSON object payload");
        return ECSQM_EXIT_USAGE;
    }

    const ecsqm_json_t *arr_m = ecsqm_json_get(payload, "scores_m_h_t");
    if (!arr_m || arr_m->kind != ECSQM_JSON_ARR || arr_m->u.arr.count < 2) {
        if (err_buf) snprintf(err_buf, err_cap, "scores_m_h_t requires >= 2 models");
        return ECSQM_EXIT_USAGE;
    }
    size_t nm = arr_m->u.arr.count;
    const ecsqm_json_t *h0 = arr_m->u.arr.items[0];
    if (!h0 || h0->kind != ECSQM_JSON_ARR || h0->u.arr.count < 2) {
        if (err_buf) snprintf(err_buf, err_cap, "scores_m_h_t requires >= 2 harnesses");
        return ECSQM_EXIT_USAGE;
    }
    size_t nh = h0->u.arr.count;
    const ecsqm_json_t *t0 = h0->u.arr.items[0];
    if (!t0 || t0->kind != ECSQM_JSON_ARR || t0->u.arr.count < 2) {
        if (err_buf) snprintf(err_buf, err_cap, "scores_m_h_t requires >= 2 tasks");
        return ECSQM_EXIT_USAGE;
    }
    size_t nt = t0->u.arr.count;

    /* Overflow-checked 3D & 2D cardinality bounds BEFORE any allocation */
    if (nm > SIZE_MAX / nh) return ECSQM_EXIT_USAGE;
    size_t nm_nh = nm * nh;
    if (nm_nh > SIZE_MAX / nt || nm > SIZE_MAX / nt || nh > SIZE_MAX / nt) return ECSQM_EXIT_USAGE;
    size_t total_cells = nm_nh * nt;
    if (total_cells > SIZE_MAX / sizeof(double) || total_cells > (64ULL * 1024ULL * 1024ULL)) {
        if (err_buf) snprintf(err_buf, err_cap, "scores_m_h_t tensor exceeds maximum safe cell count");
        return ECSQM_EXIT_USAGE;
    }

    int64_t nh_d = (int64_t)nh, nt_d = (int64_t)nt;
    if (ecsqm_json_get(payload, "d_study_n_harnesses") &&
        (!ecsqm_json_get_int(payload, "d_study_n_harnesses", &nh_d) || nh_d < 1)) {
        if (err_buf) snprintf(err_buf, err_cap, "d_study_n_harnesses must be integer >= 1");
        return ECSQM_EXIT_USAGE;
    }
    if (ecsqm_json_get(payload, "d_study_n_tasks") &&
        (!ecsqm_json_get_int(payload, "d_study_n_tasks", &nt_d) || nt_d < 1)) {
        if (err_buf) snprintf(err_buf, err_cap, "d_study_n_tasks must be integer >= 1");
        return ECSQM_EXIT_USAGE;
    }

    double min_phi = 0.80;
    if (ecsqm_json_get(payload, "min_phi_for_release") &&
        (!ecsqm_json_get_num(payload, "min_phi_for_release", &min_phi) || !isfinite(min_phi) || min_phi <= 0.0 || min_phi > 1.0)) {
        if (err_buf) snprintf(err_buf, err_cap, "min_phi_for_release must be finite in (0.0, 1.0]");
        return ECSQM_EXIT_USAGE;
    }

    double *x = (double *)malloc(total_cells * sizeof(double));
    if (!x) return ECSQM_EXIT_USAGE;

    double anchor = 0.0;
    bool have_anchor = false;
    double grand = 0.0;
    for (size_t m = 0; m < nm; ++m) {
        const ecsqm_json_t *hm = arr_m->u.arr.items[m];
        if (!hm || hm->kind != ECSQM_JSON_ARR || hm->u.arr.count != nh) {
            free(x);
            if (err_buf) snprintf(err_buf, err_cap, "Non-rectangular harness dimension in scores_m_h_t");
            return ECSQM_EXIT_USAGE;
        }
        for (size_t h = 0; h < nh; ++h) {
            const ecsqm_json_t *tm = hm->u.arr.items[h];
            if (!tm || tm->kind != ECSQM_JSON_ARR || tm->u.arr.count != nt) {
                free(x);
                if (err_buf) snprintf(err_buf, err_cap, "Non-rectangular task dimension in scores_m_h_t");
                return ECSQM_EXIT_USAGE;
            }
            for (size_t t = 0; t < nt; ++t) {
                const ecsqm_json_t *cell = tm->u.arr.items[t];
                double v = (cell && cell->kind == ECSQM_JSON_INT) ? (double)cell->u.i
                         : ((cell && cell->kind == ECSQM_JSON_FLOAT) ? cell->u.f : NAN);
                if (!isfinite(v) || fabs(v) > 1e120) {
                    free(x);
                    if (err_buf) snprintf(err_buf, err_cap, "Non-finite or out-of-range cell in scores_m_h_t");
                    return ECSQM_EXIT_USAGE;
                }
                if (!have_anchor) { anchor = v; have_anchor = true; }
                double shifted = v - anchor; /* Shift-invariance eliminates catastrophic cancellation! */
                x[(m * nh + h) * nt + t] = shifted;
                grand += shifted;
            }
        }
    }
    grand /= (double)total_cells;

    double *mm   = (double *)calloc(nm, sizeof(double));
    double *mh_v = (double *)calloc(nh, sizeof(double));
    double *mt_v = (double *)calloc(nt, sizeof(double));
    double *mmh  = (double *)calloc(nm * nh, sizeof(double));
    double *mmt  = (double *)calloc(nm * nt, sizeof(double));
    double *mht  = (double *)calloc(nh * nt, sizeof(double));
    if (!mm || !mh_v || !mt_v || !mmh || !mmt || !mht) {
        free(x); free(mm); free(mh_v); free(mt_v); free(mmh); free(mmt); free(mht);
        return ECSQM_EXIT_USAGE;
    }

    for (size_t m = 0; m < nm; ++m)
        for (size_t h = 0; h < nh; ++h)
            for (size_t t = 0; t < nt; ++t) {
                double v = x[(m * nh + h) * nt + t];
                mm[m] += v; mh_v[h] += v; mt_v[t] += v;
                mmh[m * nh + h] += v; mmt[m * nt + t] += v; mht[h * nt + t] += v;
            }
    for (size_t m = 0; m < nm; ++m) mm[m] /= (double)(nh * nt);
    for (size_t h = 0; h < nh; ++h) mh_v[h] /= (double)(nm * nt);
    for (size_t t = 0; t < nt; ++t) mt_v[t] /= (double)(nm * nh);
    for (size_t i = 0; i < nm * nh; ++i) mmh[i] /= (double)nt;
    for (size_t i = 0; i < nm * nt; ++i) mmt[i] /= (double)nh;
    for (size_t i = 0; i < nh * nt; ++i) mht[i] /= (double)nm;

    double ss_m = 0, ss_h = 0, ss_t = 0, ss_mh = 0, ss_mt = 0, ss_ht = 0, ss_e = 0;
    for (size_t m = 0; m < nm; ++m) ss_m += (mm[m] - grand) * (mm[m] - grand);
    ss_m *= (double)(nh * nt);
    for (size_t h = 0; h < nh; ++h) ss_h += (mh_v[h] - grand) * (mh_v[h] - grand);
    ss_h *= (double)(nm * nt);
    for (size_t t = 0; t < nt; ++t) ss_t += (mt_v[t] - grand) * (mt_v[t] - grand);
    ss_t *= (double)(nm * nh);

    for (size_t m = 0; m < nm; ++m)
        for (size_t h = 0; h < nh; ++h) {
            double d = mmh[m * nh + h] - mm[m] - mh_v[h] + grand;
            ss_mh += d * d;
        }
    ss_mh *= (double)nt;
    for (size_t m = 0; m < nm; ++m)
        for (size_t t = 0; t < nt; ++t) {
            double d = mmt[m * nt + t] - mm[m] - mt_v[t] + grand;
            ss_mt += d * d;
        }
    ss_mt *= (double)nh;
    for (size_t h = 0; h < nh; ++h)
        for (size_t t = 0; t < nt; ++t) {
            double d = mht[h * nt + t] - mh_v[h] - mt_v[t] + grand;
            ss_ht += d * d;
        }
    ss_ht *= (double)nm;

    for (size_t m = 0; m < nm; ++m)
        for (size_t h = 0; h < nh; ++h)
            for (size_t t = 0; t < nt; ++t) {
                double d = x[(m * nh + h) * nt + t] - mmh[m * nh + h] - mmt[m * nt + t] - mht[h * nt + t] + mm[m] + mh_v[h] + mt_v[t] - grand;
                ss_e += d * d;
            }
    free(x); free(mm); free(mh_v); free(mt_v); free(mmh); free(mmt); free(mht);

    double ms_m  = ss_m  / (double)(nm - 1);
    double ms_h  = ss_h  / (double)(nh - 1);
    double ms_t  = ss_t  / (double)(nt - 1);
    double ms_mh = ss_mh / ((double)(nm - 1) * (double)(nh - 1));
    double ms_mt = ss_mt / ((double)(nm - 1) * (double)(nt - 1));
    double ms_ht = ss_ht / ((double)(nh - 1) * (double)(nt - 1));
    double ms_e  = ss_e  / ((double)(nm - 1) * (double)(nh - 1) * (double)(nt - 1));

    double ve  = fmax(0.0, ms_e);
    double vmh = fmax(0.0, (ms_mh - ms_e) / (double)nt);
    double vmt = fmax(0.0, (ms_mt - ms_e) / (double)nh);
    double vht = fmax(0.0, (ms_ht - ms_e) / (double)nm);
    double vm  = fmax(0.0, (ms_m - ms_mh - ms_mt + ms_e) / ((double)nh * (double)nt));
    double vh  = fmax(0.0, (ms_h - ms_mh - ms_ht + ms_e) / ((double)nm * (double)nt));
    double vt  = fmax(0.0, (ms_t - ms_mt - ms_ht + ms_e) / ((double)nm * (double)nh));

    /* Cast nh_d and nt_d to double BEFORE multiplying to prevent signed int64_t overflow UB! */
    double nh_df = (double)nh_d, nt_df = (double)nt_d;
    double rel_err = (vmh / nh_df) + (vmt / nt_df) + (ve / (nh_df * nt_df));
    double abs_err = rel_err + (vh / nh_df) + (vt / nt_df) + (vht / (nh_df * nt_df));
    double g_c   = (vm + rel_err > 1e-15) ? (vm / (vm + rel_err)) : 0.0;
    double phi_c = (vm + abs_err > 1e-15) ? (vm / (vm + abs_err)) : 0.0;

    double h_tot = vh + vmh;
    double bind_share = (vm + h_tot > 1e-15) ? (h_tot / (vm + h_tot)) : 0.0;
    bool ok = isfinite(phi_c) && (phi_c >= min_phi);

    ecsqm_rational_t m_phi;
    ecsqm_rational_init(&m_phi, "g-theory-phi-reliability-bp", "G-Theory Absolute Dependability Phi (Basis Points)",
                        (int64_t)llround(fmax(0.0, fmin(1.0, phi_c)) * 10000.0), 10000, true, false, 0, 0);

    ecsqm_buf_t tmp;
    ecsqm_buf_init(&tmp);
    bool wok = ecsqm_buf_printf(&tmp,
        "{\"verdict\":\"%s\",\"g_coefficient_relative\":%.5f,\"phi_coefficient_absolute_release_gate\":%.5f,"
        "\"binding_constraint_harness_share\":%.5f,\"harness_variance_dominates_model\":%s,"
        "\"release_measurement_reliable\":%s,\"variance_components\":{\"model\":%.6f,\"harness\":%.6f,"
        "\"task\":%.6f,\"model_x_harness\":%.6f,\"model_x_task\":%.6f,\"harness_x_task\":%.6f,\"residual\":%.6f},\"gah_phi_metric_bp\":",
        ok ? "PHI_RELIABLE" : "HOLD_LOW_PHI_RELIABILITY",
        g_c, phi_c, bind_share, (h_tot > vm) ? "true" : "false", ok ? "true" : "false",
        vm, vh, vt, vmh, vmt, vht, ve) &&
        ecsqm_rational_to_json(&m_phi, &tmp) &&
        ecsqm_buf_puts(&tmp, "}");
    if (!wok || !ecsqm_buf_append(json_out, tmp.data, tmp.len)) {
        ecsqm_buf_free(&tmp);
        return ECSQM_EXIT_FAIL;
    }
    ecsqm_buf_free(&tmp);
    return ok ? ECSQM_EXIT_OK : ECSQM_EXIT_HOLD;
}

/* 3) P0-2 O(1) Sufficient-Statistic ICH E10 3-Arm Non-Inferiority & Biocreep Gate */
typedef struct {
    size_t n;
    double pa;
    double pb;
    double diff;
    size_t bw;
    size_t cl;
    double ci_l;
    double ci_u;
} paired_ci_t;

static bool compute_o1_paired_ci(const ecsqm_json_t *arm_a, const ecsqm_json_t *arm_b, double alpha, paired_ci_t *out) {
    if (!arm_a || !arm_b || arm_a->kind != ECSQM_JSON_ARR || arm_b->kind != ECSQM_JSON_ARR) return false;
    size_t n = arm_a->u.arr.count;
    if (n < 2 || n != arm_b->u.arr.count) return false;

    size_t ca = 0, cb = 0, bw = 0, cl = 0;
    for (size_t i = 0; i < n; ++i) {
        const ecsqm_json_t *xa = arm_a->u.arr.items[i], *xb = arm_b->u.arr.items[i];
        if (!xa || !xb || xa->kind != ECSQM_JSON_BOOL || xb->kind != ECSQM_JSON_BOOL) return false;
        bool ba = xa->u.b, bb = xb->u.b;
        if (ba) ca++;
        if (bb) cb++;
        if (ba && !bb) bw++;
        else if (!ba && bb) cl++;
    }

    double z = two_sided_z_crit(alpha);
    double pa = (double)ca / (double)n, pb = (double)cb / (double)n;
    double delta = pa - pb;

    /* Agresti-Min (2005) +0.5/cell (+2 total) exact analytical variance */
    double n_adj = (double)n + 2.0;
    double b_adj = (double)bw + 0.5, c_adj = (double)cl + 0.5;
    double d_adj = (b_adj - c_adj) / n_adj;
    double var_adj = fmax(1e-12, ((b_adj + c_adj) - ((b_adj - c_adj) * (b_adj - c_adj)) / n_adj) / (n_adj * n_adj));
    double se_adj = sqrt(var_adj);
    double ag_l = d_adj - z * se_adj, ag_u = d_adj + z * se_adj;

    /* Symmetric Wilson finite-sample bounds when bw + cl == 0; pure Agresti-Min otherwise (never inflating high!) */
    double low = ag_l, high = ag_u;
    if (bw + cl == 0) {
        double wilson_mag = (z * z) / ((double)n + z * z);
        low  = fmin(ag_l, -wilson_mag);
        high = fmax(ag_u,  wilson_mag);
    }

    out->n = n; out->pa = pa; out->pb = pb; out->diff = delta;
    out->bw = bw; out->cl = cl; out->ci_l = low; out->ci_u = high;
    return true;
}

int ecsqm_cmd_three_arm_gate_json(const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap) {
    if (err_buf && err_cap > 0) err_buf[0] = '\0';
    if (!payload || payload->kind != ECSQM_JSON_OBJ || !json_out) {
        if (err_buf) snprintf(err_buf, err_cap, "three-arm-gate requires JSON object payload");
        return ECSQM_EXIT_USAGE;
    }

    const ecsqm_json_t *tr = ecsqm_json_get(payload, "treatment_outcomes");
    const ecsqm_json_t *ga = ecsqm_json_get(payload, "gold_anchor_outcomes");
    const ecsqm_json_t *nc = ecsqm_json_get(payload, "negative_control_outcomes");
    const ecsqm_json_t *pg = ecsqm_json_get(payload, "previous_generation_outcomes");
    if (pg && pg->kind != ECSQM_JSON_NULL && pg->kind != ECSQM_JSON_ARR) {
        if (err_buf) snprintf(err_buf, err_cap, "previous_generation_outcomes must be a boolean array");
        return ECSQM_EXIT_USAGE;
    }

    double margin = -0.02, min_gap = 0.20, alpha = 0.05;
    if (ecsqm_json_get(payload, "non_inferiority_margin") &&
        (!ecsqm_json_get_num(payload, "non_inferiority_margin", &margin) || !isfinite(margin) || margin >= 0.0 || margin <= -1.0)) {
        if (err_buf) snprintf(err_buf, err_cap, "non_inferiority_margin must be finite in (-1.0, 0.0)");
        return ECSQM_EXIT_USAGE;
    }
    if (ecsqm_json_get(payload, "min_assay_sensitivity_gap") &&
        (!ecsqm_json_get_num(payload, "min_assay_sensitivity_gap", &min_gap) || !isfinite(min_gap) || min_gap <= 0.0 || min_gap >= 1.0)) {
        if (err_buf) snprintf(err_buf, err_cap, "min_assay_sensitivity_gap must be finite in (0.0, 1.0)");
        return ECSQM_EXIT_USAGE;
    }
    if (ecsqm_json_get(payload, "alpha") &&
        (!ecsqm_json_get_num(payload, "alpha", &alpha) || !isfinite(alpha) || alpha < 1e-12 || alpha >= 1.0)) {
        if (err_buf) snprintf(err_buf, err_cap, "alpha must be finite in [1e-12, 1.0)");
        return ECSQM_EXIT_USAGE;
    }

    paired_ci_t assay, tva, tvp;
    if (!compute_o1_paired_ci(ga, nc, alpha, &assay) || !compute_o1_paired_ci(tr, ga, alpha, &tva)) {
        if (err_buf) snprintf(err_buf, err_cap, "Paired boolean arm arrays of identical length >= 2 required");
        return ECSQM_EXIT_USAGE;
    }

    bool has_prev = (pg && pg->kind == ECSQM_JSON_ARR);
    bool biocreep = false;
    if (has_prev) {
        if (!compute_o1_paired_ci(tr, pg, alpha, &tvp)) {
            if (err_buf) snprintf(err_buf, err_cap, "previous_generation_outcomes must match arm length >= 2");
            return ECSQM_EXIT_USAGE;
        }
        bool pass_prev = (tvp.ci_l > margin);
        /* Serial Biocreep: passes NI against degraded prev-gen, yet fails NI against fixed Gold Anchor with point-estimate drift! */
        bool crept = (tva.ci_u <= margin) || (tva.diff <= margin) || (tva.ci_l <= margin && tva.diff < tvp.diff - 1e-9);
        biocreep = (pass_prev && crept);
    }

    bool assay_ok = (assay.ci_l > min_gap);
    const char *verdict = "HOLD_INSUFFICIENT_SAMPLE";
    int rc = ECSQM_EXIT_HOLD;
    if (!assay_ok) { verdict = "HOLD_INVALID_ASSAY_SENSITIVITY"; rc = ECSQM_EXIT_HOLD; }
    else if (biocreep) { verdict = "FAIL_BIOCREEP_OR_INFERIOR"; rc = ECSQM_EXIT_FAIL; }
    else if (tva.ci_l > margin) { verdict = "PASS_NON_INFERIOR"; rc = ECSQM_EXIT_OK; }
    else if (tva.ci_u <= margin) { verdict = "FAIL_INFERIOR"; rc = ECSQM_EXIT_FAIL; }

    size_t n = tva.n;
    int64_t t_ok = 0, g_ok = 0, n_rej = 0;
    for (size_t i = 0; i < n; ++i) {
        if (tr->u.arr.items[i]->u.b) t_ok++;
        if (ga->u.arr.items[i]->u.b) g_ok++;
        if (!nc->u.arr.items[i]->u.b) n_rej++;
    }
    ecsqm_rational_t m1, m2, m3;
    ecsqm_rational_init(&m1, "treatment-pass-rate", "3-Arm Treatment vs Gold Anchor Pass Rate", t_ok, (int64_t)n, true, true, g_ok, (int64_t)n);
    ecsqm_rational_init(&m2, "gold-anchor-pass-rate", "Immutable Gold Anchor Pass Rate", g_ok, (int64_t)n, false, false, 0, 0);
    ecsqm_rational_init(&m3, "negative-control-rejection-rate", "Assay Sensitivity Negative Control Rejection Rate", n_rej, (int64_t)n, true, false, 0, 0);

    ecsqm_buf_t tmp;
    ecsqm_buf_init(&tmp);
    bool wok = ecsqm_buf_printf(&tmp,
        "{\"verdict\":\"%s\",\"n_paired_items\":%zu,\"non_inferiority_margin\":%.5f,"
        "\"assay_sensitivity\":{\"passed\":%s,\"ci_lower\":%.5f,\"ci_upper\":%.5f},"
        "\"treatment_vs_gold_anchor\":{\"diff_a_minus_b\":%.5f,\"ci_lower\":%.5f,\"ci_upper\":%.5f},"
        "\"biocreep_detected\":%s,\"gah_metrics\":[",
        verdict, n, margin, assay_ok ? "true" : "false", assay.ci_l, assay.ci_u,
        tva.diff, tva.ci_l, tva.ci_u, biocreep ? "true" : "false") &&
        ecsqm_rational_to_json(&m1, &tmp) && ecsqm_buf_puts(&tmp, ",") &&
        ecsqm_rational_to_json(&m2, &tmp) && ecsqm_buf_puts(&tmp, ",") &&
        ecsqm_rational_to_json(&m3, &tmp) && ecsqm_buf_puts(&tmp, "]}");
    if (!wok || !ecsqm_buf_append(json_out, tmp.data, tmp.len)) {
        ecsqm_buf_free(&tmp);
        return ECSQM_EXIT_FAIL;
    }
    ecsqm_buf_free(&tmp);
    return rc;
}
