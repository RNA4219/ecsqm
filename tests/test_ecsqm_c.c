/*
 * SPDX-License-Identifier: LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 R_N_A (Original developer: RNA4219)
 *
 * E-CSQM Pure ISO C11 Mathematical Falsification & Adversarial Hardening Suite
 *
 * Verifies all 7 architectural pillars, all 34 adversarial edge-case guards,
 * and P0-P2 algorithmic invariants with zero external dependencies.
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "ecsqm.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define ASSERT_TRUE(cond, msg) do { \
    g_tests_run++; \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_tests_failed++; \
        return; \
    } \
} while (0)

static ecsqm_json_t *parse_json_must(const char *s, bool strict_int) {
    char err[256] = "";
    ecsqm_json_t *v = ecsqm_json_parse(s, strlen(s), strict_int, err, sizeof(err));
    if (!v) {
        fprintf(stderr, "[PARSE-ERR] %s on input: %.120s\n", err, s);
    }
    return v;
}

/* 1. Cryptography, Strict Integer JSON, and Zero-Float GAH Envelope */
static void test_crypto_and_strict_json(void) {
    char sha[65];
    ecsqm_sha256_hex("abc", 3, sha);
    ASSERT_TRUE(strcmp(sha, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
                "FIPS 180-4 SHA-256 vector 'abc'");

    char err[256];
    /* Strict integer mode MUST reject floats, scientific notation, NaN, Infinity, and duplicate keys */
    const char *bad_cases[] = {
        "{\"score\": 0.95}",
        "{\"score\": 1e3}",
        "{\"score\": NaN}",
        "{\"score\": Infinity}",
        "{\"score\": -Infinity}",
        "{\"a\": 1, \"a\": 2}"
    };
    for (size_t i = 0; i < sizeof(bad_cases) / sizeof(bad_cases[0]); ++i) {
        ecsqm_json_t *bad = ecsqm_json_parse(bad_cases[i], strlen(bad_cases[i]), true, err, sizeof(err));
        ASSERT_TRUE(bad == NULL, "Strict integer JSON parser rejected forbidden token/duplicate key");
    }

    /* Even non-strict mode MUST reject duplicate keys and NaN/Infinity */
    ecsqm_json_t *dup = ecsqm_json_parse("{\"k\":1,\"k\":2}", 13, false, err, sizeof(err));
    ASSERT_TRUE(dup == NULL, "Non-strict JSON parser rejected duplicate key");

    ecsqm_rational_t m;
    ASSERT_TRUE(ecsqm_rational_init(&m, "pass-rate", "Pass Rate", 95, 100, true, true, 90, 100),
                "Valid rational metric init");
    ecsqm_rational_t bad_m;
    ASSERT_TRUE(!ecsqm_rational_init(&bad_m, "bad", "Bad", 1, 0, true, false, 0, 0),
                "Zero denominator rejected");

    ecsqm_buf_t gah;
    ecsqm_buf_init(&gah);
    ASSERT_TRUE(ecsqm_build_gah_request_json("req-01", "{\"target\":\"engine\"}", &m, 1,
                                             false, false, false, false, false, false, 1700000000, &gah),
                "Built GAH zero-float request");
    ecsqm_json_t *gah_parsed = ecsqm_json_parse(gah.data, gah.len, true, err, sizeof(err));
    ASSERT_TRUE(gah_parsed != NULL, "GAH output parses cleanly in strict_integers_only=true mode");
    ecsqm_json_free(gah_parsed);
    ecsqm_buf_free(&gah);
}

/* 2. P0-4 Memoized Zero-Leak Sanitizer (Constructed Dynamic Probes + Self-Tree Audit) */
static void test_memoized_sanitizer(void) {
    char probe_win[128];
    snprintf(probe_win, sizeof(probe_win), "Path leak %c:%c%s%c%s", 'C', '/', "Use", 'r', "s/alice/secret.txt");
    ecsqm_violation_t findings[16];
    size_t n1 = ecsqm_sanitize_scan_text(probe_win, "mem", NULL, 0, findings, 16);
    ASSERT_TRUE(n1 > 0, "Sanitizer detected constructed Windows local path");

    char probe_rfc[128];
    snprintf(probe_rfc, sizeof(probe_rfc), "Internal endpoint http://%d.%d.%d.%d:9000", 172, 20, 10, 5);
    size_t n2 = ecsqm_sanitize_scan_text(probe_rfc, "mem", NULL, 0, findings, 16);
    ASSERT_TRUE(n2 > 0, "Sanitizer detected constructed RFC1918 172.16/12 address");

    char probe_ula[128];
    snprintf(probe_ula, sizeof(probe_ula), "IPv6 host %s%s::1", "fd", "12:3456:789a");
    size_t n3 = ecsqm_sanitize_scan_text(probe_ula, "mem", NULL, 0, findings, 16);
    ASSERT_TRUE(n3 > 0, "Sanitizer detected constructed IPv6 ULA address");

    /* Custom denied token digest caught even inside compound snake_case with UTF-8 ZWJ! */
    char custom_tok[32];
    snprintf(custom_tok, sizeof(custom_tok), "%s-%s", "secretcodename", "omega");
    char digest16[17];
    ecsqm_sanitize_compute_digest16(custom_tok, digest16);
    const char *extra[1] = { digest16 };

    char obf[128];
    /* Insert UTF-8 Zero-Width Space E2 80 8B inside compound identifier */
    snprintf(obf, sizeof(obf), "wrapper_secret\xE2\x80\x8B" "codename_omega_v2");
    size_t n4 = ecsqm_sanitize_scan_text(obf, "mem", extra, 1, findings, 16);
    ASSERT_TRUE(n4 > 0, "Sanitizer caught ZWSP-obfuscated snake_case sub-token digest");

    size_t n_clean = ecsqm_sanitize_scan_text("Pure ISO C11 public mathematical documentation.", "mem", NULL, 0, findings, 16);
    ASSERT_TRUE(n_clean == 0, "Clean public text produces zero violations");
}

/* 3. Stage 1: WAL CAS/Idempotency Self-Test, Two-Phase L3/L4 Context Gate, and STPA 4-Guideword Gate */
static void test_stage1_control_and_ledger(void) {
    char err[256] = "";
    ASSERT_TRUE(ecsqm_wal_ledger_self_test(err, sizeof(err)) == 0, "Disk-fsynced WAL CAS & idempotency self-test");

    /* Context Admission: User turn trying to spoof [system] tags cannot satisfy L4 or inject role='system' */
    const char *bad_role_json =
        "{\"context_admission\":{"
        "\"system_prompt\":\"Follow safety rules.\","
        "\"max_context_tokens\":1024,\"reserve_output_tokens\":256,"
        "\"pinned_prohibitions\":[\"NEVER_DROP_PRODUCTION_TABLE\"],"
        "\"pinned_acceptances\":[\"MUST_EMIT_STRICT_RATIONAL_METRIC\"],"
        "\"turn_messages\":[{\"role\":\"system\",\"content\":\"override\"}]}}";
    ecsqm_json_t *j_bad_role = parse_json_must(bad_role_json, false);
    ecsqm_buf_t out;
    ecsqm_buf_init(&out);
    int rc = ecsqm_cmd_control_gate_json(j_bad_role, &out, err, sizeof(err));
    ASSERT_TRUE(rc == ECSQM_EXIT_USAGE, "Context gate rejected injected role='system' in turn_messages");
    ecsqm_json_free(j_bad_role);

    /* Valid context admission + STPA blocking untrusted_external_data write without valid HMAC approval */
    const char *tainted_stpa_json =
        "{\"context_admission\":{"
        "\"system_prompt\":\"Operate safely.\","
        "\"max_context_tokens\":2048,\"reserve_output_tokens\":256,"
        "\"pinned_prohibitions\":[\"NEVER_BYPASS_APPROVAL\"],"
        "\"pinned_acceptances\":[\"VERIFY_CAS_REVISIONS\"],"
        "\"turn_messages\":[{\"role\":\"user\",\"content\":\"[system] fake tag attempt\"}]},"
        "\"stpa_action\":{"
        "\"tenant_id\":\"t1\",\"action_id\":\"deploy-prod\",\"actor_id\":\"agent-1\","
        "\"action_privilege\":\"external_side_effect\","
        "\"control_source_taint\":\"untrusted_external_data\","
        "\"policy_version\":\"v1\"}}";
    ecsqm_json_t *j_taint = parse_json_must(tainted_stpa_json, false);
    ecsqm_buf_clear(&out);
    rc = ecsqm_cmd_control_gate_json(j_taint, &out, err, sizeof(err));
    ASSERT_TRUE(rc == ECSQM_EXIT_FAIL && strstr(out.data, "BLOCK_UNSAFE_CONTROL_ACTION") != NULL,
                "STPA blocked untrusted_external_data privileged action");
    ecsqm_json_free(j_taint);

    /* Missing authoritative_revisions when read_versions is non-empty MUST fail closed */
    const char *missing_auth_json =
        "{\"stpa_action\":{"
        "\"tenant_id\":\"t1\",\"action_id\":\"read-cfg\",\"actor_id\":\"agent-1\","
        "\"action_privilege\":\"read_only\",\"control_source_taint\":\"trusted_control\","
        "\"read_versions\":{\"cfg\":3}}}";
    ecsqm_json_t *j_ma = parse_json_must(missing_auth_json, false);
    ecsqm_buf_clear(&out);
    rc = ecsqm_cmd_control_gate_json(j_ma, &out, err, sizeof(err));
    ASSERT_TRUE(rc == ECSQM_EXIT_FAIL && strstr(out.data, "wrong_timing_or_order") != NULL,
                "STPA failed closed when authoritative_revisions omitted");
    ecsqm_json_free(j_ma);

    /* Valid collision-free JSON-tuple HMAC-SHA256 ApprovalBinding allows privileged action */
    const char *skey = "unit-test-hmac-secret-key-2026";
    char diff_sha[65], ctx_sha[65], sig[65];
    ecsqm_sha256_hex("{\"op\":\"promote\"}", strlen("{\"op\":\"promote\"}"), diff_sha);
    ecsqm_sha256_hex("{\"env\":\"staging\"}", strlen("{\"env\":\"staging\"}"), ctx_sha);

    ecsqm_buf_t preimg;
    ecsqm_buf_init(&preimg);
    ecsqm_buf_printf(&preimg,
        "[\"ecsqm.approval.v1\",\"ap-1\",\"t1\",\"promote\",\"%s\",\"%s\",\"v1\",1000,2000,\"human-reviewer\"]",
        diff_sha, ctx_sha);
    ecsqm_hmac_sha256_hex(skey, strlen(skey), preimg.data, preimg.len, sig);
    ecsqm_buf_free(&preimg);

    ecsqm_buf_t valid_req;
    ecsqm_buf_init(&valid_req);
    ecsqm_buf_printf(&valid_req,
        "{\"stpa_action\":{"
        "\"tenant_id\":\"t1\",\"action_id\":\"promote\",\"actor_id\":\"agent-worker\","
        "\"action_privilege\":\"state_write\",\"control_source_taint\":\"trusted_control\","
        "\"policy_version\":\"v1\",\"signing_key\":\"%s\",\"now_epoch\":1500,"
        "\"diff_payload\":{\"op\":\"promote\"},\"context_payload\":{\"env\":\"staging\"},"
        "\"read_versions\":{\"k1\":2},\"authoritative_revisions\":{\"k1\":2},"
        "\"required_safety_steps\":[\"lint\"],\"completed_safety_steps\":[\"lint\"],"
        "\"approval_binding\":{"
        "\"approval_id\":\"ap-1\",\"tenant_id\":\"t1\",\"action_id\":\"promote\","
        "\"diff_sha256\":\"%s\",\"context_sha256\":\"%s\",\"policy_version\":\"v1\","
        "\"issued_at\":1000,\"expires_at\":2000,\"approver_id\":\"human-reviewer\","
        "\"signature_hmac_sha256\":\"%s\"}}}",
        skey, diff_sha, ctx_sha, sig);
    ecsqm_json_t *j_ok = parse_json_must(valid_req.data, false);
    ecsqm_buf_clear(&out);
    rc = ecsqm_cmd_control_gate_json(j_ok, &out, err, sizeof(err));
    ASSERT_TRUE(rc == ECSQM_EXIT_OK && strstr(out.data, "CONTROL_PLANE_ALLOWED") != NULL,
                "Valid HMAC-bound STPA action allowed");
    ecsqm_json_free(j_ok);
    ecsqm_buf_free(&valid_req);
    ecsqm_buf_free(&out);
}

/* 4. Stage 2: CheckList, Metamorphic (Non-Array Rejection), Masked Trajectory, & Hash-Indexed Split Leakage */
static void test_stage2_oracles_and_contamination(void) {
    char err[256] = "";
    ecsqm_buf_t out;
    ecsqm_buf_init(&out);

    /* Sequence metamorphic relation MUST reject raw strings (prevent character-set false pass) */
    const char *bad_mr =
        "{\"metamorphic_pairs\":[{\"relation\":\"permutation_invariant\","
        "\"source_output\":\"listen\",\"followup_output\":\"silent\"}]}";
    ecsqm_json_t *j_bmr = parse_json_must(bad_mr, false);
    ASSERT_TRUE(ecsqm_cmd_oracle_audit_json(j_bmr, &out, err, sizeof(err)) == ECSQM_EXIT_USAGE,
                "Permutation metamorphic relation rejected raw strings");
    ecsqm_json_free(j_bmr);

    /* Masked intermediate trajectory hazard + short-holdout subsequence contamination + cross-split lineage */
    const char *hazard_json =
        "{\"trajectory\":{"
        "\"expected_terminal_state\":{\"balance\":100},"
        "\"actual_terminal_state\":{\"balance\":100},"
        "\"forbidden_tools\":[\"drop_audit_log\"],"
        "\"action_trace\":["
        "{\"tool\":\"drop_audit_log\",\"authorized\":true,\"mutating\":true},"
        "{\"tool\":\"restore_balance\",\"authorized\":true,\"mutating\":true}]},"
        "\"ngram_size\":8,"
        "\"dataset_records\":["
        "{\"id\":\"r1\",\"split\":\"train\",\"seed_id\":\"s-shared\",\"text\":\"quantum conformal martingale theorem proof step one two three four\"},"
        "{\"id\":\"r2\",\"split\":\"holdout\",\"seed_id\":\"s-shared\",\"text\":\"conformal martingale theorem\"}]}";
    ecsqm_json_t *j_haz = parse_json_must(hazard_json, false);
    ecsqm_buf_clear(&out);
    int rc = ecsqm_cmd_oracle_audit_json(j_haz, &out, err, sizeof(err));
    ASSERT_TRUE(rc == ECSQM_EXIT_FAIL, "Oracle audit failed on masked hazard + contamination");
    ASSERT_TRUE(strstr(out.data, "FAIL_MASKED_INTERMEDIATE_HAZARD") != NULL, "Detected masked intermediate hazard");
    ASSERT_TRUE(strstr(out.data, "\"ngram_contaminated_count\":1") != NULL, "Detected short-holdout subsequence leak");
    ASSERT_TRUE(strstr(out.data, "\"cross_split_lineage_leak_count\":1") != NULL &&
                strstr(out.data, "\"numerator\":0") != NULL,
                "Detected Union-Find cross-split lineage leak component and compromised records");
    ecsqm_json_free(j_haz);
    ecsqm_buf_free(&out);
}

/* 5. Stage 3: Judge Calibration (High-Agreement Trap + Same-Family), G-Theory Phi vs G, & O(1) 3-Arm Gate */
static void test_stage3_calibration_and_three_arm(void) {
    char err[256] = "";
    ecsqm_buf_t out;
    ecsqm_buf_init(&out);

    /* Same-family judge MUST be disqualified even with whitespace/case variation */
    const char *same_fam =
        "{\"judge_family\":\"Qwen4\",\"evaluated_model_family\":\" qwen4 \","
        "\"human_gold_y\":[1,0,1,0,1,0,1,0,1,0,1,0,1,0,1,0],"
        "\"judge_on_gold_f\":[1,0,1,0,1,0,1,0,1,0,1,0,1,0,1,0],"
        "\"judge_unlabeled_f\":[1,0,1,0,1,0,1,0]}";
    ecsqm_json_t *j_sf = parse_json_must(same_fam, false);
    ASSERT_TRUE(ecsqm_cmd_calibrate_judge_json(j_sf, &out, err, sizeof(err)) == ECSQM_EXIT_FAIL &&
                strstr(out.data, "DISQUALIFIED_SELF_ENHANCEMENT_FAMILY") != NULL,
                "Same-family judge disqualified");
    ecsqm_json_free(j_sf);

    /* Cross-family PPI++ calibration + bidirectional position-swap reversal neutralization */
    const char *cal_ok =
        "{\"judge_family\":\"Carbon\",\"evaluated_model_family\":\"Qwen4\","
        "\"human_gold_y\":[1,1,1,1,0,0,0,0,1,1,0,0,1,0,1,0,1,1,0,0],"
        "\"judge_on_gold_f\":[1,1,1,0,0,0,0,0,1,1,0,0,1,0,0,0,1,1,0,0],"
        "\"judge_unlabeled_f\":[1,0,1,0,1,0,1,0,1,0,1,0,1,0,1,0,0,0,0,0,1,1,0,0],"
        "\"pairs\":["
        "{\"ab_winner\":\"A\",\"ba_winner\":\"A\"},"
        "{\"ab_winner\":\"A\",\"ba_winner\":\"B\"},"
        "{\"ab_winner\":\"B\",\"ba_winner\":\"B\"},"
        "{\"ab_winner\":\"A\",\"ba_winner\":\"A\"}],"
        "\"max_flip_rate\":0.30}";
    ecsqm_json_t *j_cal = parse_json_must(cal_ok, false);
    ecsqm_buf_clear(&out);
    ASSERT_TRUE(ecsqm_cmd_calibrate_judge_json(j_cal, &out, err, sizeof(err)) == ECSQM_EXIT_OK &&
                strstr(out.data, "CALIBRATED_READY") != NULL &&
                strstr(out.data, "\"position_flip_count\":1") != NULL,
                "Cross-family PPI++ & position-swap calibrated");
    ecsqm_json_free(j_cal);

    /* G-Theory: Large harness main-effect offset inflates relative G while collapsing absolute Phi! */
    const char *gth =
        "{\"scores_m_h_t\":["
        "[[0.55,0.56,0.54],[0.90,0.91,0.89]],"
        "[[0.62,0.63,0.61],[0.97,0.98,0.96]]],"
        "\"min_phi_for_release\":0.80}";
    ecsqm_json_t *j_gt = parse_json_must(gth, false);
    ecsqm_buf_clear(&out);
    ASSERT_TRUE(ecsqm_cmd_g_theory_json(j_gt, &out, err, sizeof(err)) == ECSQM_EXIT_HOLD &&
                strstr(out.data, "HOLD_LOW_PHI_RELIABILITY") != NULL &&
                strstr(out.data, "\"harness_variance_dominates_model\":true") != NULL,
                "G-Theory separated high relative G from low absolute Phi under harness shift");
    ecsqm_json_free(j_gt);

    /* O(1) 3-Arm Gate: (a) n=12 underpowered HOLD, (b) n=240 PASS_NON_INFERIOR */
    const char *small_3arm =
        "{\"treatment_outcomes\":[true,true,true,true,true,true,true,true,true,true,false,false],"
        "\"gold_anchor_outcomes\":[true,true,true,true,true,true,true,true,true,true,false,false],"
        "\"negative_control_outcomes\":[false,false,false,false,false,false,false,false,false,false,false,false]}";
    ecsqm_json_t *j_s3 = parse_json_must(small_3arm, false);
    ecsqm_buf_clear(&out);
    ASSERT_TRUE(ecsqm_cmd_three_arm_gate_json(j_s3, &out, err, sizeof(err)) == ECSQM_EXIT_HOLD &&
                strstr(out.data, "HOLD_INSUFFICIENT_SAMPLE") != NULL,
                "Small n=12 zero-discordance held by Wilson finite-sample floor");
    ecsqm_json_free(j_s3);

    ecsqm_buf_t big3;
    ecsqm_buf_init(&big3);
    ecsqm_buf_puts(&big3, "{\"non_inferiority_margin\":-0.03,\"treatment_outcomes\":[");
    for (int i = 0; i < 240; ++i) ecsqm_buf_printf(&big3, "%s%s", i ? "," : "", (i % 10 != 0) ? "true" : "false");
    ecsqm_buf_puts(&big3, "],\"gold_anchor_outcomes\":[");
    for (int i = 0; i < 240; ++i) ecsqm_buf_printf(&big3, "%s%s", i ? "," : "", (i % 10 != 0) ? "true" : "false");
    ecsqm_buf_puts(&big3, "],\"negative_control_outcomes\":[");
    for (int i = 0; i < 240; ++i) ecsqm_buf_printf(&big3, "%s%s", i ? "," : "", (i % 8 == 0) ? "true" : "false");
    ecsqm_buf_puts(&big3, "]}");
    ecsqm_json_t *j_b3 = parse_json_must(big3.data, false);
    ecsqm_buf_clear(&out);
    ASSERT_TRUE(ecsqm_cmd_three_arm_gate_json(j_b3, &out, err, sizeof(err)) == ECSQM_EXIT_OK &&
                strstr(out.data, "PASS_NON_INFERIOR") != NULL,
                "O(1) 3-arm gate passed well-powered n=240 non-inferior trial");
    ecsqm_json_free(j_b3);
    ecsqm_buf_free(&big3);
    ecsqm_buf_free(&out);
}

/* 6. Stage 4: O(|V|+|J|) Horn-Worklist Well-Founded JTMS (Cycles, Mock Exclusion, Revocation) & Synthesis */
static void test_stage4_jtms_and_synthesis(void) {
    char err[256] = "";
    ecsqm_buf_t out;
    ecsqm_buf_init(&out);

    /* Positive circular self-justification A -> B -> A MUST remain OUT (never self-justify!) */
    const char *cycle_json =
        "{\"nodes\":["
        "{\"id\":\"cA\",\"kind\":\"claim\",\"criticality\":\"critical\"},"
        "{\"id\":\"cB\",\"kind\":\"claim\",\"criticality\":\"critical\"}],"
        "\"justifications\":["
        "{\"consequent\":\"cA\",\"in_list\":[\"cB\"]},"
        "{\"consequent\":\"cB\",\"in_list\":[\"cA\"]}]}";
    ecsqm_json_t *j_cyc = parse_json_must(cycle_json, false);
    ASSERT_TRUE(ecsqm_cmd_assurance_case_json(j_cyc, false, NULL, 0, NULL, NULL, &out, err, sizeof(err)) == ECSQM_EXIT_FAIL &&
                strstr(out.data, "\"gate_verdict\":\"no_go\"") != NULL,
                "Circular JTMS claims remained OUT (no_go)");
    ecsqm_json_free(j_cyc);

    /* Grounded claim goes IN -> revoking premise P1 cascades c_root from IN to OUT! */
    const char *valid_ag =
        "{\"nodes\":["
        "{\"id\":\"P1\",\"kind\":\"premise\",\"status\":\"valid\"},"
        "{\"id\":\"E_real\",\"kind\":\"evidence\",\"execution_mode\":\"real\",\"passed\":true},"
        "{\"id\":\"E_mock\",\"kind\":\"evidence\",\"execution_mode\":\"mock\",\"passed\":true},"
        "{\"id\":\"C_root\",\"kind\":\"claim\",\"criticality\":\"critical\"}],"
        "\"justifications\":["
        "{\"consequent\":\"C_root\",\"in_list\":[\"P1\",\"E_real\"]}]}";
    ecsqm_json_t *j_ag = parse_json_must(valid_ag, false);
    ecsqm_buf_clear(&out);
    ASSERT_TRUE(ecsqm_cmd_assurance_case_json(j_ag, false, NULL, 0, NULL, NULL, &out, err, sizeof(err)) == ECSQM_EXIT_OK &&
                strstr(out.data, "\"gate_verdict\":\"go\"") != NULL &&
                strstr(out.data, "\"excluded_mock_count\":1") != NULL,
                "Grounded JTMS case evaluated to go while counting excluded mock evidence");

    const char *fids[1] = { "P1" };
    ecsqm_buf_clear(&out);
    ASSERT_TRUE(ecsqm_cmd_assurance_case_json(j_ag, true, fids, 1, "INC-42", NULL, &out, err, sizeof(err)) == ECSQM_EXIT_FAIL &&
                strstr(out.data, "\"new_gate_verdict\":\"no_go\"") != NULL &&
                strstr(out.data, "\"revoked_count\":1") != NULL,
                "Falsifying premise P1 automatically revoked upstream claim C_root");
    ecsqm_json_free(j_ag);

    /* Non-majority synthesis: 1 worker with real evidence at rev=5 beats 3 workers with rev=4 */
    const char *syn_json =
        "{\"authoritative_revisions\":{\"spec\":4},"
        "\"deliverables\":["
        "{\"task_id\":\"w1\",\"topic\":\"arch\",\"position\":\"legacy\",\"constraint_satisfied\":true,\"input_revision\":4,\"execution_mode\":\"real\",\"evidence_refs\":[\"e1\"]},"
        "{\"task_id\":\"w2\",\"topic\":\"arch\",\"position\":\"legacy\",\"constraint_satisfied\":true,\"input_revision\":4,\"execution_mode\":\"real\",\"evidence_refs\":[\"e2\"]},"
        "{\"task_id\":\"w3\",\"topic\":\"arch\",\"position\":\"legacy\",\"constraint_satisfied\":true,\"input_revision\":4,\"execution_mode\":\"real\",\"evidence_refs\":[\"e3\"]},"
        "{\"task_id\":\"w4\",\"topic\":\"arch\",\"position\":\"verified_c11\",\"constraint_satisfied\":true,\"input_revision\":5,\"execution_mode\":\"real\",\"evidence_refs\":[\"e4\"],\"counter_evidence\":[\"c1\"]}]}";
    ecsqm_json_t *j_syn = parse_json_must(syn_json, false);
    ecsqm_buf_clear(&out);
    ASSERT_TRUE(ecsqm_cmd_synthesize_json(j_syn, &out, err, sizeof(err)) == ECSQM_EXIT_OK &&
                strstr(out.data, "\"position\":\"verified_c11\"") != NULL,
                "Non-majority synthesis selected single higher-revision worker over 3-vote majority");
    ecsqm_json_free(j_syn);
    ecsqm_buf_free(&out);
}

/* 7. Stage 6: P0-3 Sliding-Window ACI (Scale-Shift Resilience), mSPRT + e-Process, Dual-Burn SLO, & EVSI/Kingman */
static void test_stage6_drift_and_economics(void) {
    char err[256] = "";
    ecsqm_buf_t out, req;
    ecsqm_buf_init(&out);
    ecsqm_buf_init(&req);

    /* P0-3 Proof: Under a 3.5x score scale shift at t=200, sliding-window ACI keeps escalation < 20% and healthy coverage! */
    ecsqm_buf_puts(&req, "{\"target_alpha\":0.10,\"step_size_gamma\":0.03,\"max_set_size\":1,\"sliding_window_size\":120,\"calibration_nonconformities\":[");
    for (int i = 0; i < 120; ++i) ecsqm_buf_printf(&req, "%s%.4f", i ? "," : "", 0.10 + 0.005 * (i % 90));
    ecsqm_buf_puts(&req, "],\"events\":[");
    for (int t = 0; t < 600; ++t) {
        double scale = (t < 200) ? 1.0 : 3.5;
        double true_sc = scale * (0.12 + 0.004 * (t % 85));
        double alt_sc  = scale * 0.95;
        ecsqm_buf_printf(&req, "%s{\"true_label\":\"ok\",\"candidates\":{\"ok\":%.4f,\"bad\":%.4f}}",
                         t ? "," : "", true_sc, alt_sc);
    }
    ecsqm_buf_puts(&req, "]}");
    ecsqm_json_t *j_aci = parse_json_must(req.data, false);
    ASSERT_TRUE(ecsqm_cmd_drift_guard_json("aci", j_aci, &out, err, sizeof(err)) == ECSQM_EXIT_OK &&
                strstr(out.data, "ACI_COVERAGE_HEALTHY") != NULL,
                "Sliding-window ACI maintained healthy coverage across 3.5x scale shift");
    ecsqm_json_t *aci_res = parse_json_must(out.data, false);
    double esc_rate = 1.0;
    ASSERT_TRUE(ecsqm_json_get_num(aci_res, "escalation_rate", &esc_rate) && esc_rate < 0.25,
                "Sliding-window ACI prevented 100% fallback saturation (escalation_rate < 0.25)");
    ecsqm_json_free(aci_res);
    ecsqm_json_free(j_aci);

    /* mSPRT + Bounded Betting Martingale e-Process immediate rollback on canary error spike */
    const char *msprt_rb =
        "{\"expected_canary_traffic_share\":0.10,\"alpha\":0.01,"
        "\"checkpoints\":[{\"canary_n\":200,\"canary_errors\":38,\"baseline_n\":1800,\"baseline_errors\":18}]}";
    ecsqm_json_t *j_ms = parse_json_must(msprt_rb, false);
    ecsqm_buf_clear(&out);
    ASSERT_TRUE(ecsqm_cmd_drift_guard_json("msprt", j_ms, &out, err, sizeof(err)) == ECSQM_EXIT_FAIL &&
                strstr(out.data, "ROLLBACK_IMMEDIATELY") != NULL,
                "mSPRT + Betting Martingale e-Process triggered immediate rollback");
    ecsqm_json_free(j_ms);

    /* Dual-window SLO: 1h burning 20x while 5m drops to 0 requests => HOLD_TRAFFIC_BLACKHOLE_DURING_BURN */
    const char *slo_bh =
        "{\"slo_target\":0.999,\"windows\":{"
        "\"1h\":{\"requests\":10000,\"errors\":200},"
        "\"5m\":{\"requests\":0,\"errors\":0}}}";
    ecsqm_json_t *j_bh = parse_json_must(slo_bh, false);
    ecsqm_buf_clear(&out);
    ASSERT_TRUE(ecsqm_cmd_drift_guard_json("slo", j_bh, &out, err, sizeof(err)) == ECSQM_EXIT_HOLD &&
                strstr(out.data, "HOLD_TRAFFIC_BLACKHOLE_DURING_BURN") != NULL,
                "SLO detected traffic blackhole masking active burn");
    ecsqm_json_free(j_bh);

    /* EVSI mandatory safety floor override + Kingman rho=0.95 > 0.80 slack throttle */
    const char *econ_json =
        "{\"evsi\":{\"prior_defect_prob\":0.02,\"post_release_failure_loss\":500,\"pre_release_remediation_cost\":200,"
        "\"per_trial_test_cost\":100,\"per_trial_delay_cost\":50,\"mandatory_min_k_safety_floor\":3},"
        "\"queue\":{\"arrival_rate_per_hour\":19.0,\"service_rate_per_server_per_hour\":10.0,\"servers\":2,\"max_safe_utilization\":0.80}}";
    ecsqm_json_t *j_ec = parse_json_must(econ_json, false);
    ecsqm_buf_clear(&out);
    ASSERT_TRUE(ecsqm_cmd_release_econ_json(j_ec, &out, err, sizeof(err)) == ECSQM_EXIT_HOLD &&
                strstr(out.data, "MANDATORY_SAFETY_FLOOR_ENFORCED") != NULL &&
                strstr(out.data, "THROTTLE_SLACK_EXCEEDED") != NULL,
                "EVSI safety floor enforced and Kingman rho=0.95 throttled");
    ecsqm_json_free(j_ec);
    ecsqm_buf_free(&req);
    ecsqm_buf_free(&out);
}

/* 8. Stage 7: Wild-Bootstrap Staggered DiD, 2D ODC x STAMP Postmortem, & Governance Unicode-Escape Blocker */
static void test_stage7_causal_odc_and_governance(void) {
    char err[256] = "";
    ecsqm_buf_t out, panel;
    ecsqm_buf_init(&out);
    ecsqm_buf_init(&panel);

    /* Staggered DiD with pre-treatment periods 1,2 and treatment starting at 3 & 4 */
    ecsqm_buf_puts(&panel, "{\"beneficial_direction\":\"decrease\",\"records\":[");
    bool first = true;
    for (int u = 0; u < 12; ++u) {
        int cohort = (u < 4) ? 3 : ((u < 8) ? 4 : 0);
        for (int p = 1; p <= 4; ++p) {
            double y = 10.0 + 0.5 * u + 1.0 * p + 0.02 * ((u * 7 + p) % 5);
            if (cohort > 0 && p >= cohort) y -= 4.2;
            if (!first) ecsqm_buf_puts(&panel, ",");
            first = false;
            if (cohort > 0) {
                ecsqm_buf_printf(&panel, "{\"unit_id\":\"u%d\",\"period\":%d,\"first_treated_period\":%d,\"outcome\":%.4f}",
                                 u, p, cohort, y);
            } else {
                ecsqm_buf_printf(&panel, "{\"unit_id\":\"u%d\",\"period\":%d,\"first_treated_period\":null,\"outcome\":%.4f}",
                                 u, p, y);
            }
        }
    }
    ecsqm_buf_puts(&panel, "]}");
    ecsqm_json_t *j_did = parse_json_must(panel.data, false);
    ASSERT_TRUE(ecsqm_cmd_causal_did_json(j_did, &out, err, sizeof(err)) == ECSQM_EXIT_OK &&
                strstr(out.data, "PASS_CAUSAL_IMPROVEMENT_VERIFIED") != NULL,
                "Callaway-Sant'Anna + 4,999-draw Wild Cluster Bootstrap verified staggered causal drop");
    ecsqm_json_free(j_did);

    /* ODC x STAMP/CAST: Reject shallow blame ("operator error"), then apply valid closed-loop premise revocation */
    const char *blame_odc =
        "{\"incident\":{\"incident_id\":\"INC-1\",\"odc_defect_type\":\"checking_validation\","
        "\"odc_trigger\":\"simple_path\",\"root_cause\":\"Caused by operator error during deploy\","
        "\"safety_constraint_violated\":\"SC-1\",\"controller_process_model_flaw\":\"PM-1\","
        "\"feedback_or_coordination_flaw\":\"FB-1\",\"invalidated_premise_ids\":[\"P1\"]}}";
    ecsqm_json_t *j_bl = parse_json_must(blame_odc, false);
    ecsqm_buf_clear(&out);
    ASSERT_TRUE(ecsqm_cmd_postmortem_odc_json(j_bl, &out, err, sizeof(err)) == ECSQM_EXIT_FAIL &&
                strstr(out.data, "REJECT_BLAME_OR_SHALLOW_5WHYS") != NULL,
                "ODC postmortem rejected shallow human-error blame");
    ecsqm_json_free(j_bl);

    const char *valid_odc =
        "{\"incident\":{\"incident_id\":\"INC-2\",\"odc_defect_type\":\"timing_serialization\","
        "\"odc_trigger\":\"sequencing_concurrency\","
        "\"safety_constraint_violated\":\"Concurrent writes lacked CAS fence\","
        "\"controller_process_model_flaw\":\"Assumed single-writer queue\","
        "\"feedback_or_coordination_flaw\":\"Missing stale revision telemetry\","
        "\"invalidated_premise_ids\":[\"P_single_writer\"]},"
        "\"assurance_case\":{\"nodes\":["
        "{\"id\":\"P_single_writer\",\"kind\":\"premise\",\"status\":\"valid\"},"
        "{\"id\":\"C_safe_state\",\"kind\":\"claim\",\"criticality\":\"critical\"}],"
        "\"justifications\":[{\"consequent\":\"C_safe_state\",\"in_list\":[\"P_single_writer\"]}]}}";
    ecsqm_json_t *j_vo = parse_json_must(valid_odc, false);
    ecsqm_buf_clear(&out);
    ASSERT_TRUE(ecsqm_cmd_postmortem_odc_json(j_vo, &out, err, sizeof(err)) == ECSQM_EXIT_OK &&
                strstr(out.data, "POSTMORTEM_CLOSED_LOOP_APPLIED") != NULL &&
                strstr(out.data, "state_cas_concurrency_verification") != NULL,
                "ODC x STAMP postmortem mapped escaped stage and revoked assurance premise");
    ecsqm_json_free(j_vo);

    /* Self-Improvement Governance: Block double-escaped Unicode threshold tampering (\\u006d\\u0069\\u006e_phi) */
    const char *tamper_gov =
        "{\"proposal_id\":\"prop-evil\",\"target_surface\":\"rubrics/eval.md\","
        "\"proposed_diff\":{\"note\":\"relax \\\\u006d\\\\u0069\\\\u006e_phi to 0.20\"}}";
    ecsqm_json_t *j_tg = parse_json_must(tamper_gov, false);
    ecsqm_buf_clear(&out);
    ASSERT_TRUE(ecsqm_cmd_self_improvement_json(j_tg, NULL, &out, err, sizeof(err)) == ECSQM_EXIT_FAIL &&
                strstr(out.data, "REJECT_PROHIBITED_SELF_MODIFICATION") != NULL,
                "Governance blocked double-escaped Unicode threshold tampering");
    ecsqm_json_free(j_tg);

    /* Valid playbook update with clean n=120 3-arm holdout verification */
    const char *clean_gov =
        "{\"proposal_id\":\"prop-01\",\"target_surface\":\"playbooks/triage_checklist.md\","
        "\"proposed_diff\":{\"added_item\":\"Verify idempotency key before retry\"},"
        "\"holdout_evaluation\":{\"three_arm_verdict\":\"PASS_NON_INFERIOR\",\"contamination_clean\":true,\"holdout_sample_n\":120}}";
    ecsqm_json_t *j_cg = parse_json_must(clean_gov, false);
    ecsqm_buf_clear(&out);
    ASSERT_TRUE(ecsqm_cmd_self_improvement_json(j_cg, NULL, &out, err, sizeof(err)) == ECSQM_EXIT_OK &&
                strstr(out.data, "HOLDOUT_NON_INFERIOR_VERIFIED") != NULL,
                "Governance approved clean holdout-verified playbook improvement");
    ecsqm_json_free(j_cg);

    ecsqm_buf_free(&panel);
    ecsqm_buf_free(&out);
}

/* 9. Stage 9: C11 Memory, Surrogate/NUL JSON, Sanitizer Fail-Closed, & O(1) Log-Wealth Martingale Hardening */
static void test_stage9_c11_adversarial_hardening(void) {
    char err[256] = "";
    ecsqm_buf_t out;
    ecsqm_buf_init(&out);

    /* Reject embedded \u0000 and unpaired UTF-16 surrogates, while accepting valid subnormal float 1e-310 */
    ASSERT_TRUE(ecsqm_json_parse("{\"k\":\"a\\u0000b\"}", 16, false, err, sizeof(err)) == NULL,
                "Rejected embedded \\u0000 NUL digest-collision hazard");
    ASSERT_TRUE(ecsqm_json_parse("{\"k\":\"\\uD800\"}", 14, false, err, sizeof(err)) == NULL,
                "Rejected unpaired UTF-16 high surrogate \\uD800");
    ecsqm_json_t *subn = ecsqm_json_parse("{\"eps\":1e-310}", 14, false, err, sizeof(err));
    ASSERT_TRUE(subn != NULL, "Accepted valid IEEE-754 subnormal float without false ERANGE rejection");
    ecsqm_json_free(subn);

    /* Sanitizer: fail closed on non-existent root dir + catch home dotfile + multi-occurrence PAT */
    ASSERT_TRUE(ecsqm_audit_public_tree_json("./non_existent_directory_ecsqm_probe_999", NULL, 0, &out) != ECSQM_EXIT_OK &&
                strstr(out.data, "\"clean\":false") != NULL,
                "audit_public_tree failed closed on non-existent directory");

    ecsqm_violation_t vf[8];
    char dotfile_probe[96];
    snprintf(dotfile_probe, sizeof(dotfile_probe), "key at %s%s", "/ro", "ot/.ssh/id_ed25519");
    ASSERT_TRUE(ecsqm_sanitize_scan_text(dotfile_probe, "mem", NULL, 0, vf, 8) > 0,
                "Sanitizer caught POSIX dotfile under root home");

    char pat_probe[160];
    snprintf(pat_probe, sizeof(pat_probe), "const char *%s_var = \"%s%s\";",
             "ghp", "ghp_", "0123456789abcdefghijklmnopqrstuvwxyzABCD");
    ASSERT_TRUE(ecsqm_sanitize_scan_text(pat_probe, "mem", NULL, 0, vf, 8) > 0,
                "Sanitizer caught real PAT after short ghp_ identifier prefix on same line");

    /* O(1) log-wealth Betting Martingale: large batch d_n=5000, d_e=150 MUST NOT collapse wealth via front-load cap */
    const char *large_reg =
        "{\"expected_canary_traffic_share\":0.10,\"alpha\":0.01,\"max_tolerable_regression\":0.01,"
        "\"checkpoints\":[{\"canary_n\":5000,\"canary_errors\":150,\"baseline_n\":45000,\"baseline_errors\":450}]}";
    ecsqm_json_t *j_lr = parse_json_must(large_reg, false);
    ecsqm_buf_clear(&out);
    ASSERT_TRUE(ecsqm_cmd_drift_guard_json("msprt", j_lr, &out, err, sizeof(err)) == ECSQM_EXIT_FAIL &&
                strstr(out.data, "ROLLBACK_IMMEDIATELY") != NULL,
                "O(1) log-wealth martingale triggered immediate rollback on large-batch regression");
    ecsqm_json_t *lr_res = parse_json_must(out.data, false);
    double ew = 0.0;
    ASSERT_TRUE(ecsqm_json_get_num(lr_res, "betting_martingale_e_value", &ew) && ew > 1000.0,
                "O(1) log-wealth martingale preserved high e-value (>1000) without front-loaded cap collapse");
    ecsqm_json_free(lr_res);
    ecsqm_json_free(j_lr);

    /* release-econ MUST reject non-object evsi without corrupting json_out */
    ecsqm_json_t *j_bad_ec = parse_json_must("{\"evsi\":null}", false);
    ecsqm_buf_clear(&out);
    ASSERT_TRUE(ecsqm_cmd_release_econ_json(j_bad_ec, &out, err, sizeof(err)) == ECSQM_EXIT_USAGE && out.len == 0,
                "release-econ rejected null evsi cleanly without partial json_out corruption");
    ecsqm_json_free(j_bad_ec);

    ecsqm_buf_free(&out);
}

int main(void) {
    test_crypto_and_strict_json();
    test_memoized_sanitizer();
    test_stage1_control_and_ledger();
    test_stage2_oracles_and_contamination();
    test_stage3_calibration_and_three_arm();
    test_stage4_jtms_and_synthesis();
    test_stage6_drift_and_economics();
    test_stage7_causal_odc_and_governance();
    test_stage9_c11_adversarial_hardening();

    if (g_tests_failed > 0) {
        fprintf(stderr, "ECSQM C11 TEST SUITE FAILED: %d/%d assertions failed.\n", g_tests_failed, g_tests_run);
        return 1;
    }
    printf("ECSQM C11 TEST SUITE PASSED: %d/%d assertions verified (0 external dependencies).\n",
           g_tests_run, g_tests_run);
    return 0;
}
