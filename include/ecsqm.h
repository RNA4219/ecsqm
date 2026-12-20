/*
 * SPDX-License-Identifier: LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0
 *
 * E-CSQM (Epistemic & Control-Theoretic Swarm Quality Management Engine)
 * Pure Zero-Dependency ISO C11 Core Header
 *
 * Copyright (c) 2026 R_N_A (Original developer: RNA4219)
 * Licensed under RNA-TPSAL-1.0 AND MITNC-1.0 (MIT + NO CLAUDE License; see LICENSE, LICENSE-MITNC, and NOTICE).
 */

#ifndef ECSQM_H
#define ECSQM_H

#ifdef __MINGW32__
#ifndef __USE_MINGW_ANSI_STDIO
#define __USE_MINGW_ANSI_STDIO 1
#endif
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ECSQM_VERSION "0.3.3-c11"
#define ECSQM_SCHEMA_VERSION "ecsqm.report.v1"

#define ECSQM_EXIT_OK    0
#define ECSQM_EXIT_FAIL  1
#define ECSQM_EXIT_HOLD  2
#define ECSQM_EXIT_USAGE 3

/* ---------------- Dynamic String Buffer ---------------- */

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
} ecsqm_buf_t;

void ecsqm_buf_init(ecsqm_buf_t *b);
void ecsqm_buf_free(ecsqm_buf_t *b);
void ecsqm_buf_clear(ecsqm_buf_t *b);
bool ecsqm_buf_reserve(ecsqm_buf_t *b, size_t extra);
bool ecsqm_buf_append(ecsqm_buf_t *b, const char *s, size_t n);
bool ecsqm_buf_puts(ecsqm_buf_t *b, const char *s);
bool ecsqm_buf_printf(ecsqm_buf_t *b, const char *fmt, ...);
bool ecsqm_buf_append_json_str(ecsqm_buf_t *b, const char *s);
bool ecsqm_buf_append_json_str_n(ecsqm_buf_t *b, const char *s, size_t len);
bool ecsqm_utf8_validate(const char *s, size_t len, bool reject_nul);
char *ecsqm_read_file_raw(const char *path, size_t *out_len);
char *ecsqm_read_file_utf8(const char *path, size_t *out_len);
bool ecsqm_write_file_atomic_or_append(const char *path, const char *data, size_t len, bool append, bool fsync_disk);

typedef struct {
    intptr_t os_handle;
    char    *lock_path;
} ecsqm_file_lock_t;

bool ecsqm_file_lock_acquire(ecsqm_file_lock_t *lk, const char *target_path);
void ecsqm_file_lock_release(ecsqm_file_lock_t *lk);

/* ---------------- Cryptography & Fast Hashing ---------------- */

void     ecsqm_secure_zero(void *ptr, size_t len);
void     ecsqm_sha256(const void *data, size_t len, uint8_t out32[32]);
void     ecsqm_sha256_hex(const void *data, size_t len, char out_hex65[65]);
void     ecsqm_hmac_sha256_hex(const void *key, size_t key_len, const void *msg, size_t msg_len, char out_hex65[65]);
bool     ecsqm_timingsafe_eq(const char *a, const char *b, size_t len);
uint64_t ecsqm_fnv1a64(const void *data, size_t len);

/* ---------------- Strict & Canonical JSON DOM ---------------- */

typedef enum {
    ECSQM_JSON_NULL = 0,
    ECSQM_JSON_BOOL,
    ECSQM_JSON_INT,
    ECSQM_JSON_FLOAT,
    ECSQM_JSON_STR,
    ECSQM_JSON_ARR,
    ECSQM_JSON_OBJ
} ecsqm_json_kind_t;

typedef struct ecsqm_json ecsqm_json_t;

typedef struct {
    char         *key;
    ecsqm_json_t *val;
} ecsqm_json_kv_t;

struct ecsqm_json {
    ecsqm_json_kind_t kind;
    union {
        bool   b;
        int64_t i;
        double f;
        struct {
            char  *ptr;
            size_t len;
        } s;
        struct {
            ecsqm_json_t **items;
            size_t         count;
            size_t         cap;
        } arr;
        struct {
            ecsqm_json_kv_t *pairs;
            size_t           count;
            size_t           cap;
        } obj;
    } u;
};

ecsqm_json_t       *ecsqm_json_parse(const char *src, size_t len, bool strict_integers_only, char *err_buf, size_t err_cap);
void                ecsqm_json_free(ecsqm_json_t *v);
const ecsqm_json_t *ecsqm_json_get(const ecsqm_json_t *obj, const char *key);
const char         *ecsqm_json_get_str(const ecsqm_json_t *obj, const char *key, const char *def_val);
bool                ecsqm_json_get_int(const ecsqm_json_t *obj, const char *key, int64_t *out_val);
bool                ecsqm_json_get_num(const ecsqm_json_t *obj, const char *key, double *out_val);
bool                ecsqm_json_get_bool_strict(const ecsqm_json_t *obj, const char *key, bool *out_val);
bool                ecsqm_json_dump_canonical(const ecsqm_json_t *v, ecsqm_buf_t *out, bool strict_no_floats);
int                 ecsqm_wal_try_replay_disk(
    const char *disk_path,
    const char *idem_key,
    const char *actor_id,
    const ecsqm_json_t *mutations,
    const ecsqm_json_t *read_versions,
    ecsqm_buf_t *receipt_out
);

/* ---------------- Stage 0: Strict Rational Metrics & Public Contracts ---------------- */

typedef struct {
    char    metric_id[192];
    char    name[320];
    int64_t numerator;
    int64_t denominator;
    bool    critical;
    bool    has_baseline;
    int64_t base_numerator;
    int64_t base_denominator;
} ecsqm_rational_t;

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
);
bool ecsqm_rational_to_json(const ecsqm_rational_t *m, ecsqm_buf_t *out);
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
);

/* ---------------- Stage 0 (P0-4): Memoized Zero-Leak Sanitizer ---------------- */

typedef struct {
    char   file[1024];
    size_t line;
    char   rule[96];
    char   redacted[64];
} ecsqm_violation_t;

void   ecsqm_sanitize_compute_digest16(const char *token, char out17[17]);
size_t ecsqm_sanitize_scan_text(
    const char *text,
    const char *source_label,
    const char **extra_denied_hashes16,
    size_t extra_hash_count,
    ecsqm_violation_t *out_findings,
    size_t max_findings
);
int ecsqm_audit_public_tree_json(
    const char *root_dir,
    const char **extra_denied_hashes16,
    size_t extra_hash_count,
    ecsqm_buf_t *json_out
);

/* ---------------- Stage 1: WAL Ledger, Context Admission & Control-Plane STPA ---------------- */

int ecsqm_cmd_control_gate_json(const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap);
int ecsqm_wal_ledger_self_test(char *err_buf, size_t err_cap);
int ecsqm_wal_commit_disk_json(
    const char *disk_path,
    const char *idem_key,
    const char *actor_id,
    const ecsqm_json_t *mutations,
    const ecsqm_json_t *read_versions,
    ecsqm_buf_t *receipt_out,
    char *err_buf,
    size_t err_cap
);
int64_t ecsqm_wal_get_disk_revision(const char *disk_path, const char *key, ecsqm_json_t **out_state_val);
bool ecsqm_wal_checkpoint_put(const char *ledger_path, const char *batch_id, const char *item_id, const char *result_json);
bool ecsqm_wal_checkpoint_load_map(const char *ledger_path, const char *batch_id, ecsqm_json_t **out_obj_map);

/* ---------------- Stage 2 (P1-2): Behavioral Oracles, Trajectory & Contamination ---------------- */

int ecsqm_cmd_oracle_audit_json(const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap);

/* ---------------- Stage 3 (P0-2): Judge Calibration, G-Theory & O(1) 3-Arm Non-Inferiority ---------------- */

double ecsqm_inv_normal_cdf(double p);
int ecsqm_cmd_calibrate_judge_json(const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap);
int ecsqm_cmd_g_theory_json(const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap);
int ecsqm_cmd_three_arm_gate_json(const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap);

/* ---------------- Stage 4 (P1-1): O(V+J) Horn-Worklist JTMS Assurance & Non-Majority Synthesis ---------------- */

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
);
int ecsqm_cmd_synthesize_json(const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap);

/* ---------------- Stage 6 (P0-3 / P2-1): Sliding-Window ACI, mSPRT + e-Process, Dual-Burn SLO & Econ ---------------- */

int ecsqm_cmd_drift_guard_json(const char *mode, const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap);
int ecsqm_cmd_release_econ_json(const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap);

/* ---------------- Stage 5 & 7 (P0-1 / P1-3 / P2-1): Pre-Indexed KB, Wild-Bootstrap DiD, ODC, Gov & Native HTTP Batch ---------------- */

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
);
int ecsqm_cmd_causal_did_json(const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap);
int ecsqm_cmd_postmortem_odc_json(const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap);
int ecsqm_cmd_self_improvement_json(const ecsqm_json_t *payload, const char *ledger_path, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap);
ecsqm_json_t *ecsqm_extract_llm_json_object(const char *raw_content);
int ecsqm_cmd_local_batch_json(
    const ecsqm_json_t *payload,
    const char *output_jsonl_path,
    const char *ledger_path,
    const char *base_url_override,
    int max_concurrency,
    ecsqm_buf_t *json_out,
    char *err_buf,
    size_t err_cap
);

/* ---------------- Unified CLI Entrypoint ---------------- */

int ecsqm_cli_main(int argc, char **argv);

#ifdef __cplusplus
}
#endif

#endif /* ECSQM_H */
