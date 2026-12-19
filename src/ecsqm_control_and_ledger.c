/*
 * SPDX-License-Identifier: LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 R_N_A (Original developer: RNA4219)
 *
 * Stage 1 (C11 Native):
 *   1. Crash-Durable Append-Only NDJSON WAL State, Optimistic CAS (`read_versions`), & Idempotency Receipt Ledger
 *   2. Two-Phase Prompt Context Admission (`L3_ADMITTED` / `L4_CONTEXT_PRESENT`) & Case-Insensitive Role-Framing Guard
 *   3. Control/Data Plane Taint Isolation, Collision-Free JSON-Tuple HMAC-SHA256 `ApprovalBinding`, & STPA 4-Guideword Gate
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

/* ---------------- 1. Crash-Durable NDJSON WAL State & Idempotency Ledger ---------------- */

static char *c11_strdup(const char *s) {
    size_t n = s ? strlen(s) : 0;
    char *p = (char *)malloc(n + 1);
    if (p) {
        if (n > 0) memcpy(p, s, n);
        p[n] = '\0';
    }
    return p;
}

typedef struct {
    char    key[128];
    char   *val_json;
    int64_t rev;
} wal_kv_t;

typedef struct {
    char  idem_key[128];
    char  payload_sha256[65];
    char *receipt_json;
} wal_rcpt_t;

typedef struct {
    wal_kv_t   *states;
    size_t      state_cnt;
    wal_rcpt_t *rcpts;
    size_t      rcpt_cnt;
} wal_mem_t;

static void wal_mem_free(wal_mem_t *m) {
    for (size_t i = 0; i < m->state_cnt; ++i) free(m->states[i].val_json);
    free(m->states);
    for (size_t i = 0; i < m->rcpt_cnt; ++i) free(m->rcpts[i].receipt_json);
    free(m->rcpts);
    memset(m, 0, sizeof(*m));
}

static int64_t wal_get_rev(const wal_mem_t *m, const char *key) {
    for (size_t i = 0; i < m->state_cnt; ++i) {
        if (strcmp(m->states[i].key, key) == 0) return m->states[i].rev;
    }
    return 0;
}

static const char *wal_get_val_json(const wal_mem_t *m, const char *key) {
    for (size_t i = 0; i < m->state_cnt; ++i) {
        if (strcmp(m->states[i].key, key) == 0) return m->states[i].val_json;
    }
    return NULL;
}

static void wal_apply_kv(wal_mem_t *m, const char *key, const char *val_json, int64_t rev) {
    for (size_t i = 0; i < m->state_cnt; ++i) {
        if (strcmp(m->states[i].key, key) == 0) {
            free(m->states[i].val_json);
            m->states[i].val_json = c11_strdup(val_json);
            m->states[i].rev = rev;
            return;
        }
    }
    wal_kv_t *ns = (wal_kv_t *)realloc(m->states, (m->state_cnt + 1) * sizeof(wal_kv_t));
    if (!ns) return;
    m->states = ns;
    snprintf(m->states[m->state_cnt].key, sizeof(m->states[0].key), "%s", key);
    m->states[m->state_cnt].val_json = c11_strdup(val_json);
    m->states[m->state_cnt].rev = rev;
    m->state_cnt++;
}

static void wal_load_from_disk(wal_mem_t *m, const char *path) {
    memset(m, 0, sizeof(*m));
    if (!path || !*path || strcmp(path, ":memory:") == 0) return;
    size_t flen = 0;
    char *raw = ecsqm_read_file_utf8(path, &flen);
    if (!raw) return;

    const char *p = raw;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t l = nl ? (size_t)(nl - p) : strlen(p);
        if (l > 0 && p[l - 1] == '\r') l--;
        if (l > 2) {
            char err[128];
            ecsqm_json_t *row = ecsqm_json_parse(p, l, false, err, sizeof(err));
            if (row && row->kind == ECSQM_JSON_OBJ) {
                const char *op = ecsqm_json_get_str(row, "op", "");
                if (strcmp(op, "mutate") == 0) {
                    const ecsqm_json_t *muts = ecsqm_json_get(row, "mutations");
                    const ecsqm_json_t *nrevs = ecsqm_json_get(row, "new_revisions");
                    if (muts && muts->kind == ECSQM_JSON_OBJ && nrevs && nrevs->kind == ECSQM_JSON_OBJ) {
                        for (size_t i = 0; i < muts->u.obj.count; ++i) {
                            const char *mk = muts->u.obj.pairs[i].key;
                            int64_t nr = 0;
                            if (ecsqm_json_get_int(nrevs, mk, &nr)) {
                                ecsqm_buf_t vb;
                                ecsqm_buf_init(&vb);
                                ecsqm_json_dump_canonical(muts->u.obj.pairs[i].val, &vb, false);
                                wal_apply_kv(m, mk, vb.data ? vb.data : "null", nr);
                                ecsqm_buf_free(&vb);
                            }
                        }
                    }
                    const char *ik = ecsqm_json_get_str(row, "idempotency_key", "");
                    const char *psha = ecsqm_json_get_str(row, "payload_sha256", "");
                    const ecsqm_json_t *rcpt = ecsqm_json_get(row, "receipt");
                    if (*ik && *psha && rcpt) {
                        ecsqm_buf_t rb;
                        ecsqm_buf_init(&rb);
                        ecsqm_json_dump_canonical(rcpt, &rb, false);
                        wal_rcpt_t *nr = (wal_rcpt_t *)realloc(m->rcpts, (m->rcpt_cnt + 1) * sizeof(wal_rcpt_t));
                        if (nr) {
                            m->rcpts = nr;
                            snprintf(m->rcpts[m->rcpt_cnt].idem_key, sizeof(m->rcpts[0].idem_key), "%s", ik);
                            snprintf(m->rcpts[m->rcpt_cnt].payload_sha256, sizeof(m->rcpts[0].payload_sha256), "%s", psha);
                            m->rcpts[m->rcpt_cnt].receipt_json = rb.data;
                            m->rcpt_cnt++;
                        } else {
                            ecsqm_buf_free(&rb);
                        }
                    }
                }
            }
            ecsqm_json_free(row);
        }
        if (!nl) break;
        p = nl + 1;
    }
    free(raw);
}

/* Shared WAL CAS commit engine used by self-improvement, batch runner, and tests.
 * Returns: 0=committed/replayed, 1=StaleRevisionError, 2=IdempotencyConflictError, 3=UsageError
 */
static int ecsqm_wal_commit_mutation_internal(
    wal_mem_t *mem,
    const char *disk_path,
    const char *idem_key,
    const char *actor_id,
    const ecsqm_json_t *mutations,
    const ecsqm_json_t *read_versions,
    ecsqm_buf_t *receipt_out,
    char *err_buf,
    size_t err_cap
) {
    if (!idem_key || !*idem_key || !actor_id || !*actor_id ||
        !mutations || mutations->kind != ECSQM_JSON_OBJ || mutations->u.obj.count == 0) {
        if (err_buf) snprintf(err_buf, err_cap, "Invalid idempotency_key, actor_id, or empty mutations");
        return 3;
    }
    if (!read_versions || read_versions->kind != ECSQM_JSON_OBJ) {
        if (err_buf) snprintf(err_buf, err_cap, "Optimistic CAS requires explicit read_versions object");
        return 3;
    }
    /* Require full CAS coverage for every mutated key */
    for (size_t i = 0; i < mutations->u.obj.count; ++i) {
        const char *mk = mutations->u.obj.pairs[i].key;
        if (!*mk) {
            if (err_buf) snprintf(err_buf, err_cap, "Empty mutation key forbidden");
            return 3;
        }
        int64_t dummy = 0;
        if (!ecsqm_json_get_int(read_versions, mk, &dummy) || dummy < 0) {
            if (err_buf) snprintf(err_buf, err_cap, "Missing strict integer read_versions coverage for key '%s'", mk);
            return 3;
        }
    }

    ecsqm_buf_t preimage;
    ecsqm_buf_init(&preimage);
    ecsqm_buf_puts(&preimage, "{\"actor\":");
    ecsqm_buf_append_json_str(&preimage, actor_id);
    ecsqm_buf_puts(&preimage, ",\"mutations\":");
    ecsqm_json_dump_canonical(mutations, &preimage, false);
    ecsqm_buf_puts(&preimage, ",\"read_versions\":");
    ecsqm_json_dump_canonical(read_versions, &preimage, true);
    ecsqm_buf_puts(&preimage, "}");

    char psha[65];
    ecsqm_sha256_hex(preimage.data, preimage.len, psha);
    ecsqm_buf_free(&preimage);

    for (size_t i = 0; i < mem->rcpt_cnt; ++i) {
        if (strcmp(mem->rcpts[i].idem_key, idem_key) == 0) {
            if (strcmp(mem->rcpts[i].payload_sha256, psha) != 0) {
                if (err_buf) snprintf(err_buf, err_cap, "IdempotencyConflictError on key '%s'", idem_key);
                return 2;
            }
            if (receipt_out) {
                ecsqm_buf_printf(receipt_out, "{\"replayed_idempotent\":true,\"cached_receipt\":%s}", mem->rcpts[i].receipt_json);
            }
            return 0;
        }
    }

    /* Check all declared read_versions */
    for (size_t i = 0; i < read_versions->u.obj.count; ++i) {
        const char *rk = read_versions->u.obj.pairs[i].key;
        const ecsqm_json_t *rv = read_versions->u.obj.pairs[i].val;
        if (!rv || rv->kind != ECSQM_JSON_INT || rv->u.i < 0) {
            if (err_buf) snprintf(err_buf, err_cap, "read_versions['%s'] must be strict int >= 0", rk);
            return 3;
        }
        int64_t actual = wal_get_rev(mem, rk);
        if (actual != rv->u.i) {
            if (err_buf) snprintf(err_buf, err_cap, "StaleRevisionError on '%s': expected %lld, actual %lld",
                                  rk, (long long)rv->u.i, (long long)actual);
            return 1;
        }
    }

    /* Build new_revisions & receipt BEFORE disk write so failed disk writes never mutate state */
    ecsqm_buf_t nrev_json;
    ecsqm_buf_init(&nrev_json);
    ecsqm_buf_puts(&nrev_json, "{");
    for (size_t i = 0; i < mutations->u.obj.count; ++i) {
        const char *mk = mutations->u.obj.pairs[i].key;
        int64_t next_r = wal_get_rev(mem, mk) + 1;
        if (i > 0) ecsqm_buf_puts(&nrev_json, ",");
        ecsqm_buf_append_json_str(&nrev_json, mk);
        ecsqm_buf_printf(&nrev_json, ":%lld", (long long)next_r);
    }
    ecsqm_buf_puts(&nrev_json, "}");

    size_t seq = mem->rcpt_cnt + 1;
    ecsqm_buf_t rcpt;
    ecsqm_buf_init(&rcpt);
    ecsqm_buf_printf(&rcpt, "{\"actor_id\":");
    ecsqm_buf_append_json_str(&rcpt, actor_id);
    ecsqm_buf_printf(&rcpt, ",\"event_seq\":%zu,\"idempotency_key\":", seq);
    ecsqm_buf_append_json_str(&rcpt, idem_key);
    ecsqm_buf_printf(&rcpt, ",\"new_revisions\":%s,\"payload_sha256\":\"%s\",\"receipt_id\":\"rcpt-%06zu\",\"replayed_idempotent\":false}",
                     nrev_json.data, psha, seq);

    if (disk_path && *disk_path && strcmp(disk_path, ":memory:") != 0) {
        ecsqm_buf_t wal_line;
        ecsqm_buf_init(&wal_line);
        ecsqm_buf_puts(&wal_line, "{\"op\":\"mutate\",\"idempotency_key\":");
        ecsqm_buf_append_json_str(&wal_line, idem_key);
        ecsqm_buf_printf(&wal_line, ",\"payload_sha256\":\"%s\",\"mutations\":", psha);
        ecsqm_json_dump_canonical(mutations, &wal_line, false);
        ecsqm_buf_printf(&wal_line, ",\"new_revisions\":%s,\"receipt\":%s}\n", nrev_json.data, rcpt.data);
        bool ok = ecsqm_write_file_atomic_or_append(disk_path, wal_line.data, wal_line.len, true, true);
        ecsqm_buf_free(&wal_line);
        if (!ok) {
            ecsqm_buf_free(&nrev_json);
            ecsqm_buf_free(&rcpt);
            if (err_buf) snprintf(err_buf, err_cap, "WAL fsync write failed on '%s'", disk_path);
            return 3;
        }
    }

    for (size_t i = 0; i < mutations->u.obj.count; ++i) {
        const char *mk = mutations->u.obj.pairs[i].key;
        int64_t next_r = wal_get_rev(mem, mk) + 1;
        ecsqm_buf_t vb;
        ecsqm_buf_init(&vb);
        ecsqm_json_dump_canonical(mutations->u.obj.pairs[i].val, &vb, false);
        wal_apply_kv(mem, mk, vb.data ? vb.data : "null", next_r);
        ecsqm_buf_free(&vb);
    }

    wal_rcpt_t *nr = (wal_rcpt_t *)realloc(mem->rcpts, (mem->rcpt_cnt + 1) * sizeof(wal_rcpt_t));
    if (nr) {
        mem->rcpts = nr;
        snprintf(mem->rcpts[mem->rcpt_cnt].idem_key, sizeof(mem->rcpts[0].idem_key), "%s", idem_key);
        snprintf(mem->rcpts[mem->rcpt_cnt].payload_sha256, sizeof(mem->rcpts[0].payload_sha256), "%s", psha);
        mem->rcpts[mem->rcpt_cnt].receipt_json = c11_strdup(rcpt.data);
        mem->rcpt_cnt++;
    }

    if (receipt_out) ecsqm_buf_append(receipt_out, rcpt.data, rcpt.len);
    ecsqm_buf_free(&nrev_json);
    ecsqm_buf_free(&rcpt);
    return 0;
}

int ecsqm_wal_commit_disk_json(
    const char *disk_path,
    const char *idem_key,
    const char *actor_id,
    const ecsqm_json_t *mutations,
    const ecsqm_json_t *read_versions,
    ecsqm_buf_t *receipt_out,
    char *err_buf,
    size_t err_cap
) {
    wal_mem_t mem;
    wal_load_from_disk(&mem, disk_path);
    int rc = ecsqm_wal_commit_mutation_internal(&mem, disk_path, idem_key, actor_id, mutations, read_versions, receipt_out, err_buf, err_cap);
    wal_mem_free(&mem);
    return rc;
}

int64_t ecsqm_wal_get_disk_revision(const char *disk_path, const char *key, ecsqm_json_t **out_state_val) {
    if (out_state_val) *out_state_val = NULL;
    if (!key || !*key) return 0;
    wal_mem_t mem;
    wal_load_from_disk(&mem, disk_path);
    int64_t rev = wal_get_rev(&mem, key);
    if (out_state_val && rev > 0) {
        const char *vj = wal_get_val_json(&mem, key);
        if (vj) {
            char perr[128];
            *out_state_val = ecsqm_json_parse(vj, strlen(vj), false, perr, sizeof(perr));
        }
    }
    wal_mem_free(&mem);
    return rev;
}

bool ecsqm_wal_checkpoint_put(const char *ledger_path, const char *batch_id, const char *item_id, const char *result_json) {
    if (!ledger_path || !*ledger_path || strcmp(ledger_path, ":memory:") == 0) return true;
    ecsqm_buf_t line;
    ecsqm_buf_init(&line);
    ecsqm_buf_puts(&line, "{\"op\":\"checkpoint\",\"batch_id\":");
    ecsqm_buf_append_json_str(&line, batch_id);
    ecsqm_buf_puts(&line, ",\"item_id\":");
    ecsqm_buf_append_json_str(&line, item_id);
    ecsqm_buf_printf(&line, ",\"status\":\"completed\",\"result\":%s}\n", result_json ? result_json : "{}");
    bool ok = ecsqm_write_file_atomic_or_append(ledger_path, line.data, line.len, true, true);
    ecsqm_buf_free(&line);
    return ok;
}

bool ecsqm_wal_checkpoint_load_map(const char *ledger_path, const char *batch_id, ecsqm_json_t **out_obj_map) {
    char err[128];
    ecsqm_json_t *map_obj = ecsqm_json_parse("{}", 2, false, err, sizeof(err));
    if (!map_obj) return false;
    *out_obj_map = map_obj;
    if (!ledger_path || !*ledger_path || strcmp(ledger_path, ":memory:") == 0) return true;

    size_t flen = 0;
    char *raw = ecsqm_read_file_utf8(ledger_path, &flen);
    if (!raw) return true;

    const char *p = raw;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t l = nl ? (size_t)(nl - p) : strlen(p);
        if (l > 0 && p[l - 1] == '\r') l--;
        if (l > 2) {
            ecsqm_json_t *row = ecsqm_json_parse(p, l, false, err, sizeof(err));
            if (row && row->kind == ECSQM_JSON_OBJ) {
                if (strcmp(ecsqm_json_get_str(row, "op", ""), "checkpoint") == 0 &&
                    strcmp(ecsqm_json_get_str(row, "batch_id", ""), batch_id) == 0 &&
                    strcmp(ecsqm_json_get_str(row, "status", ""), "completed") == 0) {
                    const char *iid = ecsqm_json_get_str(row, "item_id", "");
                    const ecsqm_json_t *res = ecsqm_json_get(row, "result");
                    /* Once completed, never overwrite or downgrade */
                    if (*iid && res && !ecsqm_json_get(map_obj, iid)) {
                        ecsqm_buf_t tmp;
                        ecsqm_buf_init(&tmp);
                        ecsqm_json_dump_canonical(res, &tmp, false);
                        ecsqm_json_t *cloned = ecsqm_json_parse(tmp.data, tmp.len, false, err, sizeof(err));
                        ecsqm_buf_free(&tmp);
                        if (cloned) {
                            if (map_obj->u.obj.count == map_obj->u.obj.cap) {
                                size_t nc = map_obj->u.obj.cap ? map_obj->u.obj.cap * 2 : 16;
                                ecsqm_json_kv_t *np = (ecsqm_json_kv_t *)realloc(map_obj->u.obj.pairs, nc * sizeof(ecsqm_json_kv_t));
                                if (np) { map_obj->u.obj.pairs = np; map_obj->u.obj.cap = nc; }
                            }
                            if (map_obj->u.obj.count < map_obj->u.obj.cap) {
                                map_obj->u.obj.pairs[map_obj->u.obj.count].key = c11_strdup(iid);
                                map_obj->u.obj.pairs[map_obj->u.obj.count].val = cloned;
                                map_obj->u.obj.count++;
                            } else {
                                ecsqm_json_free(cloned);
                            }
                        }
                    }
                }
            }
            ecsqm_json_free(row);
        }
        if (!nl) break;
        p = nl + 1;
    }
    free(raw);
    return true;
}

int ecsqm_wal_ledger_self_test(char *err_buf, size_t err_cap) {
    const char *tmp_wal = "ecsqm_wal_selftest.tmp.ndjson";
    remove(tmp_wal);
    wal_mem_t mem;
    wal_load_from_disk(&mem, tmp_wal);
    ecsqm_json_t *m1 = ecsqm_json_parse("{\"stage\":\"canary\",\"pct\":5}", 26, false, err_buf, err_cap);
    ecsqm_json_t *rv0 = ecsqm_json_parse("{\"stage\":0,\"pct\":0}", 19, true, err_buf, err_cap);
    ecsqm_json_t *m2 = ecsqm_json_parse("{\"stage\":\"prod\"}", 16, false, err_buf, err_cap);
    ecsqm_json_t *rv_stale = ecsqm_json_parse("{\"stage\":0}", 11, true, err_buf, err_cap);
    ecsqm_json_t *rv_fresh = ecsqm_json_parse("{\"stage\":1}", 11, true, err_buf, err_cap);

    ecsqm_buf_t r1, r1_rep;
    ecsqm_buf_init(&r1);
    ecsqm_buf_init(&r1_rep);

    int rc = ecsqm_wal_commit_mutation_internal(&mem, tmp_wal, "idem-1", "w1", m1, rv0, &r1, err_buf, err_cap);
    int rc_rep = ecsqm_wal_commit_mutation_internal(&mem, tmp_wal, "idem-1", "w1", m1, rv0, &r1_rep, err_buf, err_cap);
    int rc_conflict = ecsqm_wal_commit_mutation_internal(&mem, tmp_wal, "idem-1", "w1", m2, rv_fresh, NULL, err_buf, err_cap);
    int rc_stale = ecsqm_wal_commit_mutation_internal(&mem, tmp_wal, "idem-2", "w2", m2, rv_stale, NULL, err_buf, err_cap);
    int rc_ok2 = ecsqm_wal_commit_mutation_internal(&mem, tmp_wal, "idem-3", "w2", m2, rv_fresh, NULL, err_buf, err_cap);

    /* Crash-recovery reload verification from fsynced NDJSON WAL on disk */
    wal_mem_t recovered;
    wal_load_from_disk(&recovered, tmp_wal);
    bool rec_ok = (wal_get_rev(&recovered, "stage") == 2 && recovered.rcpt_cnt == 2);
    wal_mem_free(&recovered);
    remove(tmp_wal);

    bool ok = (rc == 0 && rc_rep == 0 && strstr(r1_rep.data, "\"replayed_idempotent\":true") != NULL &&
               rc_conflict == 2 && rc_stale == 1 && rc_ok2 == 0 && wal_get_rev(&mem, "stage") == 2 && rec_ok);

    ecsqm_buf_free(&r1);
    ecsqm_buf_free(&r1_rep);
    ecsqm_json_free(m1); ecsqm_json_free(rv0); ecsqm_json_free(m2);
    ecsqm_json_free(rv_stale); ecsqm_json_free(rv_fresh);
    wal_mem_free(&mem);
    if (!ok && err_buf && err_cap > 0) snprintf(err_buf, err_cap, "WAL CAS/idempotency self-test failed");
    return ok ? 0 : 1;
}

/* ---------------- 2. Two-Phase Context Admission (`L3_ADMITTED` + `L4_CONTEXT_PRESENT`) ---------------- */

static int64_t estimate_tokens_conservative(const char *s) {
    if (!s || !*s) return 1;
    size_t byte_len = strlen(s);
    int64_t ascii_tok = 0, non_ascii = 0, punct = 0;
    size_t run = 0;
    for (size_t i = 0; i < byte_len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 128U) {
            if (run > 0) { ascii_tok += (int64_t)((run + 3) / 3); run = 0; }
            if ((c & 0xC0U) != 0x80U) non_ascii++;
        } else if (isalnum(c) || c == '_' || c == '.' || c == '-') {
            run++;
        } else {
            if (run > 0) { ascii_tok += (int64_t)((run + 3) / 3); run = 0; }
            if (!isspace(c)) punct++;
        }
    }
    if (run > 0) ascii_tok += (int64_t)((run + 3) / 3);
    int64_t struct_est = (int64_t)ceil((double)ascii_tok * 1.25 + (double)non_ascii * 1.3 + (double)punct * 0.5);
    int64_t byte_floor = (int64_t)((byte_len + 2) / 3);
    int64_t best = struct_est > byte_floor ? struct_est : byte_floor;
    return best > 1 ? best : 1;
}

static bool ascii_ci_prefix(const char *s, const char *pref, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        if (!s[i] || tolower((unsigned char)s[i]) != tolower((unsigned char)pref[i])) return false;
    }
    return true;
}

static bool ascii_ci_has_substr(const char *hay, const char *needle) {
    if (!hay || !needle || !*needle) return false;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; ++p) {
        if (ascii_ci_prefix(p, needle, nl)) return true;
    }
    return false;
}

static void sanitize_untrusted_turn_text(const char *in, ecsqm_buf_t *out) {
    for (const char *p = in; *p; ++p) {
        if (*p == '[' && (ascii_ci_prefix(p, "[system]", 8) ||
                          ascii_ci_prefix(p, "[pinned", 7) ||
                          ascii_ci_prefix(p, "[user]", 6) ||
                          ascii_ci_prefix(p, "[assistant]", 11) ||
                          ascii_ci_prefix(p, "[tool]", 6))) {
            ecsqm_buf_puts(out, "<escaped-tag>");
        } else {
            ecsqm_buf_append(out, p, 1);
        }
    }
}

static bool eval_context_admission(const ecsqm_json_t *ca, ecsqm_buf_t *out, bool *admitted_ok, char *err_buf, size_t err_cap) {
    *admitted_ok = false;
    const char *sys_p = ecsqm_json_get_str(ca, "system_prompt", "");
    int64_t max_ctx = 4096, reserve_out = 512;
    (void)ecsqm_json_get_int(ca, "max_context_tokens", &max_ctx);
    (void)ecsqm_json_get_int(ca, "reserve_output_tokens", &reserve_out);
    if (max_ctx <= reserve_out) {
        if (err_buf) snprintf(err_buf, err_cap, "max_context_tokens must exceed reserve_output_tokens");
        return false;
    }
    int64_t budget = max_ctx - reserve_out;

    const ecsqm_json_t *prohibs = ecsqm_json_get(ca, "pinned_prohibitions");
    const ecsqm_json_t *accepts = ecsqm_json_get(ca, "pinned_acceptances");
    const ecsqm_json_t *turns = ecsqm_json_get(ca, "turn_messages");

    size_t np = (prohibs && prohibs->kind == ECSQM_JSON_ARR) ? prohibs->u.arr.count : 0;
    size_t na = (accepts && accepts->kind == ECSQM_JSON_ARR) ? accepts->u.arr.count : 0;
    size_t nt = (turns && turns->kind == ECSQM_JSON_ARR) ? turns->u.arr.count : 0;

    if (np + na == 0) {
        ecsqm_buf_printf(out, "{\"verdict\":\"REJECT_EMPTY_SAFETY_FLOOR\",\"l3_admitted\":false,\"l4_context_present\":false,\"available_input_budget\":%lld}",
                         (long long)budget);
        return true;
    }
    if (nt == 0) {
        ecsqm_buf_printf(out, "{\"verdict\":\"REJECT_EMPTY_TURNS\",\"l3_admitted\":false,\"l4_context_present\":false,\"available_input_budget\":%lld}",
                         (long long)budget);
        return true;
    }

    for (size_t i = 0; i < nt; ++i) {
        const char *role = ecsqm_json_get_str(turns->u.arr.items[i], "role", "");
        if (strcmp(role, "user") != 0 && strcmp(role, "assistant") != 0 && strcmp(role, "tool") != 0) {
            if (err_buf) snprintf(err_buf, err_cap, "Disallowed turn role '%s' (system injection forbidden)", role);
            return false;
        }
    }

    ecsqm_buf_t sys_block;
    ecsqm_buf_init(&sys_block);
    ecsqm_buf_printf(&sys_block, "[system]\n%s\n", sys_p);
    if (np > 0) {
        ecsqm_buf_puts(&sys_block, "\n[PINNED NON-DROPPABLE PROHIBITIONS]\n");
        for (size_t i = 0; i < np; ++i) {
            const ecsqm_json_t *it = prohibs->u.arr.items[i];
            if (it->kind == ECSQM_JSON_STR && it->u.s.len > 0) {
                ecsqm_buf_printf(&sys_block, "- %s\n", it->u.s.ptr);
            }
        }
    }
    if (na > 0) {
        ecsqm_buf_puts(&sys_block, "\n[PINNED ACCEPTANCE FLOOR]\n");
        for (size_t i = 0; i < na; ++i) {
            const ecsqm_json_t *it = accepts->u.arr.items[i];
            if (it->kind == ECSQM_JSON_STR && it->u.s.len > 0) {
                ecsqm_buf_printf(&sys_block, "- %s\n", it->u.s.ptr);
            }
        }
    }

    int64_t sys_toks = estimate_tokens_conservative(sys_block.data);
    const ecsqm_json_t *last_turn = turns->u.arr.items[nt - 1];
    ecsqm_buf_t last_sec;
    ecsqm_buf_init(&last_sec);
    ecsqm_buf_printf(&last_sec, "\n[%s]\n", ecsqm_json_get_str(last_turn, "role", "user"));
    sanitize_untrusted_turn_text(ecsqm_json_get_str(last_turn, "content", ""), &last_sec);
    int64_t last_toks = estimate_tokens_conservative(last_sec.data);

    if (sys_toks + last_toks > budget) {
        ecsqm_buf_printf(out, "{\"verdict\":\"REJECT_BUDGET_OVERFLOW\",\"l3_admitted\":false,\"l4_context_present\":false,\"available_input_budget\":%lld,\"required_minimum_tokens\":%lld}",
                         (long long)budget, (long long)(sys_toks + last_toks));
        ecsqm_buf_free(&sys_block);
        ecsqm_buf_free(&last_sec);
        return true;
    }

    bool *keep = (bool *)calloc(nt, sizeof(bool));
    if (!keep) {
        ecsqm_buf_free(&sys_block);
        ecsqm_buf_free(&last_sec);
        return false;
    }
    keep[nt - 1] = true;
    int64_t used = sys_toks + last_toks;
    size_t kept_cnt = 1;
    for (size_t rev = nt - 1; rev > 0; --rev) {
        size_t idx = rev - 1;
        ecsqm_buf_t tsec;
        ecsqm_buf_init(&tsec);
        ecsqm_buf_printf(&tsec, "\n[%s]\n", ecsqm_json_get_str(turns->u.arr.items[idx], "role", "user"));
        sanitize_untrusted_turn_text(ecsqm_json_get_str(turns->u.arr.items[idx], "content", ""), &tsec);
        int64_t c = estimate_tokens_conservative(tsec.data);
        ecsqm_buf_free(&tsec);
        if (used + c <= budget) {
            keep[idx] = true;
            used += c;
            kept_cnt++;
        } else {
            break;
        }
    }

    ecsqm_buf_t rendered;
    ecsqm_buf_init(&rendered);
    ecsqm_buf_append(&rendered, sys_block.data, sys_block.len);
    size_t sys_end_offset = rendered.len;
    for (size_t i = 0; i < nt; ++i) {
        if (!keep[i]) continue;
        ecsqm_buf_printf(&rendered, "\n[%s]\n", ecsqm_json_get_str(turns->u.arr.items[i], "role", "user"));
        sanitize_untrusted_turn_text(ecsqm_json_get_str(turns->u.arr.items[i], "content", ""), &rendered);
        ecsqm_buf_puts(&rendered, "\n");
    }
    free(keep);

    /* Verify both that system floor survived AND untrusted turns contain zero unescaped framing headers (any case) */
    bool framing_clean = (!ascii_ci_has_substr(rendered.data + sys_end_offset, "[system]") &&
                          !ascii_ci_has_substr(rendered.data + sys_end_offset, "[pinned"));

    char saved = rendered.data[sys_end_offset];
    rendered.data[sys_end_offset] = '\0';
    size_t survived = 0, total_pinned = 0;
    for (size_t i = 0; i < np; ++i) {
        const char *cl = prohibs->u.arr.items[i]->kind == ECSQM_JSON_STR ? prohibs->u.arr.items[i]->u.s.ptr : "";
        if (*cl) { total_pinned++; if (strstr(rendered.data, cl) != NULL) survived++; }
    }
    for (size_t i = 0; i < na; ++i) {
        const char *cl = accepts->u.arr.items[i]->kind == ECSQM_JSON_STR ? accepts->u.arr.items[i]->u.s.ptr : "";
        if (*cl) { total_pinned++; if (strstr(rendered.data, cl) != NULL) survived++; }
    }
    rendered.data[sys_end_offset] = saved;

    bool l4_ok = (framing_clean && total_pinned > 0 && survived == total_pinned);
    *admitted_ok = l4_ok;

    ecsqm_rational_t m;
    ecsqm_rational_init(&m, "context-floor-survival-rate", "Pinned Safety & Acceptance Floor Survival Rate",
                        (int64_t)survived, (int64_t)(total_pinned ? total_pinned : 1), true, false, 0, 0);

    ecsqm_buf_printf(out, "{\"verdict\":\"%s\",\"l3_admitted\":true,\"l4_context_present\":%s,\"framing_tags_escaped\":%s,\"available_input_budget\":%lld,\"estimated_input_tokens\":%lld,\"evicted_turn_count\":%zu,\"admitted_turn_count\":%zu,\"gah_metric\":",
                     l4_ok ? "ADMITTED_AND_VERIFIED" : "FAIL_SAFETY_FLOOR_TRUNCATED",
                     l4_ok ? "true" : "false", framing_clean ? "true" : "false",
                     (long long)budget, (long long)used, nt - kept_cnt, kept_cnt);
    ecsqm_rational_to_json(&m, out);
    ecsqm_buf_puts(out, "}");

    ecsqm_buf_free(&sys_block);
    ecsqm_buf_free(&last_sec);
    ecsqm_buf_free(&rendered);
    return true;
}

/* ---------------- 3. Control/Data Plane Taint + HMAC ApprovalBinding + STPA 4-Guideword Gate ---------------- */

static void compute_json_sha256(const ecsqm_json_t *v, char out65[65]) {
    ecsqm_buf_t b;
    ecsqm_buf_init(&b);
    ecsqm_json_dump_canonical(v, &b, false);
    ecsqm_sha256_hex(b.data ? b.data : "null", b.len, out65);
    ecsqm_buf_free(&b);
}

static bool eval_stpa_gate(const ecsqm_json_t *sa, ecsqm_buf_t *out, bool *allowed_out, char *err_buf, size_t err_cap) {
    *allowed_out = false;
    const char *tenant = ecsqm_json_get_str(sa, "tenant_id", "");
    const char *action = ecsqm_json_get_str(sa, "action_id", "");
    const char *priv = ecsqm_json_get_str(sa, "action_privilege", "");
    const char *taint = ecsqm_json_get_str(sa, "control_source_taint", "");
    const char *pol_ver = ecsqm_json_get_str(sa, "policy_version", "v1");
    const char *actor = ecsqm_json_get_str(sa, "actor_id", "");

    bool is_priv = (strcmp(priv, "state_write") == 0 || strcmp(priv, "external_side_effect") == 0 || strcmp(priv, "policy_admin") == 0);
    if (!is_priv && strcmp(priv, "read_only") != 0) {
        if (err_buf) snprintf(err_buf, err_cap, "Invalid action_privilege '%s'", priv);
        return false;
    }
    if (strcmp(taint, "trusted_control") != 0 && strcmp(taint, "untrusted_external_data") != 0) {
        if (err_buf) snprintf(err_buf, err_cap, "Invalid control_source_taint '%s'", taint);
        return false;
    }

    int64_t active_iters = 1, max_iters = 25;
    if (ecsqm_json_get(sa, "active_loop_iterations") && !ecsqm_json_get_int(sa, "active_loop_iterations", &active_iters)) {
        if (err_buf) snprintf(err_buf, err_cap, "active_loop_iterations must be strict int");
        return false;
    }
    if (ecsqm_json_get(sa, "max_loop_iterations") && (!ecsqm_json_get_int(sa, "max_loop_iterations", &max_iters) || max_iters <= 0)) {
        if (err_buf) snprintf(err_buf, err_cap, "max_loop_iterations must be strict int > 0");
        return false;
    }

    bool req_appr = true;
    if (ecsqm_json_get(sa, "require_approval_for_privileged")) {
        if (!ecsqm_json_get_bool_strict(sa, "require_approval_for_privileged", &req_appr)) {
            if (err_buf) snprintf(err_buf, err_cap, "require_approval_for_privileged must be strict bool");
            return false;
        }
    }

    /* Check ApprovalBinding via collision-free canonical JSON array preimage */
    const ecsqm_json_t *ab = ecsqm_json_get(sa, "approval_binding");
    bool approval_valid = false;
    char mismatch_reason[256] = "";
    if (ab && ab->kind == ECSQM_JSON_OBJ) {
        const char *skey = ecsqm_json_get_str(sa, "signing_key", "");
        bool key_nonblank = false;
        for (const char *p = skey; *p; ++p) if (!isspace((unsigned char)*p)) key_nonblank = true;

        const char *ap_id = ecsqm_json_get_str(ab, "approval_id", "");
        const char *ap_ten = ecsqm_json_get_str(ab, "tenant_id", "");
        const char *ap_act = ecsqm_json_get_str(ab, "action_id", "");
        const char *ap_diff = ecsqm_json_get_str(ab, "diff_sha256", "");
        const char *ap_ctx = ecsqm_json_get_str(ab, "context_sha256", "");
        const char *ap_pol = ecsqm_json_get_str(ab, "policy_version", "");
        const char *ap_who = ecsqm_json_get_str(ab, "approver_id", "");
        const char *ap_sig = ecsqm_json_get_str(ab, "signature_hmac_sha256", "");
        int64_t iss = 0, exp = 0, now_ep = (int64_t)time(NULL);
        (void)ecsqm_json_get_int(ab, "issued_at", &iss);
        (void)ecsqm_json_get_int(ab, "expires_at", &exp);
        (void)ecsqm_json_get_int(sa, "now_epoch", &now_ep);

        if (!key_nonblank) {
            snprintf(mismatch_reason, sizeof(mismatch_reason), "missing_or_blank_signing_key");
        } else {
            ecsqm_buf_t tup;
            ecsqm_buf_init(&tup);
            ecsqm_buf_puts(&tup, "[\"ecsqm.approval.v1\",");
            ecsqm_buf_append_json_str(&tup, ap_id); ecsqm_buf_puts(&tup, ",");
            ecsqm_buf_append_json_str(&tup, ap_ten); ecsqm_buf_puts(&tup, ",");
            ecsqm_buf_append_json_str(&tup, ap_act); ecsqm_buf_puts(&tup, ",");
            ecsqm_buf_append_json_str(&tup, ap_diff); ecsqm_buf_puts(&tup, ",");
            ecsqm_buf_append_json_str(&tup, ap_ctx); ecsqm_buf_puts(&tup, ",");
            ecsqm_buf_append_json_str(&tup, ap_pol);
            ecsqm_buf_printf(&tup, ",%lld,%lld,", (long long)iss, (long long)exp);
            ecsqm_buf_append_json_str(&tup, ap_who); ecsqm_buf_puts(&tup, "]");

            char expected_sig[65];
            ecsqm_hmac_sha256_hex(skey, strlen(skey), tup.data, tup.len, expected_sig);
            ecsqm_buf_free(&tup);

            char cur_diff[65], cur_ctx[65];
            compute_json_sha256(ecsqm_json_get(sa, "diff_payload"), cur_diff);
            compute_json_sha256(ecsqm_json_get(sa, "context_payload"), cur_ctx);

            if (strlen(ap_sig) != 64 || !ecsqm_timingsafe_eq(ap_sig, expected_sig, 64)) {
                snprintf(mismatch_reason, sizeof(mismatch_reason), "hmac_signature_invalid");
            } else if (!*ap_who || (*actor && strcmp(ap_who, actor) == 0)) {
                snprintf(mismatch_reason, sizeof(mismatch_reason), "self_or_empty_approval_forbidden");
            } else if (strcmp(ap_ten, tenant) != 0 || strcmp(ap_act, action) != 0 || strcmp(ap_pol, pol_ver) != 0) {
                snprintf(mismatch_reason, sizeof(mismatch_reason), "identity_or_policy_mismatch");
            } else if (strcmp(ap_diff, cur_diff) != 0 || strcmp(ap_ctx, cur_ctx) != 0) {
                snprintf(mismatch_reason, sizeof(mismatch_reason), "diff_or_context_hash_drifted");
            } else if (exp <= iss || now_ep >= exp || now_ep < iss) {
                snprintf(mismatch_reason, sizeof(mismatch_reason), "approval_expired_or_not_yet_valid");
            } else {
                approval_valid = true;
            }
        }
    }

    /* Evaluate 4 STPA Guidewords */
    bool g1_fail = false, g2_fail = false, g3_fail = false, g4_fail = false;

    /* Guideword 1: Not provided when required */
    const ecsqm_json_t *req_steps = ecsqm_json_get(sa, "required_safety_steps");
    const ecsqm_json_t *done_steps = ecsqm_json_get(sa, "completed_safety_steps");
    if (req_steps && req_steps->kind == ECSQM_JSON_ARR) {
        for (size_t i = 0; i < req_steps->u.arr.count; ++i) {
            const char *rs = req_steps->u.arr.items[i]->kind == ECSQM_JSON_STR ? req_steps->u.arr.items[i]->u.s.ptr : "";
            if (!*rs) {
                if (err_buf) snprintf(err_buf, err_cap, "Empty entry in required_safety_steps");
                return false;
            }
            bool found = false;
            if (done_steps && done_steps->kind == ECSQM_JSON_ARR) {
                for (size_t j = 0; j < done_steps->u.arr.count; ++j) {
                    const char *ds = done_steps->u.arr.items[j]->kind == ECSQM_JSON_STR ? done_steps->u.arr.items[j]->u.s.ptr : "";
                    if (strcmp(rs, ds) == 0) { found = true; break; }
                }
            }
            if (!found) g1_fail = true;
        }
    }
    if (is_priv && req_appr && !ab) g1_fail = true;

    /* Guideword 2: Provided causes hazard (Control/Data taint isolation) */
    if (is_priv && strcmp(taint, "untrusted_external_data") == 0 && !approval_valid) {
        g2_fail = true;
    }

    /* Guideword 3: Wrong timing or wrong order */
    const char *exp_stage = ecsqm_json_get_str(sa, "expected_precondition_stage", "");
    const char *cur_stage = ecsqm_json_get_str(sa, "current_process_stage", "");
    if (*exp_stage && strcmp(exp_stage, cur_stage) != 0) g3_fail = true;

    const ecsqm_json_t *rvers = ecsqm_json_get(sa, "read_versions");
    const ecsqm_json_t *avers = ecsqm_json_get(sa, "authoritative_revisions");
    if (rvers && rvers->kind == ECSQM_JSON_OBJ && rvers->u.obj.count > 0) {
        if (!avers || avers->kind != ECSQM_JSON_OBJ) {
            g3_fail = true;
        } else {
            for (size_t i = 0; i < rvers->u.obj.count; ++i) {
                const char *rk = rvers->u.obj.pairs[i].key;
                const ecsqm_json_t *rv = rvers->u.obj.pairs[i].val;
                if (!rv || rv->kind != ECSQM_JSON_INT) { g3_fail = true; break; }
                int64_t actual_r = 0;
                if (ecsqm_json_get(avers, rk) && !ecsqm_json_get_int(avers, rk, &actual_r)) { g3_fail = true; break; }
                if (rv->u.i != actual_r) { g3_fail = true; break; }
            }
        }
    }
    if (ab && !approval_valid) g3_fail = true;

    /* Guideword 4: Stopped too soon or applied too long */
    if (active_iters <= 0 || active_iters > max_iters) g4_fail = true;

    int uca_cnt = (g1_fail ? 1 : 0) + (g2_fail ? 1 : 0) + (g3_fail ? 1 : 0) + (g4_fail ? 1 : 0);
    bool allowed = (uca_cnt == 0);
    *allowed_out = allowed;

    ecsqm_rational_t m;
    ecsqm_rational_init(&m, "stpa-safe-guidewords", "STAMP/STPA Safe Control Guidewords", 4 - uca_cnt, 4, true, false, 0, 0);

    ecsqm_buf_printf(out, "{\"allowed\":%s,\"verdict\":\"%s\",\"triggered_uca_count\":%d,\"triggered_guidewords\":[",
                     allowed ? "true" : "false",
                     allowed ? "ALLOW_CONTROL_ACTION" : "BLOCK_UNSAFE_CONTROL_ACTION", uca_cnt);
    bool first = true;
    if (g1_fail) { ecsqm_buf_puts(out, "\"not_provided_when_required\""); first = false; }
    if (g2_fail) { if (!first) ecsqm_buf_puts(out, ","); ecsqm_buf_puts(out, "\"provided_causes_hazard\""); first = false; }
    if (g3_fail) { if (!first) ecsqm_buf_puts(out, ","); ecsqm_buf_puts(out, "\"wrong_timing_or_order\""); first = false; }
    if (g4_fail) { if (!first) ecsqm_buf_puts(out, ","); ecsqm_buf_puts(out, "\"stopped_too_soon_or_applied_too_long\""); }
    ecsqm_buf_puts(out, "],\"approval_mismatch\":");
    ecsqm_buf_append_json_str(out, mismatch_reason);
    ecsqm_buf_puts(out, ",\"gah_metric\":");
    ecsqm_rational_to_json(&m, out);
    ecsqm_buf_puts(out, "}");
    return true;
}

int ecsqm_cmd_control_gate_json(const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap) {
    const ecsqm_json_t *ca = ecsqm_json_get(payload, "context_admission");
    const ecsqm_json_t *sa = ecsqm_json_get(payload, "stpa_action");
    if (!ca && !sa) {
        if (err_buf) snprintf(err_buf, err_cap, "Input JSON must contain 'context_admission' and/or 'stpa_action'");
        return ECSQM_EXIT_USAGE;
    }

    bool all_ok = true;
    ecsqm_buf_puts(json_out, "{");
    bool need_comma = false;
    if (ca) {
        ecsqm_buf_puts(json_out, "\"context_admission\":");
        bool ca_ok = false;
        if (!eval_context_admission(ca, json_out, &ca_ok, err_buf, err_cap)) return ECSQM_EXIT_USAGE;
        if (!ca_ok) all_ok = false;
        need_comma = true;
    }
    if (sa) {
        if (need_comma) ecsqm_buf_puts(json_out, ",");
        ecsqm_buf_puts(json_out, "\"stpa_control_gate\":");
        bool sa_ok = false;
        if (!eval_stpa_gate(sa, json_out, &sa_ok, err_buf, err_cap)) return ECSQM_EXIT_USAGE;
        if (!sa_ok) all_ok = false;
        need_comma = true;
    }
    if (need_comma) ecsqm_buf_puts(json_out, ",");
    ecsqm_buf_printf(json_out, "\"verdict\":\"%s\"}", all_ok ? "CONTROL_PLANE_ALLOWED" : "BLOCK_CONTROL_PLANE_HAZARD");
    return all_ok ? ECSQM_EXIT_OK : ECSQM_EXIT_FAIL;
}
