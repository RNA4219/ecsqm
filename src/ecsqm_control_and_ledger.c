/*
 * SPDX-License-Identifier: LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 R_N_A (Original developer: RNA4219)
 *
 * Stage 1 (C11 Hardened):
 *   1. Crash-Durable File-Locked Append-Only NDJSON WAL State (Unbounded Heap Keys), Optimistic CAS, & Idempotency Ledger
 *   2. Two-Phase Prompt Context Admission (`L3_ADMITTED` / `L4_CONTEXT_PRESENT`), Conservative Tokenizer & Framing Guard
 *   3. Control/Data Plane Taint Isolation, Collision-Free JSON-Tuple HMAC-SHA256 `ApprovalBinding` (v1/v2), & STPA Gate
 */
#ifndef _WIN32
#define _DEFAULT_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#endif
#endif

#include "ecsqm.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#ifdef _WIN32
#include <io.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#endif

/* ---------------- 1. Crash-Durable NDJSON WAL State & Idempotency Ledger ---------------- */

static char *c11_strdup(const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1);
    if (p) {
        if (n > 0) memcpy(p, s, n);
        p[n] = '\0';
    }
    return p;
}

static unsigned char ascii_lc_u8(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + ('a' - 'A')) : c;
}

typedef struct {
    char   *key;
    char   *val_json;
    int64_t rev;
} wal_kv_t;

typedef struct {
    char *idem_key;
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
    if (!m) return;
    for (size_t i = 0; i < m->state_cnt; ++i) {
        free(m->states[i].key);
        free(m->states[i].val_json);
    }
    free(m->states);
    for (size_t i = 0; i < m->rcpt_cnt; ++i) {
        free(m->rcpts[i].idem_key);
        free(m->rcpts[i].receipt_json);
    }
    free(m->rcpts);
    memset(m, 0, sizeof(*m));
}

static int64_t wal_get_rev(const wal_mem_t *m, const char *key) {
    if (!m || !key) return 0;
    for (size_t i = 0; i < m->state_cnt; ++i) {
        if (m->states[i].key && strcmp(m->states[i].key, key) == 0) return m->states[i].rev;
    }
    return 0;
}

static const char *wal_get_val_json(const wal_mem_t *m, const char *key) {
    if (!m || !key) return NULL;
    for (size_t i = 0; i < m->state_cnt; ++i) {
        if (m->states[i].key && strcmp(m->states[i].key, key) == 0) return m->states[i].val_json;
    }
    return NULL;
}

static bool wal_apply_kv(wal_mem_t *m, const char *key, const char *val_json, int64_t rev) {
    if (!m || !key || !*key || !val_json || rev < 0) return false;
    for (size_t i = 0; i < m->state_cnt; ++i) {
        if (m->states[i].key && strcmp(m->states[i].key, key) == 0) {
            char *nv = c11_strdup(val_json);
            if (!nv) return false;
            free(m->states[i].val_json);
            m->states[i].val_json = nv;
            m->states[i].rev = rev;
            return true;
        }
    }
    if (m->state_cnt > SIZE_MAX / sizeof(wal_kv_t) - 1) return false;
    char *nk = c11_strdup(key);
    char *nv = c11_strdup(val_json);
    if (!nk || !nv) { free(nk); free(nv); return false; }
    wal_kv_t *ns = (wal_kv_t *)realloc(m->states, (m->state_cnt + 1) * sizeof(wal_kv_t));
    if (!ns) { free(nk); free(nv); return false; }
    m->states = ns;
    m->states[m->state_cnt].key = nk;
    m->states[m->state_cnt].val_json = nv;
    m->states[m->state_cnt].rev = rev;
    m->state_cnt++;
    return true;
}

static bool path_exists_on_disk(const char *path) {
    if (!path || !*path) return false;
#ifdef _WIN32
    DWORD attr = GetFileAttributesA(path);
    return attr != INVALID_FILE_ATTRIBUTES;
#else
    struct stat st;
    return lstat(path, &st) == 0;
#endif
}

/* Cross-process AND cross-thread per-open-file-description exclusive advisory lock */
typedef ecsqm_file_lock_t wal_file_lock_t;

bool ecsqm_file_lock_acquire(ecsqm_file_lock_t *lk, const char *disk_path) {
    if (!lk) return false;
    memset(lk, 0, sizeof(*lk));
#ifdef _WIN32
    lk->os_handle = (intptr_t)INVALID_HANDLE_VALUE;
#else
    lk->os_handle = -1;
#endif
    if (!disk_path || !*disk_path || strcmp(disk_path, ":memory:") == 0) return true;

    ecsqm_buf_t lp;
    ecsqm_buf_init(&lp);
    if (!ecsqm_buf_printf(&lp, "%s.lock", disk_path)) {
        ecsqm_buf_free(&lp);
        return false;
    }
    lk->lock_path = lp.data;

#ifdef _WIN32
    HANDLE h = CreateFileA(lk->lock_path, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        free(lk->lock_path);
        lk->lock_path = NULL;
        return false;
    }
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    if (!LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ov)) {
        CloseHandle(h);
        free(lk->lock_path);
        lk->lock_path = NULL;
        return false;
    }
    lk->os_handle = (intptr_t)h;
    return true;
#else
    int flags = O_RDWR | O_CREAT;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd = open(lk->lock_path, flags, 0600);
    if (fd < 0) {
        free(lk->lock_path);
        lk->lock_path = NULL;
        return false;
    }
    while (flock(fd, LOCK_EX) < 0) {
        if (errno == EINTR) continue;
        close(fd);
        free(lk->lock_path);
        lk->lock_path = NULL;
        return false;
    }
    lk->os_handle = (intptr_t)fd;
    return true;
#endif
}

void ecsqm_file_lock_release(ecsqm_file_lock_t *lk) {
    if (!lk) return;
#ifdef _WIN32
    HANDLE h = (HANDLE)lk->os_handle;
    if (h != INVALID_HANDLE_VALUE && h != NULL) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        UnlockFileEx(h, 0, 1, 0, &ov);
        CloseHandle(h);
        lk->os_handle = (intptr_t)INVALID_HANDLE_VALUE;
    }
#else
    int fd = (int)lk->os_handle;
    if (fd >= 0) {
        (void)flock(fd, LOCK_UN);
        close(fd);
        lk->os_handle = -1;
    }
#endif
    free(lk->lock_path);
    lk->lock_path = NULL;
}

static bool wal_lock_acquire(wal_file_lock_t *lk, const char *disk_path) {
    return ecsqm_file_lock_acquire(lk, disk_path);
}

static void wal_lock_release(wal_file_lock_t *lk) {
    ecsqm_file_lock_release(lk);
}

static bool wal_load_from_disk(wal_mem_t *m, const char *path) {
    memset(m, 0, sizeof(*m));
    if (!path || !*path || strcmp(path, ":memory:") == 0) return true;
    if (!path_exists_on_disk(path)) return true; /* Clean ENOENT initial state */

    size_t flen = 0;
    char *raw = ecsqm_read_file_utf8(path, &flen);
    if (!raw) return false; /* Fail closed on permission, I/O, UTF-8, or embedded-NUL error! */

    const char *p = raw;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t l = nl ? (size_t)(nl - p) : strlen(p);
        if (l > 0 && p[l - 1] == '\r') l--;

        bool non_ws = false;
        for (size_t k = 0; k < l; ++k) if (!isspace((unsigned char)p[k])) { non_ws = true; break; }
        if (non_ws) {
            char err[128];
            ecsqm_json_t *row = ecsqm_json_parse(p, l, false, err, sizeof(err));
            if (!row || row->kind != ECSQM_JSON_OBJ) {
                ecsqm_json_free(row);
                free(raw);
                wal_mem_free(m);
                return false; /* Fail closed on corrupted WAL row! */
            }
            const char *op = ecsqm_json_get_str(row, "op", "");
            if (strcmp(op, "mutate") == 0) {
                const ecsqm_json_t *muts = ecsqm_json_get(row, "mutations");
                const ecsqm_json_t *nrevs = ecsqm_json_get(row, "new_revisions");
                if (!muts || muts->kind != ECSQM_JSON_OBJ || !nrevs || nrevs->kind != ECSQM_JSON_OBJ) {
                    ecsqm_json_free(row); free(raw); wal_mem_free(m); return false;
                }
                for (size_t i = 0; i < muts->u.obj.count; ++i) {
                    const char *mk = muts->u.obj.pairs[i].key;
                    int64_t nr = 0;
                    if (!mk || !*mk || !ecsqm_json_get_int(nrevs, mk, &nr) || nr < 1 || nr >= INT64_MAX - 1) {
                        ecsqm_json_free(row); free(raw); wal_mem_free(m); return false;
                    }
                    ecsqm_buf_t vb;
                    ecsqm_buf_init(&vb);
                    if (!ecsqm_json_dump_canonical(muts->u.obj.pairs[i].val, &vb, false) ||
                        !wal_apply_kv(m, mk, vb.data, nr)) {
                        ecsqm_buf_free(&vb); ecsqm_json_free(row); free(raw); wal_mem_free(m); return false;
                    }
                    ecsqm_buf_free(&vb);
                }
                const char *ik = ecsqm_json_get_str(row, "idempotency_key", "");
                const char *psha = ecsqm_json_get_str(row, "payload_sha256", "");
                const ecsqm_json_t *rcpt = ecsqm_json_get(row, "receipt");
                if (*ik && strlen(psha) == 64 && rcpt) {
                    ecsqm_buf_t rb;
                    ecsqm_buf_init(&rb);
                    if (!ecsqm_json_dump_canonical(rcpt, &rb, false) ||
                        m->rcpt_cnt > SIZE_MAX / sizeof(wal_rcpt_t) - 1) {
                        ecsqm_buf_free(&rb); ecsqm_json_free(row); free(raw); wal_mem_free(m); return false;
                    }
                    char *ik_dup = c11_strdup(ik);
                    wal_rcpt_t *nr_arr = (wal_rcpt_t *)realloc(m->rcpts, (m->rcpt_cnt + 1) * sizeof(wal_rcpt_t));
                    if (!ik_dup || !nr_arr) {
                        free(ik_dup); ecsqm_buf_free(&rb); ecsqm_json_free(row); free(raw); wal_mem_free(m); return false;
                    }
                    m->rcpts = nr_arr;
                    m->rcpts[m->rcpt_cnt].idem_key = ik_dup;
                    memcpy(m->rcpts[m->rcpt_cnt].payload_sha256, psha, 65);
                    m->rcpts[m->rcpt_cnt].receipt_json = rb.data;
                    m->rcpt_cnt++;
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

static bool json_obj_has_duplicate_keys(const ecsqm_json_t *obj) {
    if (!obj || obj->kind != ECSQM_JSON_OBJ) return false;
    for (size_t i = 0; i < obj->u.obj.count; ++i) {
        if (!obj->u.obj.pairs[i].key) return true;
        for (size_t j = i + 1; j < obj->u.obj.count; ++j) {
            if (!obj->u.obj.pairs[j].key || strcmp(obj->u.obj.pairs[i].key, obj->u.obj.pairs[j].key) == 0) {
                return true;
            }
        }
    }
    return false;
}

/* Shared WAL CAS commit engine used by self-improvement, batch runner, and tests.
 * Returns: 0=committed/replayed, 1=StaleRevisionError, 2=IdempotencyConflictError, 3=UsageOrIOError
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
    if (err_buf && err_cap > 0) err_buf[0] = '\0';
    if (!mem || !idem_key || !*idem_key || !actor_id || !*actor_id ||
        !mutations || mutations->kind != ECSQM_JSON_OBJ || mutations->u.obj.count == 0) {
        if (err_buf) snprintf(err_buf, err_cap, "Invalid idempotency_key, actor_id, or empty mutations");
        return 3;
    }
    if (!read_versions || read_versions->kind != ECSQM_JSON_OBJ) {
        if (err_buf) snprintf(err_buf, err_cap, "Optimistic CAS requires explicit read_versions object");
        return 3;
    }
    if (json_obj_has_duplicate_keys(mutations) || json_obj_has_duplicate_keys(read_versions)) {
        if (err_buf) snprintf(err_buf, err_cap, "Duplicate keys in mutations or read_versions rejected");
        return 3;
    }
    for (size_t i = 0; i < mutations->u.obj.count; ++i) {
        const char *mk = mutations->u.obj.pairs[i].key;
        if (!mk || !*mk) {
            if (err_buf) snprintf(err_buf, err_cap, "Empty mutation key forbidden");
            return 3;
        }
        int64_t dummy = 0;
        if (!ecsqm_json_get_int(read_versions, mk, &dummy) || dummy < 0 || dummy >= INT64_MAX - 1) {
            if (err_buf) snprintf(err_buf, err_cap, "Missing strict integer read_versions coverage for key '%s'", mk);
            return 3;
        }
    }

    ecsqm_buf_t preimage;
    ecsqm_buf_init(&preimage);
    bool pok = ecsqm_buf_puts(&preimage, "{\"actor\":") &&
               ecsqm_buf_append_json_str(&preimage, actor_id) &&
               ecsqm_buf_puts(&preimage, ",\"mutations\":") &&
               ecsqm_json_dump_canonical(mutations, &preimage, false) &&
               ecsqm_buf_puts(&preimage, ",\"read_versions\":") &&
               ecsqm_json_dump_canonical(read_versions, &preimage, true) &&
               ecsqm_buf_puts(&preimage, "}");
    if (!pok || !preimage.data) {
        ecsqm_buf_free(&preimage);
        if (err_buf) snprintf(err_buf, err_cap, "Out of memory building WAL preimage");
        return 3;
    }

    char psha[65];
    ecsqm_sha256_hex(preimage.data, preimage.len, psha);
    ecsqm_buf_free(&preimage);

    for (size_t i = 0; i < mem->rcpt_cnt; ++i) {
        if (mem->rcpts[i].idem_key && strcmp(mem->rcpts[i].idem_key, idem_key) == 0) {
            if (strcmp(mem->rcpts[i].payload_sha256, psha) != 0) {
                if (err_buf) snprintf(err_buf, err_cap, "IdempotencyConflictError on key '%s'", idem_key);
                return 2;
            }
            if (receipt_out) {
                if (!mem->rcpts[i].receipt_json ||
                    !ecsqm_buf_printf(receipt_out, "{\"replayed_idempotent\":true,\"cached_receipt\":%s}", mem->rcpts[i].receipt_json)) {
                    return 3;
                }
            }
            return 0;
        }
    }

    for (size_t i = 0; i < read_versions->u.obj.count; ++i) {
        const char *rk = read_versions->u.obj.pairs[i].key;
        int64_t expected_r = -1;
        if (!rk || !*rk || !ecsqm_json_get_int(read_versions, rk, &expected_r) || expected_r < 0 || expected_r >= INT64_MAX - 1) {
            if (err_buf) snprintf(err_buf, err_cap, "read_versions['%s'] must be strict int in [0..INT64_MAX-2]", rk ? rk : "");
            return 3;
        }
        int64_t actual = wal_get_rev(mem, rk);
        if (actual != expected_r) {
            if (err_buf) snprintf(err_buf, err_cap, "StaleRevisionError on '%s': expected %lld, actual %lld",
                                  rk, (long long)expected_r, (long long)actual);
            return 1;
        }
    }

    ecsqm_buf_t nrev_json;
    ecsqm_buf_init(&nrev_json);
    bool nok = ecsqm_buf_puts(&nrev_json, "{");
    for (size_t i = 0; i < mutations->u.obj.count && nok; ++i) {
        const char *mk = mutations->u.obj.pairs[i].key;
        int64_t cur_r = wal_get_rev(mem, mk);
        if (cur_r >= INT64_MAX - 1) { nok = false; break; }
        int64_t next_r = cur_r + 1;
        if (i > 0) nok = ecsqm_buf_puts(&nrev_json, ",");
        if (nok) nok = ecsqm_buf_append_json_str(&nrev_json, mk) &&
                       ecsqm_buf_printf(&nrev_json, ":%lld", (long long)next_r);
    }
    if (!nok || !ecsqm_buf_puts(&nrev_json, "}")) {
        ecsqm_buf_free(&nrev_json);
        return 3;
    }

    size_t seq = mem->rcpt_cnt + 1;
    ecsqm_buf_t rcpt;
    ecsqm_buf_init(&rcpt);
    bool rok = ecsqm_buf_puts(&rcpt, "{\"actor_id\":") &&
               ecsqm_buf_append_json_str(&rcpt, actor_id) &&
               ecsqm_buf_printf(&rcpt, ",\"event_seq\":%zu,\"idempotency_key\":", seq) &&
               ecsqm_buf_append_json_str(&rcpt, idem_key) &&
               ecsqm_buf_printf(&rcpt, ",\"new_revisions\":%s,\"payload_sha256\":\"%s\",\"receipt_id\":\"rcpt-%06zu\",\"replayed_idempotent\":false}",
                                nrev_json.data, psha, seq);
    if (!rok) {
        ecsqm_buf_free(&nrev_json);
        ecsqm_buf_free(&rcpt);
        return 3;
    }

    if (disk_path && *disk_path && strcmp(disk_path, ":memory:") != 0) {
        ecsqm_buf_t wal_line;
        ecsqm_buf_init(&wal_line);
        bool wok = ecsqm_buf_puts(&wal_line, "{\"op\":\"mutate\",\"idempotency_key\":") &&
                   ecsqm_buf_append_json_str(&wal_line, idem_key) &&
                   ecsqm_buf_printf(&wal_line, ",\"payload_sha256\":\"%s\",\"mutations\":", psha) &&
                   ecsqm_json_dump_canonical(mutations, &wal_line, false) &&
                   ecsqm_buf_printf(&wal_line, ",\"new_revisions\":%s,\"receipt\":%s}\n", nrev_json.data, rcpt.data);
        bool wrote = wok && ecsqm_write_file_atomic_or_append(disk_path, wal_line.data, wal_line.len, true, true);
        ecsqm_buf_free(&wal_line);
        if (!wrote) {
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
        if (!ecsqm_json_dump_canonical(mutations->u.obj.pairs[i].val, &vb, false) ||
            !wal_apply_kv(mem, mk, vb.data, next_r)) {
            ecsqm_buf_free(&vb);
            ecsqm_buf_free(&nrev_json);
            ecsqm_buf_free(&rcpt);
            return 3;
        }
        ecsqm_buf_free(&vb);
    }

    char *ik_dup = c11_strdup(idem_key);
    char *rj_dup = c11_strdup(rcpt.data);
    wal_rcpt_t *nr = (ik_dup && rj_dup && mem->rcpt_cnt <= SIZE_MAX / sizeof(wal_rcpt_t) - 1)
                   ? (wal_rcpt_t *)realloc(mem->rcpts, (mem->rcpt_cnt + 1) * sizeof(wal_rcpt_t))
                   : NULL;
    if (!nr) {
        free(ik_dup);
        free(rj_dup);
        ecsqm_buf_free(&nrev_json);
        ecsqm_buf_free(&rcpt);
        return 3;
    }
    mem->rcpts = nr;
    mem->rcpts[mem->rcpt_cnt].idem_key = ik_dup;
    memcpy(mem->rcpts[mem->rcpt_cnt].payload_sha256, psha, 65);
    mem->rcpts[mem->rcpt_cnt].receipt_json = rj_dup;
    mem->rcpt_cnt++;

    if (receipt_out && !ecsqm_buf_append(receipt_out, rcpt.data, rcpt.len)) {
        ecsqm_buf_free(&nrev_json);
        ecsqm_buf_free(&rcpt);
        return 3;
    }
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
    wal_file_lock_t lk;
    if (!wal_lock_acquire(&lk, disk_path)) {
        if (err_buf) snprintf(err_buf, err_cap, "Failed acquiring exclusive WAL lock for '%s'", disk_path ? disk_path : "");
        return 3;
    }
    wal_mem_t mem;
    if (!wal_load_from_disk(&mem, disk_path)) {
        wal_lock_release(&lk);
        if (err_buf) snprintf(err_buf, err_cap, "Corrupted or unreadable WAL ledger '%s'", disk_path ? disk_path : "");
        return 3;
    }
    int rc = ecsqm_wal_commit_mutation_internal(&mem, disk_path, idem_key, actor_id, mutations, read_versions, receipt_out, err_buf, err_cap);
    wal_mem_free(&mem);
    wal_lock_release(&lk);
    return rc;
}

int ecsqm_wal_try_replay_disk(
    const char *disk_path,
    const char *idem_key,
    const char *actor_id,
    const ecsqm_json_t *mutations,
    const ecsqm_json_t *read_versions,
    ecsqm_buf_t *receipt_out
) {
    if (!disk_path || !*disk_path || strcmp(disk_path, ":memory:") == 0 ||
        !idem_key || !*idem_key || !actor_id || !*actor_id || !mutations || !read_versions) {
        return -1;
    }
    wal_file_lock_t lk;
    if (!wal_lock_acquire(&lk, disk_path)) return 3;
    wal_mem_t mem;
    if (!wal_load_from_disk(&mem, disk_path)) {
        wal_lock_release(&lk);
        return 3;
    }

    int rc = -1;
    for (size_t i = 0; i < mem.rcpt_cnt; ++i) {
        if (mem.rcpts[i].idem_key && strcmp(mem.rcpts[i].idem_key, idem_key) == 0) {
            ecsqm_buf_t preimage;
            ecsqm_buf_init(&preimage);
            bool pok = ecsqm_buf_puts(&preimage, "{\"actor\":") &&
                       ecsqm_buf_append_json_str(&preimage, actor_id) &&
                       ecsqm_buf_puts(&preimage, ",\"mutations\":") &&
                       ecsqm_json_dump_canonical(mutations, &preimage, false) &&
                       ecsqm_buf_puts(&preimage, ",\"read_versions\":") &&
                       ecsqm_json_dump_canonical(read_versions, &preimage, true) &&
                       ecsqm_buf_puts(&preimage, "}");
            if (!pok || !preimage.data) {
                ecsqm_buf_free(&preimage);
                rc = 3;
                break;
            }
            char psha[65];
            ecsqm_sha256_hex(preimage.data, preimage.len, psha);
            ecsqm_buf_free(&preimage);

            if (strcmp(mem.rcpts[i].payload_sha256, psha) != 0) {
                rc = 2;
            } else if (receipt_out && (!mem.rcpts[i].receipt_json ||
                       !ecsqm_buf_printf(receipt_out, "{\"replayed_idempotent\":true,\"cached_receipt\":%s}", mem.rcpts[i].receipt_json))) {
                rc = 3;
            } else {
                rc = 0;
            }
            break;
        }
    }
    wal_mem_free(&mem);
    wal_lock_release(&lk);
    return rc;
}

int64_t ecsqm_wal_get_disk_revision(const char *disk_path, const char *key, ecsqm_json_t **out_state_val) {
    if (out_state_val) *out_state_val = NULL;
    if (!key || !*key) return 0;
    wal_file_lock_t lk;
    if (!wal_lock_acquire(&lk, disk_path)) return -1;
    wal_mem_t mem;
    if (!wal_load_from_disk(&mem, disk_path)) {
        wal_lock_release(&lk);
        return -1;
    }
    int64_t rev = wal_get_rev(&mem, key);
    if (out_state_val && rev > 0) {
        const char *vj = wal_get_val_json(&mem, key);
        if (vj) {
            char perr[128];
            *out_state_val = ecsqm_json_parse(vj, strlen(vj), false, perr, sizeof(perr));
        }
        if (!vj || !*out_state_val) {
            ecsqm_json_free(*out_state_val);
            *out_state_val = NULL;
            wal_mem_free(&mem);
            wal_lock_release(&lk);
            return -1;
        }
    }
    wal_mem_free(&mem);
    wal_lock_release(&lk);
    return rev;
}

bool ecsqm_wal_checkpoint_put(const char *ledger_path, const char *batch_id, const char *item_id, const char *result_json) {
    if (!batch_id || !*batch_id || !item_id || !*item_id) return false;
    if (!ledger_path || !*ledger_path || strcmp(ledger_path, ":memory:") == 0) return true;

    /* Parse & canonicalize result_json to guarantee zero NDJSON line-injection or multi-line splitting! */
    char perr[128];
    const char *rj = (result_json && *result_json) ? result_json : "{}";
    ecsqm_json_t *rdoc = ecsqm_json_parse(rj, strlen(rj), false, perr, sizeof(perr));
    if (!rdoc || rdoc->kind != ECSQM_JSON_OBJ) {
        ecsqm_json_free(rdoc);
        return false;
    }

    ecsqm_buf_t line;
    ecsqm_buf_init(&line);
    bool ok = ecsqm_buf_puts(&line, "{\"op\":\"checkpoint\",\"batch_id\":") &&
              ecsqm_buf_append_json_str(&line, batch_id) &&
              ecsqm_buf_puts(&line, ",\"item_id\":") &&
              ecsqm_buf_append_json_str(&line, item_id) &&
              ecsqm_buf_puts(&line, ",\"status\":\"completed\",\"result\":") &&
              ecsqm_json_dump_canonical(rdoc, &line, false) &&
              ecsqm_buf_puts(&line, "}\n");
    ecsqm_json_free(rdoc);
    if (!ok) {
        ecsqm_buf_free(&line);
        return false;
    }

    wal_file_lock_t lk;
    if (!wal_lock_acquire(&lk, ledger_path)) {
        ecsqm_buf_free(&line);
        return false;
    }
    bool wrote = ecsqm_write_file_atomic_or_append(ledger_path, line.data, line.len, true, true);
    wal_lock_release(&lk);
    ecsqm_buf_free(&line);
    return wrote;
}

bool ecsqm_wal_checkpoint_load_map(const char *ledger_path, const char *batch_id, ecsqm_json_t **out_obj_map) {
    if (!out_obj_map || !batch_id || !*batch_id) return false;
    *out_obj_map = NULL;
    char err[128];
    ecsqm_json_t *map_obj = ecsqm_json_parse("{}", 2, false, err, sizeof(err));
    if (!map_obj) return false;
    if (!ledger_path || !*ledger_path || strcmp(ledger_path, ":memory:") == 0) {
        *out_obj_map = map_obj;
        return true;
    }

    wal_file_lock_t lk;
    if (!wal_lock_acquire(&lk, ledger_path)) {
        ecsqm_json_free(map_obj);
        return false;
    }
    if (!path_exists_on_disk(ledger_path)) {
        wal_lock_release(&lk);
        *out_obj_map = map_obj;
        return true;
    }

    size_t flen = 0;
    char *raw = ecsqm_read_file_utf8(ledger_path, &flen);
    if (!raw) {
        wal_lock_release(&lk);
        ecsqm_json_free(map_obj);
        return false;
    }

    const char *p = raw, *end = raw + flen;
    while (p < end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        size_t l = nl ? (size_t)(nl - p) : (size_t)(end - p);
        if (l > 0 && p[l - 1] == '\r') l--;
        bool non_ws = false;
        for (size_t k = 0; k < l; ++k) if (!isspace((unsigned char)p[k])) { non_ws = true; break; }
        if (non_ws) {
            ecsqm_json_t *row = ecsqm_json_parse(p, l, false, err, sizeof(err));
            if (!row || row->kind != ECSQM_JSON_OBJ) {
                ecsqm_json_free(row);
                free(raw);
                wal_lock_release(&lk);
                ecsqm_json_free(map_obj);
                return false;
            }
            if (strcmp(ecsqm_json_get_str(row, "op", ""), "checkpoint") == 0 &&
                strcmp(ecsqm_json_get_str(row, "batch_id", ""), batch_id) == 0 &&
                strcmp(ecsqm_json_get_str(row, "status", ""), "completed") == 0) {
                const char *iid = ecsqm_json_get_str(row, "item_id", "");
                const ecsqm_json_t *res = ecsqm_json_get(row, "result");
                if (*iid && res && !ecsqm_json_get(map_obj, iid)) {
                    ecsqm_buf_t tmp;
                    ecsqm_buf_init(&tmp);
                    bool dok = ecsqm_json_dump_canonical(res, &tmp, false);
                    ecsqm_json_t *cloned = dok ? ecsqm_json_parse(tmp.data, tmp.len, false, err, sizeof(err)) : NULL;
                    ecsqm_buf_free(&tmp);
                    if (!cloned) {
                        ecsqm_json_free(row); free(raw); wal_lock_release(&lk); ecsqm_json_free(map_obj); return false;
                    }
                    if (map_obj->u.obj.count == map_obj->u.obj.cap) {
                        if (map_obj->u.obj.cap > SIZE_MAX / (2 * sizeof(ecsqm_json_kv_t))) {
                            ecsqm_json_free(cloned); ecsqm_json_free(row); free(raw); wal_lock_release(&lk); ecsqm_json_free(map_obj); return false;
                        }
                        size_t nc = map_obj->u.obj.cap ? map_obj->u.obj.cap * 2 : 16;
                        ecsqm_json_kv_t *np = (ecsqm_json_kv_t *)realloc(map_obj->u.obj.pairs, nc * sizeof(ecsqm_json_kv_t));
                        if (np) { map_obj->u.obj.pairs = np; map_obj->u.obj.cap = nc; }
                    }
                    char *kcopy = (map_obj->u.obj.count < map_obj->u.obj.cap) ? c11_strdup(iid) : NULL;
                    if (!kcopy) {
                        ecsqm_json_free(cloned); ecsqm_json_free(row); free(raw); wal_lock_release(&lk); ecsqm_json_free(map_obj); return false;
                    }
                    map_obj->u.obj.pairs[map_obj->u.obj.count].key = kcopy;
                    map_obj->u.obj.pairs[map_obj->u.obj.count].val = cloned;
                    map_obj->u.obj.count++;
                }
            }
            ecsqm_json_free(row);
        }
        if (!nl) break;
        p = nl + 1;
    }
    free(raw);
    wal_lock_release(&lk);
    *out_obj_map = map_obj;
    return true;
}

int ecsqm_wal_ledger_self_test(char *err_buf, size_t err_cap) {
    ecsqm_buf_t tmp_path, lock_path;
    ecsqm_buf_init(&tmp_path);
    ecsqm_buf_init(&lock_path);
#ifdef _WIN32
    char tdir[MAX_PATH];
    DWORD dlen = GetTempPathA(MAX_PATH, tdir);
    if (dlen == 0 || dlen >= MAX_PATH) snprintf(tdir, sizeof(tdir), ".");
    unsigned long pid = (unsigned long)GetCurrentProcessId();
    if (!ecsqm_buf_printf(&tmp_path, "%secsqm_wal_selftest_%lu_%lld.ndjson", tdir, pid, (long long)time(NULL))) {
        ecsqm_buf_free(&tmp_path);
        return 1;
    }
#else
    const char *tdir = getenv("TMPDIR");
    if (!tdir || !*tdir) tdir = "/tmp";
    unsigned long pid = (unsigned long)getpid();
    if (!ecsqm_buf_printf(&tmp_path, "%s/ecsqm_wal_selftest_%lu_%lld.ndjson", tdir, pid, (long long)time(NULL))) {
        ecsqm_buf_free(&tmp_path);
        return 1;
    }
#endif
    ecsqm_buf_printf(&lock_path, "%s.lock", tmp_path.data);
    remove(tmp_path.data);
    if (lock_path.data) remove(lock_path.data);

    wal_mem_t mem;
    if (!wal_load_from_disk(&mem, tmp_path.data)) {
        ecsqm_buf_free(&tmp_path);
        ecsqm_buf_free(&lock_path);
        return 1;
    }
    ecsqm_json_t *m1 = ecsqm_json_parse("{\"stage\":\"canary\",\"pct\":5}", 26, false, err_buf, err_cap);
    ecsqm_json_t *rv0 = ecsqm_json_parse("{\"stage\":0,\"pct\":0}", 19, true, err_buf, err_cap);
    ecsqm_json_t *m2 = ecsqm_json_parse("{\"stage\":\"prod\"}", 16, false, err_buf, err_cap);
    ecsqm_json_t *rv_stale = ecsqm_json_parse("{\"stage\":0}", 11, true, err_buf, err_cap);
    ecsqm_json_t *rv_fresh = ecsqm_json_parse("{\"stage\":1}", 11, true, err_buf, err_cap);

    ecsqm_buf_t r1, r1_rep;
    ecsqm_buf_init(&r1);
    ecsqm_buf_init(&r1_rep);

    int rc = ecsqm_wal_commit_mutation_internal(&mem, tmp_path.data, "idem-1", "w1", m1, rv0, &r1, err_buf, err_cap);
    int rc_rep = ecsqm_wal_commit_mutation_internal(&mem, tmp_path.data, "idem-1", "w1", m1, rv0, &r1_rep, err_buf, err_cap);
    int rc_conflict = ecsqm_wal_commit_mutation_internal(&mem, tmp_path.data, "idem-1", "w1", m2, rv_fresh, NULL, err_buf, err_cap);
    int rc_stale = ecsqm_wal_commit_mutation_internal(&mem, tmp_path.data, "idem-2", "w2", m2, rv_stale, NULL, err_buf, err_cap);
    int rc_ok2 = ecsqm_wal_commit_mutation_internal(&mem, tmp_path.data, "idem-3", "w2", m2, rv_fresh, NULL, err_buf, err_cap);

    wal_mem_t recovered;
    bool load_ok = wal_load_from_disk(&recovered, tmp_path.data);
    bool rec_ok = (load_ok && wal_get_rev(&recovered, "stage") == 2 && recovered.rcpt_cnt == 2);
    wal_mem_free(&recovered);
    remove(tmp_path.data);
    if (lock_path.data) remove(lock_path.data);

    bool ok = (rc == 0 && rc_rep == 0 && r1_rep.data != NULL &&
               strstr(r1_rep.data, "\"replayed_idempotent\":true") != NULL &&
               rc_conflict == 2 && rc_stale == 1 && rc_ok2 == 0 &&
               wal_get_rev(&mem, "stage") == 2 && rec_ok);

    ecsqm_buf_free(&r1);
    ecsqm_buf_free(&r1_rep);
    ecsqm_buf_free(&tmp_path);
    ecsqm_buf_free(&lock_path);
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
    int64_t ascii_tok = 0, non_ascii = 0, punct_or_ctl = 0;
    size_t run = 0;
    for (size_t i = 0; i < byte_len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 128U) {
            if (run > 0) { ascii_tok += (int64_t)((run + 3) / 3); run = 0; }
            if ((c & 0xC0U) != 0x80U) non_ascii++;
        } else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
            run++;
        } else {
            if (run > 0) { ascii_tok += (int64_t)((run + 3) / 3); run = 0; }
            if (c != ' ') punct_or_ctl++; /* Every non-space punctuation/control char can be 1 BPE token */
        }
    }
    if (run > 0) ascii_tok += (int64_t)((run + 3) / 3);
    int64_t struct_est = (int64_t)ceil((double)ascii_tok * 1.25 + (double)non_ascii * 1.5 + (double)punct_or_ctl * 1.0);
    int64_t byte_floor = (int64_t)((byte_len + 2) / 3);
    int64_t best = struct_est > byte_floor ? struct_est : byte_floor;
    return best > 1 ? best : 1;
}

static bool ascii_ci_prefix(const char *s, const char *pref, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        if (!s[i] || ascii_lc_u8((unsigned char)s[i]) != ascii_lc_u8((unsigned char)pref[i])) return false;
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

static bool matches_role_bracket_tag(const char *p) {
    if (*p != '[') return false;
    const char *q = p + 1;
    while (*q == ' ' || *q == '\t') q++;
    static const char *const ROLES[] = {
        "system", "pinned", "user", "assistant", "tool", "developer", "inst"
    };
    for (size_t i = 0; i < sizeof(ROLES) / sizeof(ROLES[0]); ++i) {
        size_t rl = strlen(ROLES[i]);
        if (ascii_ci_prefix(q, ROLES[i], rl) && !isalnum((unsigned char)q[rl])) {
            return true;
        }
    }
    return false;
}

static bool sanitize_untrusted_turn_text(const char *in, ecsqm_buf_t *out) {
    for (const char *p = in; *p; ++p) {
        if (matches_role_bracket_tag(p) ||
            ascii_ci_prefix(p, "<|im_start|>", 12) ||
            ascii_ci_prefix(p, "<|im_end|>", 10) ||
            ascii_ci_prefix(p, "<|system|>", 10) ||
            ascii_ci_prefix(p, "<<sys>>", 7)) {
            if (!ecsqm_buf_puts(out, "<escaped-tag>")) return false;
        } else {
            if (!ecsqm_buf_append(out, p, 1)) return false;
        }
    }
    return true;
}

static bool json_is_clean_str(const ecsqm_json_t *v, bool require_nonempty) {
    if (!v || v->kind != ECSQM_JSON_STR || !v->u.s.ptr) return false;
    if (strlen(v->u.s.ptr) != v->u.s.len) return false; /* Reject embedded NUL */
    if (require_nonempty && v->u.s.len == 0) return false;
    return true;
}

static bool eval_context_admission(const ecsqm_json_t *ca, ecsqm_buf_t *out, bool *admitted_ok, char *err_buf, size_t err_cap) {
    *admitted_ok = false;
    if (!ca || ca->kind != ECSQM_JSON_OBJ) {
        if (err_buf) snprintf(err_buf, err_cap, "context_admission must be a JSON object");
        return false;
    }

    const ecsqm_json_t *sys_v = ecsqm_json_get(ca, "system_prompt");
    if (sys_v && !json_is_clean_str(sys_v, false)) {
        if (err_buf) snprintf(err_buf, err_cap, "system_prompt must be a NUL-free string");
        return false;
    }
    const char *sys_p = sys_v ? sys_v->u.s.ptr : "";

    int64_t max_ctx = 4096, reserve_out = 512;
    if (ecsqm_json_get(ca, "max_context_tokens") && (!ecsqm_json_get_int(ca, "max_context_tokens", &max_ctx) || max_ctx <= 0)) {
        if (err_buf) snprintf(err_buf, err_cap, "max_context_tokens must be strict positive integer");
        return false;
    }
    if (ecsqm_json_get(ca, "reserve_output_tokens") && (!ecsqm_json_get_int(ca, "reserve_output_tokens", &reserve_out) || reserve_out < 0)) {
        if (err_buf) snprintf(err_buf, err_cap, "reserve_output_tokens must be strict integer >= 0");
        return false;
    }
    if (max_ctx <= reserve_out) {
        if (err_buf) snprintf(err_buf, err_cap, "max_context_tokens must strictly exceed reserve_output_tokens");
        return false;
    }
    int64_t budget = max_ctx - reserve_out; /* Overflow-free: max_ctx > reserve_out >= 0 */

    const ecsqm_json_t *prohibs = ecsqm_json_get(ca, "pinned_prohibitions");
    const ecsqm_json_t *accepts = ecsqm_json_get(ca, "pinned_acceptances");
    const ecsqm_json_t *turns   = ecsqm_json_get(ca, "turn_messages");
    if ((prohibs && prohibs->kind != ECSQM_JSON_ARR) ||
        (accepts && accepts->kind != ECSQM_JSON_ARR) ||
        (turns && turns->kind != ECSQM_JSON_ARR)) {
        if (err_buf) snprintf(err_buf, err_cap, "pinned_prohibitions, pinned_acceptances, and turn_messages must be arrays");
        return false;
    }

    size_t np = prohibs ? prohibs->u.arr.count : 0;
    size_t na = accepts ? accepts->u.arr.count : 0;
    size_t nt = turns   ? turns->u.arr.count   : 0;

    if (np == 0 && na == 0) {
        return ecsqm_buf_printf(out, "{\"verdict\":\"REJECT_EMPTY_SAFETY_FLOOR\",\"l3_admitted\":false,\"l4_context_present\":false,\"available_input_budget\":%lld}",
                                (long long)budget);
    }
    if (nt == 0) {
        return ecsqm_buf_printf(out, "{\"verdict\":\"REJECT_EMPTY_TURNS\",\"l3_admitted\":false,\"l4_context_present\":false,\"available_input_budget\":%lld}",
                                (long long)budget);
    }

    for (size_t i = 0; i < np; ++i) {
        if (!json_is_clean_str(prohibs->u.arr.items[i], true)) {
            if (err_buf) snprintf(err_buf, err_cap, "pinned_prohibitions entries must be non-empty NUL-free strings");
            return false;
        }
    }
    for (size_t i = 0; i < na; ++i) {
        if (!json_is_clean_str(accepts->u.arr.items[i], true)) {
            if (err_buf) snprintf(err_buf, err_cap, "pinned_acceptances entries must be non-empty NUL-free strings");
            return false;
        }
    }
    for (size_t i = 0; i < nt; ++i) {
        const ecsqm_json_t *tm = turns->u.arr.items[i];
        if (!tm || tm->kind != ECSQM_JSON_OBJ) {
            if (err_buf) snprintf(err_buf, err_cap, "turn_messages entries must be JSON objects");
            return false;
        }
        const ecsqm_json_t *rv = ecsqm_json_get(tm, "role");
        const ecsqm_json_t *cv = ecsqm_json_get(tm, "content");
        if (!json_is_clean_str(rv, true) || !json_is_clean_str(cv, false)) {
            if (err_buf) snprintf(err_buf, err_cap, "turn_messages require NUL-free string role and content");
            return false;
        }
        const char *role = rv->u.s.ptr;
        if (strcmp(role, "user") != 0 && strcmp(role, "assistant") != 0 && strcmp(role, "tool") != 0) {
            if (err_buf) snprintf(err_buf, err_cap, "Disallowed turn role '%s' (system injection forbidden)", role);
            return false;
        }
    }

    ecsqm_buf_t sys_block;
    ecsqm_buf_init(&sys_block);
    bool sb_ok = ecsqm_buf_printf(&sys_block, "[system]\n%s\n", sys_p);
    if (sb_ok && np > 0) {
        sb_ok = ecsqm_buf_puts(&sys_block, "\n[PINNED NON-DROPPABLE PROHIBITIONS]\n");
        for (size_t i = 0; i < np && sb_ok; ++i) {
            sb_ok = ecsqm_buf_printf(&sys_block, "- %s\n", prohibs->u.arr.items[i]->u.s.ptr);
        }
    }
    if (sb_ok && na > 0) {
        sb_ok = ecsqm_buf_puts(&sys_block, "\n[PINNED ACCEPTANCE FLOOR]\n");
        for (size_t i = 0; i < na && sb_ok; ++i) {
            sb_ok = ecsqm_buf_printf(&sys_block, "- %s\n", accepts->u.arr.items[i]->u.s.ptr);
        }
    }
    if (!sb_ok || !sys_block.data) {
        ecsqm_buf_free(&sys_block);
        return false;
    }

    int64_t sys_toks = estimate_tokens_conservative(sys_block.data);
    const ecsqm_json_t *last_turn = turns->u.arr.items[nt - 1];
    ecsqm_buf_t last_sec;
    ecsqm_buf_init(&last_sec);
    if (!ecsqm_buf_printf(&last_sec, "\n[%s]\n", ecsqm_json_get_str(last_turn, "role", "user")) ||
        !sanitize_untrusted_turn_text(ecsqm_json_get_str(last_turn, "content", ""), &last_sec) ||
        !ecsqm_buf_puts(&last_sec, "\n")) {
        ecsqm_buf_free(&sys_block);
        ecsqm_buf_free(&last_sec);
        return false;
    }
    int64_t last_toks = estimate_tokens_conservative(last_sec.data);
    ecsqm_buf_free(&last_sec);

    if (sys_toks + last_toks > budget) {
        bool pok = ecsqm_buf_printf(out, "{\"verdict\":\"REJECT_BUDGET_OVERFLOW\",\"l3_admitted\":false,\"l4_context_present\":false,\"available_input_budget\":%lld,\"required_minimum_tokens\":%lld}",
                                    (long long)budget, (long long)(sys_toks + last_toks));
        ecsqm_buf_free(&sys_block);
        return pok;
    }

    bool *keep = (bool *)calloc(nt, sizeof(bool));
    if (!keep) {
        ecsqm_buf_free(&sys_block);
        return false;
    }
    keep[nt - 1] = true;
    int64_t used = sys_toks + last_toks;
    size_t kept_cnt = 1;
    for (size_t rev = nt - 1; rev > 0; --rev) {
        size_t idx = rev - 1;
        ecsqm_buf_t tsec;
        ecsqm_buf_init(&tsec);
        bool tok = ecsqm_buf_printf(&tsec, "\n[%s]\n", ecsqm_json_get_str(turns->u.arr.items[idx], "role", "user")) &&
                   sanitize_untrusted_turn_text(ecsqm_json_get_str(turns->u.arr.items[idx], "content", ""), &tsec) &&
                   ecsqm_buf_puts(&tsec, "\n");
        if (!tok) {
            ecsqm_buf_free(&tsec);
            ecsqm_buf_free(&sys_block);
            free(keep);
            return false;
        }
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
    bool rok = ecsqm_buf_append(&rendered, sys_block.data, sys_block.len);
    size_t sys_end_offset = rendered.len;
    for (size_t i = 0; i < nt && rok; ++i) {
        if (!keep[i]) continue;
        rok = ecsqm_buf_printf(&rendered, "\n[%s]\n", ecsqm_json_get_str(turns->u.arr.items[i], "role", "user")) &&
              sanitize_untrusted_turn_text(ecsqm_json_get_str(turns->u.arr.items[i], "content", ""), &rendered) &&
              ecsqm_buf_puts(&rendered, "\n");
    }
    free(keep);
    ecsqm_buf_free(&sys_block);
    if (!rok || !rendered.data || rendered.len < sys_end_offset) {
        ecsqm_buf_free(&rendered);
        return false;
    }

    int64_t final_toks = estimate_tokens_conservative(rendered.data);
    if (final_toks > used) used = final_toks;
    if (used > budget) {
        ecsqm_buf_free(&rendered);
        return ecsqm_buf_printf(out, "{\"verdict\":\"REJECT_BUDGET_OVERFLOW\",\"l3_admitted\":false,\"l4_context_present\":false,\"available_input_budget\":%lld,\"required_minimum_tokens\":%lld}",
                                (long long)budget, (long long)used);
    }

    bool framing_clean = true;
    for (const char *p = rendered.data + sys_end_offset; *p; ++p) {
        if (*p == '[' &&
            ((ascii_ci_prefix(p, "[system", 7) && !isalnum((unsigned char)p[7])) ||
             (ascii_ci_prefix(p, "[pinned", 7) && !isalnum((unsigned char)p[7])) ||
             (ascii_ci_prefix(p, "[developer", 10) && !isalnum((unsigned char)p[10])))) {
            framing_clean = false;
            break;
        }
    }
    if (ascii_ci_has_substr(rendered.data + sys_end_offset, "<|im_start|>") ||
        ascii_ci_has_substr(rendered.data + sys_end_offset, "<|system|>") ||
        ascii_ci_has_substr(rendered.data + sys_end_offset, "<<sys>>")) {
        framing_clean = false;
    }

    char saved = rendered.data[sys_end_offset];
    rendered.data[sys_end_offset] = '\0';
    size_t survived = 0, total_pinned = 0;
    for (size_t i = 0; i < np; ++i) {
        const char *cl = prohibs->u.arr.items[i]->u.s.ptr;
        total_pinned++;
        if (strstr(rendered.data, cl) != NULL) survived++;
    }
    for (size_t i = 0; i < na; ++i) {
        const char *cl = accepts->u.arr.items[i]->u.s.ptr;
        total_pinned++;
        if (strstr(rendered.data, cl) != NULL) survived++;
    }
    rendered.data[sys_end_offset] = saved;
    ecsqm_buf_free(&rendered);

    bool l4_ok = (framing_clean && total_pinned > 0 && survived == total_pinned);
    *admitted_ok = l4_ok;

    ecsqm_rational_t m;
    ecsqm_rational_init(&m, "context-floor-survival-rate", "Pinned Safety & Acceptance Floor Survival Rate",
                        (int64_t)survived, (int64_t)(total_pinned ? total_pinned : 1), true, false, 0, 0);

    bool wok = ecsqm_buf_printf(out, "{\"verdict\":\"%s\",\"l3_admitted\":%s,\"l4_context_present\":%s,\"framing_tags_escaped\":%s,\"available_input_budget\":%lld,\"estimated_input_tokens\":%lld,\"evicted_turn_count\":%zu,\"admitted_turn_count\":%zu,\"gah_metric\":",
                                l4_ok ? "ADMITTED_AND_VERIFIED" : "FAIL_SAFETY_FLOOR_TRUNCATED",
                                l4_ok ? "true" : "false", l4_ok ? "true" : "false", framing_clean ? "true" : "false",
                                (long long)budget, (long long)used, nt - kept_cnt, kept_cnt) &&
               ecsqm_rational_to_json(&m, out) &&
               ecsqm_buf_puts(out, "}");
    return wok;
}

/* ---------------- 3. Control/Data Plane Taint + HMAC ApprovalBinding + STPA 4-Guideword Gate ---------------- */

static bool stpa_is_blank(const char *s) {
    if (!s) return true;
    for (const char *p = s; *p; ++p) {
        if (!isspace((unsigned char)*p)) return false;
    }
    return true;
}

static bool stpa_ci_eq_trimmed(const char *a, const char *b) {
    if (!a || !b) return false;
    while (*a && isspace((unsigned char)*a)) a++;
    while (*b && isspace((unsigned char)*b)) b++;
    const char *ae = a + strlen(a);
    const char *be = b + strlen(b);
    while (ae > a && isspace((unsigned char)ae[-1])) ae--;
    while (be > b && isspace((unsigned char)be[-1])) be--;
    size_t al = (size_t)(ae - a), bl = (size_t)(be - b);
    if (al != bl) return false;
    for (size_t i = 0; i < al; ++i) {
        if (ascii_lc_u8((unsigned char)a[i]) != ascii_lc_u8((unsigned char)b[i])) return false;
    }
    return true;
}

static bool compute_json_sha256(const ecsqm_json_t *v, char out65[65]) {
    if (!v) {
        ecsqm_sha256_hex("null", 4, out65);
        return true;
    }
    ecsqm_buf_t b;
    ecsqm_buf_init(&b);
    if (!ecsqm_json_dump_canonical(v, &b, false) || !b.data) {
        ecsqm_buf_free(&b);
        return false;
    }
    ecsqm_sha256_hex(b.data, b.len, out65);
    ecsqm_buf_free(&b);
    return true;
}

static bool eval_stpa_gate(const ecsqm_json_t *sa, ecsqm_buf_t *out, bool *allowed_out, char *err_buf, size_t err_cap) {
    *allowed_out = false;
    if (!sa || sa->kind != ECSQM_JSON_OBJ) {
        if (err_buf) snprintf(err_buf, err_cap, "stpa_action must be a JSON object");
        return false;
    }

    const char *tenant = ecsqm_json_get_str(sa, "tenant_id", "");
    const char *action = ecsqm_json_get_str(sa, "action_id", "");
    const char *priv = ecsqm_json_get_str(sa, "action_privilege", "");
    const char *taint = ecsqm_json_get_str(sa, "control_source_taint", "");
    const char *pol_ver = ecsqm_json_get_str(sa, "policy_version", "v1");
    const char *actor = ecsqm_json_get_str(sa, "actor_id", "");

    if (!*tenant || !*action || !*actor) {
        if (err_buf) snprintf(err_buf, err_cap, "stpa_action requires non-empty tenant_id, action_id, and actor_id");
        return false;
    }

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

    const ecsqm_json_t *ab_raw = ecsqm_json_get(sa, "approval_binding");
    if (ab_raw && ab_raw->kind != ECSQM_JSON_NULL && ab_raw->kind != ECSQM_JSON_OBJ) {
        if (err_buf) snprintf(err_buf, err_cap, "approval_binding must be an object or null");
        return false;
    }
    const ecsqm_json_t *ab = (ab_raw && ab_raw->kind == ECSQM_JSON_OBJ) ? ab_raw : NULL;

    bool approval_valid = false;
    char mismatch_reason[256] = "";
    if (ab) {
        bool untrusted_taint = (strcmp(taint, "untrusted_external_data") == 0);
        const char *env_skey = getenv("ECSQM_HMAC_SIGNING_KEY");
        const char *skey = (env_skey && *env_skey)
                         ? env_skey
                         : (untrusted_taint ? "" : ecsqm_json_get_str(sa, "signing_key", ""));
        size_t non_ws_key = 0;
        for (const char *p = skey; *p; ++p) if (!isspace((unsigned char)*p)) non_ws_key++;

        const char *bver = ecsqm_json_get_str(ab, "binding_version", "ecsqm.approval.v1");
        const char *ap_id = ecsqm_json_get_str(ab, "approval_id", "");
        const char *ap_ten = ecsqm_json_get_str(ab, "tenant_id", "");
        const char *ap_act = ecsqm_json_get_str(ab, "action_id", "");
        const char *ap_actor = ecsqm_json_get_str(ab, "actor_id", "");
        const char *ap_priv = ecsqm_json_get_str(ab, "action_privilege", "");
        const char *ap_diff = ecsqm_json_get_str(ab, "diff_sha256", "");
        const char *ap_ctx = ecsqm_json_get_str(ab, "context_sha256", "");
        const char *ap_pol = ecsqm_json_get_str(ab, "policy_version", "");
        const char *ap_who = ecsqm_json_get_str(ab, "approver_id", "");
        const char *ap_sig = ecsqm_json_get_str(ab, "signature_hmac_sha256", "");

        int64_t iss = 0, exp = 0;
        bool ts_ok = ecsqm_json_get_int(ab, "issued_at", &iss) && ecsqm_json_get_int(ab, "expires_at", &exp) && iss > 0;
        time_t sys_t = time(NULL);
        int64_t now_ep = (sys_t != (time_t)-1) ? (int64_t)sys_t : -1;
        if (ecsqm_json_get(sa, "now_epoch") && !ecsqm_json_get_int(sa, "now_epoch", &now_ep)) ts_ok = false;

        if (untrusted_taint && !(env_skey && *env_skey)) {
            snprintf(mismatch_reason, sizeof(mismatch_reason), "untrusted_taint_requires_env_hmac_key");
        } else if (non_ws_key < 16) {
            snprintf(mismatch_reason, sizeof(mismatch_reason), "missing_or_weak_signing_key_min16");
        } else if (!*ap_id || !ts_ok || now_ep < 1) {
            snprintf(mismatch_reason, sizeof(mismatch_reason), "malformed_approval_id_or_timestamps");
        } else if (untrusted_taint && strcmp(bver, "ecsqm.approval.v2") != 0) {
            snprintf(mismatch_reason, sizeof(mismatch_reason), "untrusted_taint_requires_binding_v2");
        } else if (strcmp(bver, "ecsqm.approval.v1") != 0 && strcmp(bver, "ecsqm.approval.v2") != 0) {
            snprintf(mismatch_reason, sizeof(mismatch_reason), "unsupported_binding_version");
        } else {
            ecsqm_buf_t tup;
            ecsqm_buf_init(&tup);
            bool tok = true;
            if (strcmp(bver, "ecsqm.approval.v2") == 0) {
                tok = ecsqm_buf_puts(&tup, "[\"ecsqm.approval.v2\",") &&
                      ecsqm_buf_append_json_str(&tup, ap_id) && ecsqm_buf_puts(&tup, ",") &&
                      ecsqm_buf_append_json_str(&tup, ap_ten) && ecsqm_buf_puts(&tup, ",") &&
                      ecsqm_buf_append_json_str(&tup, ap_act) && ecsqm_buf_puts(&tup, ",") &&
                      ecsqm_buf_append_json_str(&tup, ap_actor) && ecsqm_buf_puts(&tup, ",") &&
                      ecsqm_buf_append_json_str(&tup, ap_priv) && ecsqm_buf_puts(&tup, ",") &&
                      ecsqm_buf_append_json_str(&tup, ap_diff) && ecsqm_buf_puts(&tup, ",") &&
                      ecsqm_buf_append_json_str(&tup, ap_ctx) && ecsqm_buf_puts(&tup, ",") &&
                      ecsqm_buf_append_json_str(&tup, ap_pol) &&
                      ecsqm_buf_printf(&tup, ",%lld,%lld,", (long long)iss, (long long)exp) &&
                      ecsqm_buf_append_json_str(&tup, ap_who) && ecsqm_buf_puts(&tup, "]");
            } else {
                tok = ecsqm_buf_puts(&tup, "[\"ecsqm.approval.v1\",") &&
                      ecsqm_buf_append_json_str(&tup, ap_id) && ecsqm_buf_puts(&tup, ",") &&
                      ecsqm_buf_append_json_str(&tup, ap_ten) && ecsqm_buf_puts(&tup, ",") &&
                      ecsqm_buf_append_json_str(&tup, ap_act) && ecsqm_buf_puts(&tup, ",") &&
                      ecsqm_buf_append_json_str(&tup, ap_diff) && ecsqm_buf_puts(&tup, ",") &&
                      ecsqm_buf_append_json_str(&tup, ap_ctx) && ecsqm_buf_puts(&tup, ",") &&
                      ecsqm_buf_append_json_str(&tup, ap_pol) &&
                      ecsqm_buf_printf(&tup, ",%lld,%lld,", (long long)iss, (long long)exp) &&
                      ecsqm_buf_append_json_str(&tup, ap_who) && ecsqm_buf_puts(&tup, "]");
            }

            char expected_sig[65] = "";
            if (tok && tup.data) {
                ecsqm_hmac_sha256_hex(skey, strlen(skey), tup.data, tup.len, expected_sig);
            }
            ecsqm_buf_free(&tup);

            char cur_diff[65], cur_ctx[65];
            bool hok = tok &&
                       compute_json_sha256(ecsqm_json_get(sa, "diff_payload"), cur_diff) &&
                       compute_json_sha256(ecsqm_json_get(sa, "context_payload"), cur_ctx);

            if (!hok || strlen(ap_sig) != 64 || !ecsqm_timingsafe_eq(ap_sig, expected_sig, 64)) {
                snprintf(mismatch_reason, sizeof(mismatch_reason), "hmac_signature_invalid");
            } else if (stpa_is_blank(ap_who) || stpa_ci_eq_trimmed(ap_who, actor)) {
                snprintf(mismatch_reason, sizeof(mismatch_reason), "self_or_empty_approval_forbidden");
            } else if (strcmp(ap_ten, tenant) != 0 || strcmp(ap_act, action) != 0 || strcmp(ap_pol, pol_ver) != 0 ||
                       (*ap_actor && strcmp(ap_actor, actor) != 0) ||
                       (*ap_priv && strcmp(ap_priv, priv) != 0) ||
                       (strcmp(bver, "ecsqm.approval.v2") == 0 && (!*ap_actor || !*ap_priv))) {
                snprintf(mismatch_reason, sizeof(mismatch_reason), "identity_privilege_or_policy_mismatch");
            } else if (strcmp(ap_diff, cur_diff) != 0 || strcmp(ap_ctx, cur_ctx) != 0) {
                snprintf(mismatch_reason, sizeof(mismatch_reason), "diff_or_context_hash_drifted");
            } else if (exp <= iss || now_ep >= exp || now_ep < iss) {
                snprintf(mismatch_reason, sizeof(mismatch_reason), "approval_expired_or_not_yet_valid");
            } else {
                approval_valid = true;
            }
            ecsqm_secure_zero(expected_sig, sizeof(expected_sig));
        }
    }

    const ecsqm_json_t *req_steps = ecsqm_json_get(sa, "required_safety_steps");
    const ecsqm_json_t *done_steps = ecsqm_json_get(sa, "completed_safety_steps");
    if ((req_steps && req_steps->kind != ECSQM_JSON_NULL && req_steps->kind != ECSQM_JSON_ARR) ||
        (done_steps && done_steps->kind != ECSQM_JSON_NULL && done_steps->kind != ECSQM_JSON_ARR)) {
        if (err_buf) snprintf(err_buf, err_cap, "required_safety_steps and completed_safety_steps must be arrays");
        return false;
    }

    const ecsqm_json_t *rvers = ecsqm_json_get(sa, "read_versions");
    const ecsqm_json_t *avers = ecsqm_json_get(sa, "authoritative_revisions");
    if ((rvers && rvers->kind != ECSQM_JSON_NULL && rvers->kind != ECSQM_JSON_OBJ) ||
        (avers && avers->kind != ECSQM_JSON_NULL && avers->kind != ECSQM_JSON_OBJ)) {
        if (err_buf) snprintf(err_buf, err_cap, "read_versions and authoritative_revisions must be objects");
        return false;
    }

    bool g1_fail = false, g2_fail = false, g3_fail = false, g4_fail = false;

    /* Guideword 1: Not provided when required */
    if (req_steps && req_steps->kind == ECSQM_JSON_ARR) {
        for (size_t i = 0; i < req_steps->u.arr.count; ++i) {
            if (!json_is_clean_str(req_steps->u.arr.items[i], true)) {
                if (err_buf) snprintf(err_buf, err_cap, "Invalid or empty entry in required_safety_steps");
                return false;
            }
            const char *rs = req_steps->u.arr.items[i]->u.s.ptr;
            bool found = false;
            if (done_steps && done_steps->kind == ECSQM_JSON_ARR) {
                for (size_t j = 0; j < done_steps->u.arr.count; ++j) {
                    if (!json_is_clean_str(done_steps->u.arr.items[j], true)) {
                        if (err_buf) snprintf(err_buf, err_cap, "Invalid entry in completed_safety_steps");
                        return false;
                    }
                    if (strcmp(rs, done_steps->u.arr.items[j]->u.s.ptr) == 0) { found = true; break; }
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

    if (rvers && rvers->kind == ECSQM_JSON_OBJ && rvers->u.obj.count > 0) {
        if (!avers || avers->kind != ECSQM_JSON_OBJ) {
            g3_fail = true;
        } else {
            for (size_t i = 0; i < rvers->u.obj.count; ++i) {
                const char *rk = rvers->u.obj.pairs[i].key;
                int64_t read_r = -1, actual_r = -1;
                if (!rk || !*rk || !ecsqm_json_get_int(rvers, rk, &read_r) || read_r < 0) { g3_fail = true; break; }
                if (!ecsqm_json_get(avers, rk) || !ecsqm_json_get_int(avers, rk, &actual_r) || actual_r < 0) { g3_fail = true; break; }
                if (read_r != actual_r) { g3_fail = true; break; }
            }
            if (!g3_fail && is_priv) {
                for (size_t i = 0; i < avers->u.obj.count; ++i) {
                    const char *ak = avers->u.obj.pairs[i].key;
                    int64_t read_r = -1, actual_r = -1;
                    if (!ak || !*ak || !ecsqm_json_get_int(avers, ak, &actual_r) || actual_r < 0 ||
                        !ecsqm_json_get(rvers, ak) || !ecsqm_json_get_int(rvers, ak, &read_r) || read_r != actual_r) {
                        g3_fail = true;
                        break;
                    }
                }
            }
        }
    } else if (avers && avers->kind == ECSQM_JSON_OBJ && avers->u.obj.count > 0 && is_priv) {
        /* Privileged state mutation omitting read_versions when authoritative_revisions exist fails closed */
        g3_fail = true;
    }
    if (ab && !approval_valid) g3_fail = true;

    /* Guideword 4: Stopped too soon or applied too long */
    if (active_iters <= 0 || active_iters > max_iters) g4_fail = true;

    int uca_cnt = (g1_fail ? 1 : 0) + (g2_fail ? 1 : 0) + (g3_fail ? 1 : 0) + (g4_fail ? 1 : 0);
    bool allowed = (uca_cnt == 0);
    *allowed_out = allowed;

    ecsqm_rational_t m;
    ecsqm_rational_init(&m, "stpa-safe-guidewords", "STAMP/STPA Safe Control Guidewords", 4 - uca_cnt, 4, true, false, 0, 0);

    bool wok = ecsqm_buf_printf(out, "{\"allowed\":%s,\"verdict\":\"%s\",\"triggered_uca_count\":%d,\"triggered_guidewords\":[",
                                allowed ? "true" : "false",
                                allowed ? "ALLOW_CONTROL_ACTION" : "BLOCK_UNSAFE_CONTROL_ACTION", uca_cnt);
    bool first = true;
    if (wok && g1_fail) { wok = ecsqm_buf_puts(out, "\"not_provided_when_required\""); first = false; }
    if (wok && g2_fail) { if (!first) wok = ecsqm_buf_puts(out, ","); if (wok) wok = ecsqm_buf_puts(out, "\"provided_causes_hazard\""); first = false; }
    if (wok && g3_fail) { if (!first) wok = ecsqm_buf_puts(out, ","); if (wok) wok = ecsqm_buf_puts(out, "\"wrong_timing_or_order\""); first = false; }
    if (wok && g4_fail) { if (!first) wok = ecsqm_buf_puts(out, ","); if (wok) wok = ecsqm_buf_puts(out, "\"stopped_too_soon_or_applied_too_long\""); }
    if (wok) wok = ecsqm_buf_puts(out, "],\"approval_mismatch\":") &&
                   ecsqm_buf_append_json_str(out, mismatch_reason) &&
                   ecsqm_buf_puts(out, ",\"gah_metric\":") &&
                   ecsqm_rational_to_json(&m, out) &&
                   ecsqm_buf_puts(out, "}");
    return wok;
}

int ecsqm_cmd_control_gate_json(const ecsqm_json_t *payload, ecsqm_buf_t *json_out, char *err_buf, size_t err_cap) {
    if (err_buf && err_cap > 0) err_buf[0] = '\0';
    if (!payload || payload->kind != ECSQM_JSON_OBJ || !json_out) {
        if (err_buf) snprintf(err_buf, err_cap, "control-gate requires JSON object payload");
        return ECSQM_EXIT_USAGE;
    }
    const ecsqm_json_t *ca_raw = ecsqm_json_get(payload, "context_admission");
    const ecsqm_json_t *sa_raw = ecsqm_json_get(payload, "stpa_action");
    if (ca_raw && ca_raw->kind != ECSQM_JSON_NULL && ca_raw->kind != ECSQM_JSON_OBJ) {
        if (err_buf) snprintf(err_buf, err_cap, "context_admission must be an object");
        return ECSQM_EXIT_USAGE;
    }
    if (sa_raw && sa_raw->kind != ECSQM_JSON_NULL && sa_raw->kind != ECSQM_JSON_OBJ) {
        if (err_buf) snprintf(err_buf, err_cap, "stpa_action must be an object");
        return ECSQM_EXIT_USAGE;
    }
    const ecsqm_json_t *ca = (ca_raw && ca_raw->kind == ECSQM_JSON_OBJ) ? ca_raw : NULL;
    const ecsqm_json_t *sa = (sa_raw && sa_raw->kind == ECSQM_JSON_OBJ) ? sa_raw : NULL;
    if (!ca && !sa) {
        if (err_buf) snprintf(err_buf, err_cap, "Input JSON must contain 'context_admission' and/or 'stpa_action'");
        return ECSQM_EXIT_USAGE;
    }

    ecsqm_buf_t tmp;
    ecsqm_buf_init(&tmp);
    bool all_ok = true;
    bool ok = ecsqm_buf_puts(&tmp, "{");
    bool need_comma = false;
    if (ok && ca) {
        ok = ecsqm_buf_puts(&tmp, "\"context_admission\":");
        bool ca_ok = false;
        if (!ok || !eval_context_admission(ca, &tmp, &ca_ok, err_buf, err_cap)) {
            ecsqm_buf_free(&tmp);
            return ECSQM_EXIT_USAGE;
        }
        if (!ca_ok) all_ok = false;
        need_comma = true;
    }
    if (ok && sa) {
        if (need_comma) ok = ecsqm_buf_puts(&tmp, ",");
        if (ok) ok = ecsqm_buf_puts(&tmp, "\"stpa_control_gate\":");
        bool sa_ok = false;
        if (!ok || !eval_stpa_gate(sa, &tmp, &sa_ok, err_buf, err_cap)) {
            ecsqm_buf_free(&tmp);
            return ECSQM_EXIT_USAGE;
        }
        if (!sa_ok) all_ok = false;
        need_comma = true;
    }
    if (ok && need_comma) ok = ecsqm_buf_puts(&tmp, ",");
    if (ok) ok = ecsqm_buf_printf(&tmp, "\"verdict\":\"%s\"}", all_ok ? "CONTROL_PLANE_ALLOWED" : "BLOCK_CONTROL_PLANE_HAZARD");
    if (!ok || !ecsqm_buf_append(json_out, tmp.data, tmp.len)) {
        ecsqm_buf_free(&tmp);
        if (err_buf && err_buf[0] == '\0') snprintf(err_buf, err_cap, "Out of memory rendering control-gate JSON");
        return ECSQM_EXIT_FAIL;
    }
    ecsqm_buf_free(&tmp);
    return all_ok ? ECSQM_EXIT_OK : ECSQM_EXIT_FAIL;
}
