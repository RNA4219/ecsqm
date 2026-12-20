/*
 * SPDX-License-Identifier: LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 R_N_A (Original developer: RNA4219)
 *
 * Hardened FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256 (with stack scrubbing),
 * FNV-1a 64-bit, RFC 3629 UTF-8 Validator, Aliasing-Safe Dynamic Buffer, and
 * Exclusive/Symlink-Safe Crash-Durable File I/O.
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#endif
#endif

#include "ecsqm.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

#define ECSQM_MAX_READ_FILE_BYTES (256ULL * 1024ULL * 1024ULL)

/* ---------------- RFC 3629 Strict UTF-8 Validator ---------------- */

bool ecsqm_utf8_validate(const char *s, size_t len, bool reject_nul) {
    if (len == 0) return true;
    if (!s) return false;
    const unsigned char *p = (const unsigned char *)s;
    size_t i = 0;
    while (i < len) {
        unsigned char b0 = p[i];
        if (b0 == 0x00U && reject_nul) return false;
        if (b0 < 0x80U) {
            i += 1;
        } else if (b0 >= 0xC2U && b0 <= 0xDFU) {
            if (i + 1 >= len) return false;
            if ((p[i + 1] & 0xC0U) != 0x80U) return false;
            i += 2;
        } else if (b0 >= 0xE0U && b0 <= 0xEFU) {
            if (i + 2 >= len) return false;
            unsigned char b1 = p[i + 1], b2 = p[i + 2];
            if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U) return false;
            if (b0 == 0xE0U && b1 < 0xA0U) return false;          /* Overlong 3-byte */
            if (b0 == 0xEDU && b1 >= 0xA0U) return false;         /* UTF-16 surrogates U+D800..U+DFFF */
            i += 3;
        } else if (b0 >= 0xF0U && b0 <= 0xF4U) {
            if (i + 3 >= len) return false;
            unsigned char b1 = p[i + 1], b2 = p[i + 2], b3 = p[i + 3];
            if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U || (b3 & 0xC0U) != 0x80U) return false;
            if (b0 == 0xF0U && b1 < 0x90U) return false;          /* Overlong 4-byte */
            if (b0 == 0xF4U && b1 > 0x8FU) return false;          /* > U+10FFFF */
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

/* ---------------- Aliasing-Safe Dynamic Buffer ---------------- */

void ecsqm_buf_init(ecsqm_buf_t *b) {
    if (!b) return;
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

void ecsqm_buf_free(ecsqm_buf_t *b) {
    if (!b) return;
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

void ecsqm_buf_clear(ecsqm_buf_t *b) {
    if (!b) return;
    if (b->data) {
        b->data[0] = '\0';
    }
    b->len = 0;
}

bool ecsqm_buf_reserve(ecsqm_buf_t *b, size_t extra) {
    if (!b || b->len >= SIZE_MAX || extra > SIZE_MAX - b->len - 1) return false;
    size_t need = b->len + extra + 1;
    if (need <= b->cap) {
        return true;
    }
    size_t new_cap = b->cap ? b->cap : 256;
    while (new_cap < need) {
        if (new_cap > SIZE_MAX / 2) {
            new_cap = need;
            break;
        }
        new_cap *= 2;
    }
    char *p = (char *)realloc(b->data, new_cap);
    if (!p) {
        return false;
    }
    b->data = p;
    b->cap = new_cap;
    return true;
}

bool ecsqm_buf_append(ecsqm_buf_t *b, const char *s, size_t n) {
    if (!b || (n > 0 && !s)) return false;
    bool aliased = false;
    size_t alias_off = 0;
    if (n > 0 && b->data != NULL) {
        uintptr_t base = (uintptr_t)b->data;
        uintptr_t end  = base + b->cap;
        uintptr_t sp   = (uintptr_t)s;
        if (sp >= base && sp < end) {
            if (n > b->cap - (size_t)(sp - base)) return false;
            aliased = true;
            alias_off = (size_t)(sp - base);
        }
    }
    if (!ecsqm_buf_reserve(b, n)) {
        return false;
    }
    if (n > 0) {
        const char *src = aliased ? (b->data + alias_off) : s;
        memmove(b->data + b->len, src, n);
    }
    b->len += n;
    b->data[b->len] = '\0';
    return true;
}

bool ecsqm_buf_puts(ecsqm_buf_t *b, const char *s) {
    if (!b) return false;
    return s ? ecsqm_buf_append(b, s, strlen(s)) : ecsqm_buf_reserve(b, 0);
}

bool ecsqm_buf_printf(ecsqm_buf_t *b, const char *fmt, ...) {
    if (!b || !fmt) return false;
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(ap2);
        return false;
    }
    if (!ecsqm_buf_reserve(b, (size_t)n)) {
        va_end(ap2);
        return false;
    }
    int n2 = vsnprintf(b->data + b->len, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    if (n2 < 0 || n2 != n) {
        b->data[b->len] = '\0';
        return false;
    }
    b->len += (size_t)n;
    return true;
}

bool ecsqm_buf_append_json_str_n(ecsqm_buf_t *b, const char *s, size_t len) {
    if (!b || (len > 0 && !s)) return false;
    if (!ecsqm_utf8_validate(s, len, false)) return false;
    size_t orig_len = b->len;
    if (!ecsqm_buf_append(b, "\"", 1)) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        bool ok = true;
        switch (c) {
            case '"':  ok = ecsqm_buf_append(b, "\\\"", 2); break;
            case '\\': ok = ecsqm_buf_append(b, "\\\\", 2); break;
            case '\b': ok = ecsqm_buf_append(b, "\\b", 2);  break;
            case '\f': ok = ecsqm_buf_append(b, "\\f", 2);  break;
            case '\n': ok = ecsqm_buf_append(b, "\\n", 2);  break;
            case '\r': ok = ecsqm_buf_append(b, "\\r", 2);  break;
            case '\t': ok = ecsqm_buf_append(b, "\\t", 2);  break;
            default:
                if (c < 0x20U) {
                    ok = ecsqm_buf_printf(b, "\\u%04x", (unsigned int)c);
                } else {
                    char ch = (char)c;
                    ok = ecsqm_buf_append(b, &ch, 1);
                }
                break;
        }
        if (!ok) {
            b->len = orig_len;
            if (b->data) b->data[orig_len] = '\0';
            return false;
        }
    }
    if (!ecsqm_buf_append(b, "\"", 1)) {
        b->len = orig_len;
        if (b->data) b->data[orig_len] = '\0';
        return false;
    }
    return true;
}

bool ecsqm_buf_append_json_str(ecsqm_buf_t *b, const char *s) {
    if (!b) return false;
    if (!s) return ecsqm_buf_append_json_str_n(b, "", 0);
    return ecsqm_buf_append_json_str_n(b, s, strlen(s));
}

/* ---------------- Hardened Streaming & Crash-Durable File I/O ---------------- */

#ifdef _WIN32
static wchar_t *utf8_to_wide_alloc_crypto(const char *u8) {
    if (!u8) return NULL;
    int wlen = MultiByteToWideChar(CP_UTF8, 0, u8, -1, NULL, 0);
    if (wlen <= 0) return NULL;
    wchar_t *w = (wchar_t *)malloc((size_t)wlen * sizeof(wchar_t));
    if (!w) return NULL;
    if (MultiByteToWideChar(CP_UTF8, 0, u8, -1, w, wlen) == 0) {
        free(w);
        return NULL;
    }
    return w;
}
#endif

char *ecsqm_read_file_raw(const char *path, size_t *out_len) {
    if (out_len) *out_len = 0;
    if (!path || !*path) return NULL;

#ifdef _WIN32
    wchar_t *wpath = utf8_to_wide_alloc_crypto(path);
    if (!wpath) return NULL;
    HANDLE h = CreateFileW(wpath, GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    free(wpath);
    if (h == INVALID_HANDLE_VALUE) return NULL;

    BY_HANDLE_FILE_INFORMATION bhfi;
    if (GetFileType(h) != FILE_TYPE_DISK || !GetFileInformationByHandle(h, &bhfi) ||
        (bhfi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
        CloseHandle(h);
        return NULL;
    }
    uint64_t fsz = ((uint64_t)bhfi.nFileSizeHigh << 32) | (uint64_t)bhfi.nFileSizeLow;
    if (fsz > ECSQM_MAX_READ_FILE_BYTES) {
        CloseHandle(h);
        return NULL;
    }
    ecsqm_buf_t acc;
    ecsqm_buf_init(&acc);
    if (!ecsqm_buf_reserve(&acc, fsz > 0 ? (size_t)fsz : 16)) {
        CloseHandle(h);
        return NULL;
    }
    char chunk[16384];
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(h, chunk, (DWORD)sizeof(chunk), &got, NULL)) {
            ecsqm_buf_free(&acc);
            CloseHandle(h);
            return NULL;
        }
        if (got == 0) break;
        if ((uint64_t)(acc.len + (size_t)got) > ECSQM_MAX_READ_FILE_BYTES ||
            !ecsqm_buf_append(&acc, chunk, (size_t)got)) {
            ecsqm_buf_free(&acc);
            CloseHandle(h);
            return NULL;
        }
    }
    CloseHandle(h);
    if (out_len) *out_len = acc.len;
    return acc.data;
#else
    int flags = O_RDONLY;
#ifdef O_NONBLOCK
    flags |= O_NONBLOCK;
#endif
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd = open(path, flags);
    if (fd < 0) return NULL;

    struct stat st;
    if (fstat(fd, &st) != 0 || S_ISDIR(st.st_mode) ||
        !S_ISREG(st.st_mode) || (uint64_t)st.st_size > ECSQM_MAX_READ_FILE_BYTES) {
        close(fd);
        return NULL;
    }
    size_t hint = (size_t)st.st_size;
    ecsqm_buf_t acc;
    ecsqm_buf_init(&acc);
    if (!ecsqm_buf_reserve(&acc, hint > 0 ? hint : 16)) {
        close(fd);
        return NULL;
    }
    char chunk[16384];
    for (;;) {
        ssize_t got = read(fd, chunk, sizeof(chunk));
        if (got < 0) {
            if (errno == EINTR) continue;
            ecsqm_buf_free(&acc);
            close(fd);
            return NULL;
        }
        if (got == 0) break;
        if ((uint64_t)(acc.len + (size_t)got) > ECSQM_MAX_READ_FILE_BYTES ||
            !ecsqm_buf_append(&acc, chunk, (size_t)got)) {
            ecsqm_buf_free(&acc);
            close(fd);
            return NULL;
        }
    }
    close(fd);
    if (out_len) *out_len = acc.len;
    return acc.data;
#endif
}

char *ecsqm_read_file_utf8(const char *path, size_t *out_len) {
    size_t len = 0;
    char *raw = ecsqm_read_file_raw(path, &len);
    if (!raw) return NULL;
    if (!ecsqm_utf8_validate(raw, len, true)) {
        free(raw);
        return NULL;
    }
    if (out_len) *out_len = len;
    return raw;
}

static bool write_and_sync_fp(FILE *fp, const char *data, size_t len, bool fsync_disk) {
    if (len > 0 && (!data || fwrite(data, 1, len, fp) != len)) {
        return false;
    }
    if (fflush(fp) != 0) {
        return false;
    }
    if (fsync_disk) {
#ifdef _WIN32
        int fd = _fileno(fp);
        if (fd < 0) return false;
        HANDLE h = (HANDLE)_get_osfhandle(fd);
        if (h == INVALID_HANDLE_VALUE || !FlushFileBuffers(h)) return false;
#else
        int fd = fileno(fp);
        if (fd < 0 || fsync(fd) != 0) return false;
#endif
    }
    return true;
}

#ifndef _WIN32
static void fsync_parent_dir_posix(const char *path) {
    if (!path) return;
    const char *slash = strrchr(path, '/');
    ecsqm_buf_t dirp;
    ecsqm_buf_init(&dirp);
    if (!slash) {
        ecsqm_buf_puts(&dirp, ".");
    } else if (slash == path) {
        ecsqm_buf_puts(&dirp, "/");
    } else {
        ecsqm_buf_append(&dirp, path, (size_t)(slash - path));
    }
    if (dirp.data) {
        int dfd = open(dirp.data, O_RDONLY
#ifdef O_DIRECTORY
            | O_DIRECTORY
#endif
#ifdef O_CLOEXEC
            | O_CLOEXEC
#endif
        );
        if (dfd >= 0) {
            (void)fsync(dfd);
            close(dfd);
        }
    }
    ecsqm_buf_free(&dirp);
}
#endif

static uint64_t next_tmp_seq(void) {
#ifdef _WIN32
    static volatile LONG64 seq = 0;
    return (uint64_t)InterlockedIncrement64(&seq);
#elif defined(__GNUC__) || defined(__clang__)
    static uint64_t seq = 0;
    return __atomic_add_fetch(&seq, 1ULL, __ATOMIC_RELAXED);
#else
    static uint64_t seq = 0;
    return ++seq;
#endif
}

bool ecsqm_write_file_atomic_or_append(const char *path, const char *data, size_t len, bool append, bool fsync_disk) {
    if (!path || !*path || (len > 0 && !data)) return false;

    if (append) {
#ifdef _WIN32
        wchar_t *wpath = utf8_to_wide_alloc_crypto(path);
        if (!wpath) return false;
        HANDLE h = CreateFileW(wpath, GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        free(wpath);
        if (h == INVALID_HANDLE_VALUE) return false;

        BY_HANDLE_FILE_INFORMATION bhfi;
        LARGE_INTEGER zero_off, orig_pos;
        zero_off.QuadPart = 0;
        orig_pos.QuadPart = 0;
        if (GetFileType(h) != FILE_TYPE_DISK || !GetFileInformationByHandle(h, &bhfi) ||
            (bhfi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
            !SetFilePointerEx(h, zero_off, &orig_pos, FILE_END)) {
            CloseHandle(h);
            return false;
        }
        bool ok = true;
        size_t off = 0;
        while (off < len) {
            DWORD chunk = (len - off > 0x40000000U) ? 0x40000000U : (DWORD)(len - off);
            DWORD nw = 0;
            if (!WriteFile(h, data + off, chunk, &nw, NULL) || nw == 0) {
                ok = false;
                break;
            }
            off += (size_t)nw;
        }
        if (ok && fsync_disk && !FlushFileBuffers(h)) ok = false;
        if (!ok) {
            if (!SetFilePointerEx(h, orig_pos, NULL, FILE_BEGIN) || !SetEndOfFile(h)) ok = false;
        }
        if (!CloseHandle(h)) ok = false;
        return ok;
#else
        int flags = O_WRONLY | O_CREAT | O_APPEND;
#ifdef O_NONBLOCK
        flags |= O_NONBLOCK;
#endif
#ifdef O_NOFOLLOW
        flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
        flags |= O_CLOEXEC;
#endif
        int fd = open(path, flags, 0600);
        if (fd < 0) return false;
        struct stat st;
        off_t orig_sz = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) ? st.st_size : -1;
        if (orig_sz < 0) { close(fd); return false; }
#ifdef O_NONBLOCK
        int cur_fl = fcntl(fd, F_GETFL, 0);
        if (cur_fl >= 0 && (cur_fl & O_NONBLOCK) != 0) {
            (void)fcntl(fd, F_SETFL, cur_fl & ~O_NONBLOCK);
        }
#endif
        bool ok = true;
        size_t off = 0;
        while (off < len) {
            size_t chunk = (len - off > 0x40000000U) ? 0x40000000U : (len - off);
            ssize_t nw = write(fd, data + off, chunk);
            if (nw < 0) {
                if (errno == EINTR) continue;
                ok = false;
                break;
            }
            if (nw == 0) { ok = false; break; }
            off += (size_t)nw;
        }
        if (ok && fsync_disk && fsync(fd) != 0) ok = false;
        if (!ok) {
            if (ftruncate(fd, orig_sz) != 0) ok = false;
        }
        if (close(fd) != 0) ok = false;
        if (ok && fsync_disk) fsync_parent_dir_posix(path);
        return ok;
#endif
    }

    /* True atomic replacement via exclusive-created sibling temp file + fsync + atomic rename */
    ecsqm_buf_t tmp_path;
    ecsqm_buf_init(&tmp_path);
#ifdef _WIN32
    unsigned long pid = (unsigned long)GetCurrentProcessId();
#else
    unsigned long pid = (unsigned long)getpid();
#endif

    FILE *fp = NULL;
    for (unsigned int attempt = 0; attempt < 32U && !fp; ++attempt) {
        ecsqm_buf_clear(&tmp_path);
        if (!ecsqm_buf_printf(&tmp_path, "%s.tmp.%lu.%llu.%u",
                              path, pid, (unsigned long long)next_tmp_seq(), attempt)) {
            ecsqm_buf_free(&tmp_path);
            return false;
        }
#ifdef _WIN32
        int tfd = _open(tmp_path.data, _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY, _S_IREAD | _S_IWRITE);
        if (tfd < 0) {
            if (errno == EEXIST) continue;
            ecsqm_buf_free(&tmp_path);
            return false;
        }
        fp = _fdopen(tfd, "wb");
        if (!fp) {
            _close(tfd);
            remove(tmp_path.data);
            ecsqm_buf_free(&tmp_path);
            return false;
        }
#else
        int flags = O_WRONLY | O_CREAT | O_EXCL;
#ifdef O_NOFOLLOW
        flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
        flags |= O_CLOEXEC;
#endif
        int tfd = open(tmp_path.data, flags, 0600);
        if (tfd < 0) {
            if (errno == EEXIST) continue;
            ecsqm_buf_free(&tmp_path);
            return false;
        }
        fp = fdopen(tfd, "wb");
        if (!fp) {
            close(tfd);
            unlink(tmp_path.data);
            ecsqm_buf_free(&tmp_path);
            return false;
        }
#endif
    }
    if (!fp) {
        ecsqm_buf_free(&tmp_path);
        return false;
    }

    bool ok = write_and_sync_fp(fp, data, len, fsync_disk);
    if (fclose(fp) != 0) ok = false;
    if (!ok) {
        remove(tmp_path.data);
        ecsqm_buf_free(&tmp_path);
        return false;
    }

#ifdef _WIN32
    if (!MoveFileExA(tmp_path.data, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        remove(tmp_path.data);
        ecsqm_buf_free(&tmp_path);
        return false;
    }
#else
    if (rename(tmp_path.data, path) != 0) {
        unlink(tmp_path.data);
        ecsqm_buf_free(&tmp_path);
        return false;
    }
    if (fsync_disk) fsync_parent_dir_posix(path);
#endif
    ecsqm_buf_free(&tmp_path);
    return true;
}

/* ---------------- Constant-Time Memory Scrubbing & Cryptography ---------------- */

void ecsqm_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
    volatile unsigned char *vp = (volatile unsigned char *)ptr;
    while (len--) {
        *vp++ = 0U;
    }
}

static const uint32_t K256[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    n &= 31U;
    return (x >> n) | (x << ((0U - n) & 31U));
}

typedef struct {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t  buf[64];
    size_t   buflen;
} sha256_ctx_t;

static void sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    ecsqm_secure_zero(w, sizeof(w));
}

static void sha256_init(sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667U; ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U; ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU; ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU; ctx->state[7] = 0x5be0cd19U;
    ctx->bitcount = 0;
    ctx->buflen = 0;
}

static void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (!data || len == 0) return;
    for (size_t i = 0; i < len; ++i) {
        ctx->buf[ctx->buflen++] = data[i];
        ctx->bitcount += 8;
        if (ctx->buflen == 64) {
            sha256_transform(ctx->state, ctx->buf);
            ctx->buflen = 0;
        }
    }
}

static void sha256_final(sha256_ctx_t *ctx, uint8_t out32[32]) {
    ctx->buf[ctx->buflen++] = 0x80U;
    if (ctx->buflen > 56) {
        while (ctx->buflen < 64) ctx->buf[ctx->buflen++] = 0;
        sha256_transform(ctx->state, ctx->buf);
        ctx->buflen = 0;
    }
    while (ctx->buflen < 56) ctx->buf[ctx->buflen++] = 0;
    for (int i = 0; i < 8; ++i) {
        ctx->buf[56 + i] = (uint8_t)(ctx->bitcount >> (56 - i * 8));
    }
    sha256_transform(ctx->state, ctx->buf);
    for (int i = 0; i < 8; ++i) {
        out32[i * 4]     = (uint8_t)(ctx->state[i] >> 24);
        out32[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        out32[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        out32[i * 4 + 3] = (uint8_t)(ctx->state[i]);
    }
    ecsqm_secure_zero(ctx, sizeof(*ctx));
}

void ecsqm_sha256(const void *data, size_t len, uint8_t out32[32]) {
    if (!out32) return;
    if (len > 0 && !data) {
        memset(out32, 0, 32);
        return;
    }
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    if (len > 0) {
        sha256_update(&ctx, (const uint8_t *)data, len);
    }
    sha256_final(&ctx, out32);
}

static void bytes_to_hex(const uint8_t *in, size_t n, char *out) {
    static const char HEX[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) {
        out[i * 2]     = HEX[(in[i] >> 4) & 0x0FU];
        out[i * 2 + 1] = HEX[in[i] & 0x0FU];
    }
    out[n * 2] = '\0';
}

void ecsqm_sha256_hex(const void *data, size_t len, char out_hex65[65]) {
    if (!out_hex65) return;
    if (len > 0 && !data) {
        memset(out_hex65, '0', 64);
        out_hex65[64] = '\0';
        return;
    }
    uint8_t dig[32];
    ecsqm_sha256(data, len, dig);
    bytes_to_hex(dig, 32, out_hex65);
    ecsqm_secure_zero(dig, sizeof(dig));
}

void ecsqm_hmac_sha256_hex(const void *key, size_t key_len, const void *msg, size_t msg_len, char out_hex65[65]) {
    if (!out_hex65) return;
    if ((key_len > 0 && !key) || (msg_len > 0 && !msg)) {
        memset(out_hex65, '0', 64);
        out_hex65[64] = '\0';
        return;
    }
    uint8_t k_block[64];
    memset(k_block, 0, sizeof(k_block));
    if (key_len > 64) {
        ecsqm_sha256(key, key_len, k_block);
    } else if (key_len > 0) {
        memcpy(k_block, key, key_len);
    }

    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) {
        ipad[i] = (uint8_t)(k_block[i] ^ 0x36U);
        opad[i] = (uint8_t)(k_block[i] ^ 0x5cU);
    }

    sha256_ctx_t inner, outer;
    uint8_t inner_dig[32], final_dig[32];
    sha256_init(&inner);
    sha256_update(&inner, ipad, 64);
    if (msg_len > 0) {
        sha256_update(&inner, (const uint8_t *)msg, msg_len);
    }
    sha256_final(&inner, inner_dig);

    sha256_init(&outer);
    sha256_update(&outer, opad, 64);
    sha256_update(&outer, inner_dig, 32);
    sha256_final(&outer, final_dig);

    bytes_to_hex(final_dig, 32, out_hex65);
    ecsqm_secure_zero(k_block, sizeof(k_block));
    ecsqm_secure_zero(ipad, sizeof(ipad));
    ecsqm_secure_zero(opad, sizeof(opad));
    ecsqm_secure_zero(inner_dig, sizeof(inner_dig));
    ecsqm_secure_zero(final_dig, sizeof(final_dig));
}

/* Constant-time NUL-safe comparison: rejects len==0 and never reads past '\0' on short strings */
bool ecsqm_timingsafe_eq(const char *a, const char *b, size_t len) {
    if (!a || !b || len == 0) return false;
    size_t ia = 0, ib = 0;
    volatile unsigned char diff = 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char ca = (unsigned char)a[ia];
        unsigned char cb = (unsigned char)b[ib];
        diff |= (unsigned char)(ca ^ cb);
        diff |= (unsigned char)((ca == 0U) | (cb == 0U));
        ia += (size_t)(ca != 0U);
        ib += (size_t)(cb != 0U);
    }
    return diff == 0U;
}

uint64_t ecsqm_fnv1a64(const void *data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    if (!data || len == 0) return h;
    const uint8_t *p = (const uint8_t *)data;
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}
