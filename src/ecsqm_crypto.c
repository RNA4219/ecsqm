/*
 * SPDX-License-Identifier: LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 R_N_A (Original developer: RNA4219)
 *
 * FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, FNV-1a 64-bit, Dynamic Buffer, and Crash-Durable File I/O.
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "ecsqm.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <io.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

/* ---------------- Dynamic Buffer & Safe File I/O ---------------- */

void ecsqm_buf_init(ecsqm_buf_t *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

void ecsqm_buf_free(ecsqm_buf_t *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

void ecsqm_buf_clear(ecsqm_buf_t *b) {
    if (b->data) {
        b->data[0] = '\0';
    }
    b->len = 0;
}

bool ecsqm_buf_reserve(ecsqm_buf_t *b, size_t extra) {
    if (extra > SIZE_MAX - b->len - 1) return false;
    size_t need = b->len + extra + 1;
    if (need <= b->cap) {
        return true;
    }
    size_t new_cap = b->cap ? b->cap * 2 : 256;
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
    if (!ecsqm_buf_reserve(b, n)) {
        return false;
    }
    if (n > 0 && s) {
        memcpy(b->data + b->len, s, n);
    }
    b->len += n;
    b->data[b->len] = '\0';
    return true;
}

bool ecsqm_buf_puts(ecsqm_buf_t *b, const char *s) {
    return s ? ecsqm_buf_append(b, s, strlen(s)) : true;
}

bool ecsqm_buf_printf(ecsqm_buf_t *b, const char *fmt, ...) {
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
    vsnprintf(b->data + b->len, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    b->len += (size_t)n;
    return true;
}

bool ecsqm_buf_append_json_str(ecsqm_buf_t *b, const char *s) {
    if (!ecsqm_buf_append(b, "\"", 1)) {
        return false;
    }
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
            unsigned char c = *p;
            switch (c) {
                case '"':  if (!ecsqm_buf_append(b, "\\\"", 2)) return false; break;
                case '\\': if (!ecsqm_buf_append(b, "\\\\", 2)) return false; break;
                case '\b': if (!ecsqm_buf_append(b, "\\b", 2))  return false; break;
                case '\f': if (!ecsqm_buf_append(b, "\\f", 2))  return false; break;
                case '\n': if (!ecsqm_buf_append(b, "\\n", 2))  return false; break;
                case '\r': if (!ecsqm_buf_append(b, "\\r", 2))  return false; break;
                case '\t': if (!ecsqm_buf_append(b, "\\t", 2))  return false; break;
                default:
                    if (c < 0x20) {
                        if (!ecsqm_buf_printf(b, "\\u%04x", (unsigned int)c)) return false;
                    } else {
                        char ch = (char)c;
                        if (!ecsqm_buf_append(b, &ch, 1)) return false;
                    }
                    break;
            }
        }
    }
    return ecsqm_buf_append(b, "\"", 1);
}

char *ecsqm_read_file_utf8(const char *path, size_t *out_len) {
    if (out_len) *out_len = 0;
    if (!path || !*path) return NULL;
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    long sz = ftell(fp);
    if (sz < 0) {
        fclose(fp);
        return NULL;
    }
    rewind(fp);
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    size_t rd = sz > 0 ? fread(buf, 1, (size_t)sz, fp) : 0;
    fclose(fp);
    buf[rd] = '\0';
    if (out_len) *out_len = rd;
    return buf;
}

static bool write_and_sync_fp(FILE *fp, const char *data, size_t len, bool fsync_disk) {
    if (len > 0 && fwrite(data, 1, len, fp) != len) {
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

bool ecsqm_write_file_atomic_or_append(const char *path, const char *data, size_t len, bool append, bool fsync_disk) {
    if (!path || !*path) return false;
    if (append) {
        FILE *fp = fopen(path, "ab");
        if (!fp) return false;
        bool ok = write_and_sync_fp(fp, data, len, fsync_disk);
        if (fclose(fp) != 0) ok = false;
        return ok;
    }

    /* True atomic replacement via sibling temp file + fsync + atomic rename */
    ecsqm_buf_t tmp_path;
    ecsqm_buf_init(&tmp_path);
#ifdef _WIN32
    unsigned long pid = (unsigned long)GetCurrentProcessId();
#else
    unsigned long pid = (unsigned long)getpid();
#endif
    if (!ecsqm_buf_printf(&tmp_path, "%s.tmp.%lu", path, pid)) {
        ecsqm_buf_free(&tmp_path);
        return false;
    }

    FILE *fp = fopen(tmp_path.data, "wb");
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
        remove(tmp_path.data);
        ecsqm_buf_free(&tmp_path);
        return false;
    }
#endif
    ecsqm_buf_free(&tmp_path);
    return true;
}

/* ---------------- FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256 ---------------- */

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
    return (x >> n) | (x << (32U - n));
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
}

void ecsqm_sha256(const void *data, size_t len, uint8_t out32[32]) {
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    if (len > 0 && data) {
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
    uint8_t dig[32];
    ecsqm_sha256(data, len, dig);
    bytes_to_hex(dig, 32, out_hex65);
}

void ecsqm_hmac_sha256_hex(const void *key, size_t key_len, const void *msg, size_t msg_len, char out_hex65[65]) {
    uint8_t k_block[64];
    memset(k_block, 0, sizeof(k_block));
    if (key_len > 64) {
        ecsqm_sha256(key, key_len, k_block);
    } else if (key_len > 0 && key) {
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
    if (msg_len > 0 && msg) {
        sha256_update(&inner, (const uint8_t *)msg, msg_len);
    }
    sha256_final(&inner, inner_dig);

    sha256_init(&outer);
    sha256_update(&outer, opad, 64);
    sha256_update(&outer, inner_dig, 32);
    sha256_final(&outer, final_dig);

    bytes_to_hex(final_dig, 32, out_hex65);
}

bool ecsqm_timingsafe_eq(const char *a, const char *b, size_t len) {
    if (!a || !b) return false;
    volatile unsigned char diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= (unsigned char)a[i] ^ (unsigned char)b[i];
    }
    return diff == 0;
}

uint64_t ecsqm_fnv1a64(const void *data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    const uint8_t *p = (const uint8_t *)data;
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}
