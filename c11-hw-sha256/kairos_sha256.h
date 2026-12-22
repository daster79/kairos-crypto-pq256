/* SPDX-License-Identifier: MIT
 * Copyright 2026 Kairos Rails Cryptography Contributors
 *
 * Kairos Hardware-Accelerated FIPS 180-4 SHA-256 Core (ISO C11 / C++20 compatible)
 * Zero external dependencies.
 *
 * Compile-time switches:
 *   -DKAIROS_DISABLE_HW   : force portable ISO C11 scalar compression (disables ARMv8-A FEAT_SHA256)
 *   -march=armv8-a+sha2   : enable ARMv8-A Cryptography Extensions (FEAT_SHA256) on Linux arm64
 */
#ifndef KAIROS_SHA256_H
#define KAIROS_SHA256_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if !defined(KAIROS_DISABLE_HW) && defined(__aarch64__) && (defined(__ARM_FEATURE_CRYPTO) || defined(__ARM_FEATURE_SHA2))
#include <arm_neon.h>
#define KAIROS_HAS_ARMV8_SHA256 1
#else
#define KAIROS_HAS_ARMV8_SHA256 0
#endif

#if defined(__aarch64__)
#if KAIROS_HAS_ARMV8_SHA256
#define KAIROS_SHA256_ARCH "arm64 (ARMv8-A FEAT_SHA256 hardware active)"
#else
#define KAIROS_SHA256_ARCH "arm64 (portable scalar C11 fallback)"
#endif
#elif defined(__x86_64__)
#define KAIROS_SHA256_ARCH "x86_64 (portable scalar C11 fallback)"
#elif defined(__riscv) && (__riscv_xlen == 64)
#define KAIROS_SHA256_ARCH "riscv64 (portable scalar C11 fallback)"
#else
#define KAIROS_SHA256_ARCH "generic-c11 (portable scalar fallback)"
#endif

#ifdef __cplusplus
extern "C" {
#endif

static const uint32_t KAIROS_SHA256_IV[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};

static const uint32_t KAIROS_SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

typedef void (*kairos_sha256_compress_fn)(uint32_t st[8], const uint8_t blk[64]);

static inline uint32_t kairos_rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static inline void kairos_store_be32(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)((v >> 24) & 0xffu);
    out[1] = (uint8_t)((v >> 16) & 0xffu);
    out[2] = (uint8_t)((v >> 8) & 0xffu);
    out[3] = (uint8_t)(v & 0xffu);
}

static inline void kairos_sha256_state_to_bytes(const uint32_t st[8], uint8_t out[32]) {
    for (int i = 0; i < 8; ++i) {
        kairos_store_be32(out + (size_t)i * 4u, st[i]);
    }
}

/* Volatile byte zeroization barrier so optimizing compilers cannot elide state/buffer cleanup. */
static inline void kairos_secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0u;
    }
}

/* Portable ISO C11 FIPS 180-4 SHA-256 block compression function. */
static inline void kairos_sha256_compress_scalar(uint32_t st[8], const uint8_t blk[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)blk[i * 4] << 24) |
               ((uint32_t)blk[i * 4 + 1] << 16) |
               ((uint32_t)blk[i * 4 + 2] << 8) |
               ((uint32_t)blk[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = kairos_rotr32(w[i - 15], 7) ^ kairos_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = kairos_rotr32(w[i - 2], 17) ^ kairos_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
    uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = kairos_rotr32(e, 6) ^ kairos_rotr32(e, 11) ^ kairos_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + KAIROS_SHA256_K[i] + w[i];
        uint32_t S0 = kairos_rotr32(a, 2) ^ kairos_rotr32(a, 13) ^ kairos_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

#if KAIROS_HAS_ARMV8_SHA256
static inline void kairos_sha256_round4_sched(
    uint32x4_t *abcd, uint32x4_t *efgh,
    uint32x4_t *m0, uint32x4_t m1, uint32x4_t m2, uint32x4_t m3,
    const uint32_t *k) {
    uint32x4_t tmp = vaddq_u32(*m0, vld1q_u32(k));
    *m0 = vsha256su1q_u32(vsha256su0q_u32(*m0, m1), m2, m3);
    uint32x4_t abcd_cur = *abcd;
    *abcd = vsha256hq_u32(abcd_cur, *efgh, tmp);
    *efgh = vsha256h2q_u32(*efgh, abcd_cur, tmp);
}

static inline void kairos_sha256_round4_final(
    uint32x4_t *abcd, uint32x4_t *efgh, uint32x4_t m, const uint32_t *k) {
    uint32x4_t tmp = vaddq_u32(m, vld1q_u32(k));
    uint32x4_t abcd_cur = *abcd;
    *abcd = vsha256hq_u32(abcd_cur, *efgh, tmp);
    *efgh = vsha256h2q_u32(*efgh, abcd_cur, tmp);
}

/* ARMv8-A Cryptography Extensions (FEAT_SHA256) block compression (4 rounds per step). */
static inline void kairos_sha256_compress_hw(uint32_t st[8], const uint8_t blk[64]) {
    uint32x4_t abcd_init = vld1q_u32(&st[0]);
    uint32x4_t efgh_init = vld1q_u32(&st[4]);
    uint32x4_t abcd = abcd_init;
    uint32x4_t efgh = efgh_init;

#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
    uint32x4_t msg0 = vreinterpretq_u32_u8(vld1q_u8(blk + 0));
    uint32x4_t msg1 = vreinterpretq_u32_u8(vld1q_u8(blk + 16));
    uint32x4_t msg2 = vreinterpretq_u32_u8(vld1q_u8(blk + 32));
    uint32x4_t msg3 = vreinterpretq_u32_u8(vld1q_u8(blk + 48));
#else
    uint32x4_t msg0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blk + 0)));
    uint32x4_t msg1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blk + 16)));
    uint32x4_t msg2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blk + 32)));
    uint32x4_t msg3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blk + 48)));
#endif

    /* Rounds 0..47: pipelined 4-round compression + hardware message schedule update. */
    kairos_sha256_round4_sched(&abcd, &efgh, &msg0, msg1, msg2, msg3, &KAIROS_SHA256_K[0]);
    kairos_sha256_round4_sched(&abcd, &efgh, &msg1, msg2, msg3, msg0, &KAIROS_SHA256_K[4]);
    kairos_sha256_round4_sched(&abcd, &efgh, &msg2, msg3, msg0, msg1, &KAIROS_SHA256_K[8]);
    kairos_sha256_round4_sched(&abcd, &efgh, &msg3, msg0, msg1, msg2, &KAIROS_SHA256_K[12]);

    kairos_sha256_round4_sched(&abcd, &efgh, &msg0, msg1, msg2, msg3, &KAIROS_SHA256_K[16]);
    kairos_sha256_round4_sched(&abcd, &efgh, &msg1, msg2, msg3, msg0, &KAIROS_SHA256_K[20]);
    kairos_sha256_round4_sched(&abcd, &efgh, &msg2, msg3, msg0, msg1, &KAIROS_SHA256_K[24]);
    kairos_sha256_round4_sched(&abcd, &efgh, &msg3, msg0, msg1, msg2, &KAIROS_SHA256_K[28]);

    kairos_sha256_round4_sched(&abcd, &efgh, &msg0, msg1, msg2, msg3, &KAIROS_SHA256_K[32]);
    kairos_sha256_round4_sched(&abcd, &efgh, &msg1, msg2, msg3, msg0, &KAIROS_SHA256_K[36]);
    kairos_sha256_round4_sched(&abcd, &efgh, &msg2, msg3, msg0, msg1, &KAIROS_SHA256_K[40]);
    kairos_sha256_round4_sched(&abcd, &efgh, &msg3, msg0, msg1, msg2, &KAIROS_SHA256_K[44]);

    /* Rounds 48..63: final schedule words already resident in msg0..msg3. */
    kairos_sha256_round4_final(&abcd, &efgh, msg0, &KAIROS_SHA256_K[48]);
    kairos_sha256_round4_final(&abcd, &efgh, msg1, &KAIROS_SHA256_K[52]);
    kairos_sha256_round4_final(&abcd, &efgh, msg2, &KAIROS_SHA256_K[56]);
    kairos_sha256_round4_final(&abcd, &efgh, msg3, &KAIROS_SHA256_K[60]);

    vst1q_u32(&st[0], vaddq_u32(abcd, abcd_init));
    vst1q_u32(&st[4], vaddq_u32(efgh, efgh_init));
}
#endif

static inline void kairos_sha256_compress(uint32_t st[8], const uint8_t blk[64]) {
#if KAIROS_HAS_ARMV8_SHA256
    kairos_sha256_compress_hw(st, blk);
#else
    kairos_sha256_compress_scalar(st, blk);
#endif
}

typedef struct {
    uint32_t state[8];
    uint64_t total_len;
    size_t buf_len;
    uint8_t buf[64];
} kairos_sha256_ctx;

static inline void kairos_sha256_init(kairos_sha256_ctx *ctx) {
    memcpy(ctx->state, KAIROS_SHA256_IV, sizeof(KAIROS_SHA256_IV));
    ctx->total_len = 0u;
    ctx->buf_len = 0u;
}

static inline void kairos_sha256_update_with_fn(
    kairos_sha256_ctx *ctx, kairos_sha256_compress_fn compress,
    const uint8_t *data, size_t len) {
    if (len == 0u) {
        return;
    }
    ctx->total_len += (uint64_t)len;

    if (ctx->buf_len > 0u) {
        size_t take = 64u - ctx->buf_len;
        if (take > len) {
            take = len;
        }
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        data += take;
        len -= take;
        if (ctx->buf_len == 64u) {
            compress(ctx->state, ctx->buf);
            ctx->buf_len = 0u;
        }
    }

    while (len >= 64u) {
        compress(ctx->state, data);
        data += 64u;
        len -= 64u;
    }

    if (len > 0u) {
        memcpy(ctx->buf, data, len);
        ctx->buf_len = len;
    }
}

static inline void kairos_sha256_final_with_fn(
    kairos_sha256_ctx *ctx, kairos_sha256_compress_fn compress, uint8_t out[32]) {
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    if (ctx->buf_len > 0u) {
        memcpy(tail, ctx->buf, ctx->buf_len);
    }
    tail[ctx->buf_len] = 0x80u;
    size_t padded = (ctx->buf_len < 56u) ? 64u : 128u;
    uint64_t bit_len = ctx->total_len * 8u;
    for (int i = 0; i < 8; ++i) {
        tail[padded - 1u - (size_t)i] = (uint8_t)((bit_len >> (i * 8)) & 0xffu);
    }
    compress(ctx->state, tail);
    if (padded == 128u) {
        compress(ctx->state, tail + 64u);
    }
    kairos_sha256_state_to_bytes(ctx->state, out);
    kairos_secure_zero(tail, sizeof(tail));
    kairos_secure_zero(ctx, sizeof(*ctx));
}

static inline void kairos_sha256_update(kairos_sha256_ctx *ctx, const uint8_t *data, size_t len) {
    kairos_sha256_update_with_fn(ctx, kairos_sha256_compress, data, len);
}

static inline void kairos_sha256_final(kairos_sha256_ctx *ctx, uint8_t out[32]) {
    kairos_sha256_final_with_fn(ctx, kairos_sha256_compress, out);
}

static inline void kairos_sha256_with_fn(
    kairos_sha256_compress_fn compress, const uint8_t *msg, size_t len, uint8_t out[32]) {
    uint32_t st[8];
    memcpy(st, KAIROS_SHA256_IV, sizeof(KAIROS_SHA256_IV));

    size_t offset = 0u;
    while (len - offset >= 64u) {
        compress(st, msg + offset);
        offset += 64u;
    }

    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    size_t rem = len - offset;
    if (rem > 0u) {
        memcpy(tail, msg + offset, rem);
    }
    tail[rem] = 0x80u;
    size_t padded = (rem < 56u) ? 64u : 128u;
    uint64_t bit_len = (uint64_t)len * 8u;
    for (int i = 0; i < 8; ++i) {
        tail[padded - 1u - (size_t)i] = (uint8_t)((bit_len >> (i * 8)) & 0xffu);
    }
    compress(st, tail);
    if (padded == 128u) {
        compress(st, tail + 64u);
    }
    kairos_sha256_state_to_bytes(st, out);
    kairos_secure_zero(tail, sizeof(tail));
    kairos_secure_zero(st, sizeof(st));
}

static inline void kairos_sha256(const uint8_t *msg, size_t len, uint8_t out[32]) {
    kairos_sha256_with_fn(kairos_sha256_compress, msg, len, out);
}

/* RFC 6962 §2.1 domain-separated leaf hash: SHA-256(0x00 || payload). */
static inline void kairos_sha256_merkle_leaf(const uint8_t *payload, size_t len, uint8_t out[32]) {
    if (len <= 118u) {
        /* Fast zero-overhead stack path for leaves fitting in 1 or 2 padded SHA-256 blocks. */
        uint8_t buf[128];
        memset(buf, 0, sizeof(buf));
        buf[0] = 0x00u;
        if (len > 0u) {
            memcpy(buf + 1u, payload, len);
        }
        size_t total = 1u + len;
        buf[total] = 0x80u;
        size_t padded = (total < 56u) ? 64u : 128u;
        uint64_t bit_len = (uint64_t)total * 8u;
        buf[padded - 2u] = (uint8_t)((bit_len >> 8) & 0xffu);
        buf[padded - 1u] = (uint8_t)(bit_len & 0xffu);

        uint32_t st[8];
        memcpy(st, KAIROS_SHA256_IV, sizeof(KAIROS_SHA256_IV));
        kairos_sha256_compress(st, buf);
        if (padded == 128u) {
            kairos_sha256_compress(st, buf + 64u);
        }
        kairos_sha256_state_to_bytes(st, out);
        return;
    }

    kairos_sha256_ctx ctx;
    kairos_sha256_init(&ctx);
    uint8_t tag = 0x00u;
    kairos_sha256_update(&ctx, &tag, 1u);
    kairos_sha256_update(&ctx, payload, len);
    kairos_sha256_final(&ctx, out);
}

/* RFC 6962 §2.1 domain-separated interior node hash: SHA-256(0x01 || left[32] || right[32]).
 * Fixed 65-byte input (520 bits = 0x0208) always maps to exactly 2 SHA-256 blocks. */
static inline void kairos_sha256_merkle_node(
    const uint8_t left[32], const uint8_t right[32], uint8_t out[32]) {
    uint8_t blk0[64];
    uint8_t blk1[64];

    blk0[0] = 0x01u;
    memcpy(blk0 + 1u, left, 32u);
    memcpy(blk0 + 33u, right, 31u);

    memset(blk1, 0, sizeof(blk1));
    blk1[0] = right[31];
    blk1[1] = 0x80u;
    blk1[62] = 0x02u; /* 65 bytes * 8 = 520 bits = 0x0208 */
    blk1[63] = 0x08u;

    uint32_t st[8];
    memcpy(st, KAIROS_SHA256_IV, sizeof(KAIROS_SHA256_IV));
    kairos_sha256_compress(st, blk0);
    kairos_sha256_compress(st, blk1);
    kairos_sha256_state_to_bytes(st, out);
}

#ifdef __cplusplus
}
#endif

#endif /* KAIROS_SHA256_H */
