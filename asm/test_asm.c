/* SPDX-License-Identifier: MIT
 * Copyright 2026 Kairos Rails Cryptography Contributors
 *
 * Verification and throughput benchmark harness for hand-written SHA-256 assembly kernels:
 *   - ARM64 (aarch64): links asm/kairos_sha256_arm64.S (ARMv8-A FEAT_SHA256)
 *   - x86_64:          links asm/kairos_sha256_x86_64.S (Intel/AMD SHA-NI with runtime CPUID check)
 *
 * Compile on ARM64:
 *   cc -std=c11 -O3 -Wall -Wextra -Werror asm/test_asm.c asm/kairos_sha256_arm64.S -o /tmp/test_asm
 * Compile on x86_64:
 *   cc -std=c11 -O3 -Wall -Wextra -Werror asm/test_asm.c asm/kairos_sha256_x86_64.S -o /tmp/test_asm
 */
#define _POSIX_C_SOURCE 200809L

#include "../c11-hw-sha256/kairos_sha256.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__aarch64__)
extern void kairos_sha256_compress_arm64_asm(uint32_t state[8], const uint8_t block[64]);
#elif defined(__x86_64__)
#include <cpuid.h>
extern void kairos_sha256_compress_x86_64_shani_asm(uint32_t state[8], const uint8_t block[64]);

static int cpu_has_shani(void) {
    unsigned int max_leaf = __get_cpuid_max(0u, NULL);
    if (max_leaf < 7u) {
        return 0;
    }
    unsigned int eax = 0u, ebx = 0u, ecx = 0u, edx = 0u;
    if (!__get_cpuid(1u, &eax, &ebx, &ecx, &edx)) {
        return 0;
    }
    /* Require SSSE3 (ECX bit 9) and SSE4.1 (ECX bit 19) for pshufb/palignr/pblendw. */
    if ((ecx & (1u << 9)) == 0u || (ecx & (1u << 19)) == 0u) {
        return 0;
    }
    if (!__get_cpuid_count(7u, 0u, &eax, &ebx, &ecx, &edx)) {
        return 0;
    }
    /* Intel/AMD SHA-NI is leaf 7, subleaf 0, EBX bit 29. */
    return (ebx & (1u << 29)) != 0u;
}
#endif

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int verify_kats(kairos_sha256_compress_fn compress, const char *label) {
    static const uint8_t want0[32] = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
        0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
    };
    static const uint8_t want1[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    static const uint8_t want2[32] = {
        0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8,
        0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39,
        0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67,
        0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1
    };
    static const char msg2[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";

    uint8_t got[32];
    kairos_sha256_with_fn(compress, (const uint8_t *)"", 0u, got);
    if (memcmp(got, want0, 32u) != 0) {
        fprintf(stderr, "ASM KAT 0 (empty) FAILED on %s\n", label);
        return 0;
    }

    kairos_sha256_with_fn(compress, (const uint8_t *)"abc", 3u, got);
    if (memcmp(got, want1, 32u) != 0) {
        fprintf(stderr, "ASM KAT 1 (\"abc\") FAILED on %s\n", label);
        return 0;
    }

    kairos_sha256_with_fn(compress, (const uint8_t *)msg2, 56u, got);
    if (memcmp(got, want2, 32u) != 0) {
        fprintf(stderr, "ASM KAT 2 (56B 2-block) FAILED on %s\n", label);
        return 0;
    }

    /* Streaming chunked parity */
    static const size_t chunks[] = { 1u, 7u, 13u, 19u, 16u };
    kairos_sha256_ctx ctx;
    kairos_sha256_init(&ctx);
    size_t off = 0u;
    for (size_t i = 0u; i < sizeof(chunks) / sizeof(chunks[0]); ++i) {
        kairos_sha256_update_with_fn(&ctx, compress, (const uint8_t *)msg2 + off, chunks[i]);
        off += chunks[i];
    }
    kairos_sha256_final_with_fn(&ctx, compress, got);
    if (memcmp(got, want2, 32u) != 0) {
        fprintf(stderr, "ASM streaming KAT FAILED on %s\n", label);
        return 0;
    }
    return 1;
}

static int verify_4kib_and_rfc6962_parity(kairos_sha256_compress_fn compress, const char *label) {
    /* 1. 4 KiB differential parity vs portable scalar C11 */
    uint8_t buf[4096];
    for (size_t i = 0u; i < sizeof(buf); ++i) {
        buf[i] = (uint8_t)((i * 37u + 11u) & 0xffu);
    }
    uint8_t d_scalar[32], d_asm[32];
    kairos_sha256_with_fn(kairos_sha256_compress_scalar, buf, sizeof(buf), d_scalar);
    kairos_sha256_with_fn(compress, buf, sizeof(buf), d_asm);
    if (memcmp(d_scalar, d_asm, 32u) != 0) {
        fprintf(stderr, "ASM 4 KiB differential parity FAILED on %s\n", label);
        return 0;
    }

    /* 2. RFC 6962 interior node parity: SHA-256(0x01 || left[32] || right[32]) */
    uint8_t left[32], right[32], raw65[65];
    for (int i = 0; i < 32; ++i) {
        left[i] = (uint8_t)(i * 11u + 5u);
        right[i] = (uint8_t)(i * 17u + 93u);
    }
    raw65[0] = 0x01u;
    memcpy(raw65 + 1u, left, 32u);
    memcpy(raw65 + 33u, right, 32u);

    uint8_t n_scalar[32], n_asm[32];
    kairos_sha256_with_fn(kairos_sha256_compress_scalar, raw65, 65u, n_scalar);
    kairos_sha256_with_fn(compress, raw65, 65u, n_asm);
    if (memcmp(n_scalar, n_asm, 32u) != 0) {
        fprintf(stderr, "ASM RFC 6962 interior node parity FAILED on %s\n", label);
        return 0;
    }

    /* Also check direct 2-block RFC 6962 fast compression using the ASM kernel */
    uint8_t blk0[64], blk1[64];
    blk0[0] = 0x01u;
    memcpy(blk0 + 1u, left, 32u);
    memcpy(blk0 + 33u, right, 31u);
    memset(blk1, 0, sizeof(blk1));
    blk1[0] = right[31];
    blk1[1] = 0x80u;
    blk1[62] = 0x02u;
    blk1[63] = 0x08u;

    uint32_t st[8];
    memcpy(st, KAIROS_SHA256_IV, sizeof(KAIROS_SHA256_IV));
    compress(st, blk0);
    compress(st, blk1);
    uint8_t n_fast[32];
    kairos_sha256_state_to_bytes(st, n_fast);
    if (memcmp(n_scalar, n_fast, 32u) != 0) {
        fprintf(stderr, "ASM RFC 6962 2-block fast-path parity FAILED on %s\n", label);
        return 0;
    }
    return 1;
}

static double bench_compress_1t(kairos_sha256_compress_fn compress, size_t mib, uint32_t *out_tag) {
    const size_t blocks = (mib * 1024u * 1024u) / 64u;
    uint8_t blk[64];
    for (size_t i = 0u; i < 64u; ++i) {
        blk[i] = (uint8_t)(i * 13u + 7u);
    }
    uint32_t st[8];
    memcpy(st, KAIROS_SHA256_IV, sizeof(KAIROS_SHA256_IV));

    double t0 = now_sec();
    for (size_t i = 0u; i < blocks; ++i) {
        blk[0] = (uint8_t)(i & 0xffu);
        compress(st, blk);
    }
    double dt = now_sec() - t0;
    if (dt < 1e-9) dt = 1e-9;
    if (out_tag != NULL) *out_tag = st[0];
    return (double)mib / dt;
}

static volatile uint64_t g_sink = 0u;

int main(void) {
    if (!verify_kats(kairos_sha256_compress_scalar, "scalar-c11")) {
        return 1;
    }

#if defined(__aarch64__)
    const char *arch = "aarch64 (hand-written ARMv8-A FEAT_SHA256 assembly)";
    kairos_sha256_compress_fn asm_fn = kairos_sha256_compress_arm64_asm;
    int hw_active = 1;
#elif defined(__x86_64__)
    volatile kairos_sha256_compress_fn linked_shani = kairos_sha256_compress_x86_64_shani_asm;
    if (linked_shani == NULL) {
        fprintf(stderr, "x86_64 SHA-NI assembly symbol link check failed\n");
        return 1;
    }
    int hw_active = cpu_has_shani();
    const char *arch = hw_active
        ? "x86_64 (hand-written Intel/AMD SHA-NI assembly active)"
        : "x86_64 (SHA-NI assembly linked; CPU lacks SHA-NI, scalar fallback verified)";
    kairos_sha256_compress_fn asm_fn = hw_active
        ? kairos_sha256_compress_x86_64_shani_asm
        : kairos_sha256_compress_scalar;
#else
    const char *arch = "generic (scalar fallback)";
    kairos_sha256_compress_fn asm_fn = kairos_sha256_compress_scalar;
    int hw_active = 0;
#endif

    if (!verify_kats(asm_fn, arch)) {
        return 1;
    }
    if (!verify_4kib_and_rfc6962_parity(asm_fn, arch)) {
        return 1;
    }

    uint32_t scalar_tag = 0u, asm_tag = 0u;
    double scalar_mbs = bench_compress_1t(kairos_sha256_compress_scalar, 32u, &scalar_tag);
    double asm_mbs = bench_compress_1t(asm_fn, hw_active ? 64u : 32u, &asm_tag);

    /* For equal block counts verify tag parity too when hw_active */
    uint32_t asm_tag_32 = 0u;
    (void)bench_compress_1t(asm_fn, 32u, &asm_tag_32);
    if (asm_tag_32 != scalar_tag) {
        fprintf(stderr, "ASM vs scalar benchmark stream tag mismatch: asm=%08x scalar=%08x\n",
                asm_tag_32, scalar_tag);
        return 1;
    }

    g_sink = (uint64_t)scalar_tag ^ (uint64_t)asm_tag ^ (uint64_t)asm_tag_32;

    printf(
        "{"
        "\"arch\":\"%s\","
        "\"asm_hw_executed\":%s,"
        "\"asm_symbol_linked\":true,"
        "\"kats_3_of_3_ok\":true,"
        "\"parity_4kib_ok\":true,"
        "\"rfc6962_node_parity_ok\":true,"
        "\"stream_tag_32m\":\"%08x\","
        "\"scalar_1t_mbs\":%.1f,"
        "\"asm_1t_mbs\":%.1f,"
        "\"asm_1t_gibs\":%.3f,"
        "\"speedup_vs_scalar_x\":%.2f"
        "}\n",
        arch,
        hw_active ? "true" : "false",
        asm_tag_32,
        scalar_mbs,
        asm_mbs,
        asm_mbs / 1024.0,
        asm_mbs / scalar_mbs
    );
    return 0;
}
