/* SPDX-License-Identifier: MIT
 * Copyright 2026 Kairos Rails Cryptography Contributors
 *
 * Kairos Hardware-Accelerated SHA-256 Verification & Multi-Core Benchmark (ISO C11)
 * Zero external dependencies.
 *
 * Verifies:
 *   1. NIST FIPS 180-4 Known-Answer Tests (empty "", 1-block "abc", 2-block 56-byte vector)
 *      on BOTH portable scalar C11 AND ARMv8-A Cryptography Extensions (FEAT_SHA256, when enabled).
 *   2. Streaming chunked vs one-shot parity, finalization context zeroization, and 4 KiB
 *      scalar-vs-hardware differential parity.
 *   3. RFC 6962 HashLeaf (0x00 || leaf) & HashNode (0x01 || L || R) fast-path byte parity.
 *   4. Multi-core POSIX pthread start-barrier throughput sweep (1T scalar, 1T/4T/8T active)
 *      plus RFC 6962 65-byte Merkle interior node throughput (M nodes/sec).
 *
 * Compile & run (macOS Apple Silicon enables FEAT_SHA256 by default; on Linux arm64 add -march=armv8-a+sha2):
 *   cc -std=c11 -O3 -Wall -Wextra -Werror -pthread kairos_sha256_bench.c -o kairos_sha256_bench && ./kairos_sha256_bench
 * Portable scalar verification:
 *   cc -std=c11 -O3 -Wall -Wextra -Werror -pthread -DKAIROS_DISABLE_HW kairos_sha256_bench.c -o kairos_sha256_bench_scalar && ./kairos_sha256_bench_scalar
 */
#define _POSIX_C_SOURCE 200809L

#include "kairos_sha256.h"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int verify_sha256_kats(kairos_sha256_compress_fn compress, const char *label) {
    /* KAT 0 (empty string / RFC 6962 empty tree root): SHA-256("")
     * = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 */
    static const uint8_t want0[32] = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
        0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
    };
    uint8_t got0[32];
    kairos_sha256_with_fn(compress, (const uint8_t *)"", 0u, got0);
    if (memcmp(got0, want0, 32u) != 0) {
        fprintf(stderr, "SHA-256 KAT 0 (empty) FAILED on %s\n", label);
        return 0;
    }

    /* KAT 1 (1-block): SHA-256("abc")
     * = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad */
    static const uint8_t want1[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    uint8_t got1[32];
    kairos_sha256_with_fn(compress, (const uint8_t *)"abc", 3u, got1);
    if (memcmp(got1, want1, 32u) != 0) {
        fprintf(stderr, "SHA-256 KAT 1 (\"abc\") FAILED on %s\n", label);
        return 0;
    }

    /* KAT 2 (2-block, 56 bytes): SHA-256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")
     * = 248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1 */
    static const uint8_t want2[32] = {
        0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8,
        0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39,
        0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67,
        0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1
    };
    static const char msg2[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    uint8_t got2[32];
    kairos_sha256_with_fn(compress, (const uint8_t *)msg2, 56u, got2);
    if (memcmp(got2, want2, 32u) != 0) {
        fprintf(stderr, "SHA-256 KAT 2 (56B 2-block) FAILED on %s\n", label);
        return 0;
    }

    /* Streaming chunked parity check across non-aligned chunk sizes. */
    static const size_t chunks[] = { 1u, 7u, 13u, 19u, 16u };
    kairos_sha256_ctx ctx;
    kairos_sha256_init(&ctx);
    size_t off = 0u;
    for (size_t i = 0; i < sizeof(chunks) / sizeof(chunks[0]); ++i) {
        kairos_sha256_update_with_fn(&ctx, compress, (const uint8_t *)msg2 + off, chunks[i]);
        off += chunks[i];
    }
    uint8_t got_stream[32];
    kairos_sha256_final_with_fn(&ctx, compress, got_stream);
    if (memcmp(got_stream, want2, 32u) != 0) {
        fprintf(stderr, "SHA-256 streaming parity FAILED on %s\n", label);
        return 0;
    }
    /* Verify finalization zeroized ctx state and partial-block buffer. */
    for (int i = 0; i < 8; ++i) {
        if (ctx.state[i] != 0u) {
            fprintf(stderr, "SHA-256 ctx.state[%d] was not zeroized on %s\n", i, label);
            return 0;
        }
    }
    if (ctx.total_len != 0u || ctx.buf_len != 0u) {
        fprintf(stderr, "SHA-256 ctx length metadata was not zeroized on %s\n", label);
        return 0;
    }
    for (size_t i = 0u; i < sizeof(ctx.buf); ++i) {
        if (ctx.buf[i] != 0u) {
            fprintf(stderr, "SHA-256 ctx.buf[%zu] was not zeroized on %s\n", i, label);
            return 0;
        }
    }
    return 1;
}

static int verify_merkle_fastpath_parity(void) {
    /* Verify RFC 6962 HashLeaf fast path across boundary sizes 0..256. */
    uint8_t buf[257];
    for (size_t len = 0u; len <= 256u; ++len) {
        buf[0] = 0x00u;
        for (size_t i = 0u; i < len; ++i) {
            buf[1u + i] = (uint8_t)((i * 29u + len * 7u + 3u) & 0xffu);
        }
        uint8_t expected[32], got[32];
        kairos_sha256_with_fn(kairos_sha256_compress_scalar, buf, 1u + len, expected);
        kairos_sha256_merkle_leaf(buf + 1u, len, got);
        if (memcmp(expected, got, 32u) != 0) {
            fprintf(stderr, "RFC 6962 HashLeaf fast-path parity FAILED at len=%zu\n", len);
            return 0;
        }
    }

    /* Verify RFC 6962 HashNode fast 2-block path vs general scalar SHA-256(0x01 || L || R). */
    uint8_t left[32], right[32], raw[65];
    for (int i = 0; i < 32; ++i) {
        left[i] = (uint8_t)(i * 11u + 5u);
        right[i] = (uint8_t)(i * 17u + 93u);
    }
    raw[0] = 0x01u;
    memcpy(raw + 1u, left, 32u);
    memcpy(raw + 33u, right, 32u);

    uint8_t expected_node[32], got_node[32];
    kairos_sha256_with_fn(kairos_sha256_compress_scalar, raw, 65u, expected_node);
    kairos_sha256_merkle_node(left, right, got_node);
    if (memcmp(expected_node, got_node, 32u) != 0) {
        fprintf(stderr, "RFC 6962 HashNode fast-path parity FAILED\n");
        return 0;
    }
    return 1;
}

/* Portable POSIX start barrier (works identically on macOS and Linux). */
typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t ready_cv;
    pthread_cond_t go_cv;
    int ready;
    int target;
    int go;
} start_barrier_t;

static void barrier_init(start_barrier_t *b, int target) {
    pthread_mutex_init(&b->mu, NULL);
    pthread_cond_init(&b->ready_cv, NULL);
    pthread_cond_init(&b->go_cv, NULL);
    b->ready = 0;
    b->target = target;
    b->go = 0;
}

static void barrier_worker_wait(start_barrier_t *b) {
    pthread_mutex_lock(&b->mu);
    b->ready++;
    if (b->ready >= b->target) {
        pthread_cond_signal(&b->ready_cv);
    }
    while (!b->go) {
        pthread_cond_wait(&b->go_cv, &b->mu);
    }
    pthread_mutex_unlock(&b->mu);
}

static double barrier_release_and_start_clock(start_barrier_t *b) {
    pthread_mutex_lock(&b->mu);
    while (b->ready < b->target) {
        pthread_cond_wait(&b->ready_cv, &b->mu);
    }
    double t0 = now_sec();
    b->go = 1;
    pthread_cond_broadcast(&b->go_cv);
    pthread_mutex_unlock(&b->mu);
    return t0;
}

static void barrier_destroy(start_barrier_t *b) {
    pthread_mutex_destroy(&b->mu);
    pthread_cond_destroy(&b->ready_cv);
    pthread_cond_destroy(&b->go_cv);
}

typedef struct {
    start_barrier_t *barrier;
    kairos_sha256_compress_fn compress;
    size_t blocks;
    int tid;
    uint32_t tag;
    char pad[64];
} sha_worker_arg_t;

static void *sha256_worker(void *arg_ptr) {
    sha_worker_arg_t *arg = (sha_worker_arg_t *)arg_ptr;
    uint8_t blk[64];
    for (size_t i = 0u; i < 64u; ++i) {
        blk[i] = (uint8_t)(i * 13u + 7u);
    }
    blk[1] ^= (uint8_t)arg->tid;

    uint32_t st[8];
    memcpy(st, KAIROS_SHA256_IV, sizeof(KAIROS_SHA256_IV));

    if (arg->barrier != NULL) {
        barrier_worker_wait(arg->barrier);
    }
    for (size_t i = 0u; i < arg->blocks; ++i) {
        blk[0] = (uint8_t)(i & 0xffu);
        arg->compress(st, blk);
    }
    arg->tag = st[0];
    return NULL;
}

static double bench_sha256_mt(
    kairos_sha256_compress_fn compress, int num_threads, size_t mib_per_thread, uint32_t *out_tag0) {
    const size_t bytes_per_thread = mib_per_thread * 1024u * 1024u;
    const size_t blocks = bytes_per_thread / 64u;

    if (num_threads <= 1) {
        sha_worker_arg_t arg;
        memset(&arg, 0, sizeof(arg));
        arg.compress = compress;
        arg.blocks = blocks;
        arg.tid = 0;
        double t0 = now_sec();
        sha256_worker(&arg);
        double dt = now_sec() - t0;
        if (dt < 1e-9) dt = 1e-9;
        if (out_tag0 != NULL) *out_tag0 = arg.tag;
        return (double)mib_per_thread / dt;
    }

    pthread_t threads[16];
    sha_worker_arg_t args[16];
    if (num_threads > 16) num_threads = 16;

    start_barrier_t barrier;
    barrier_init(&barrier, num_threads);
    for (int t = 0; t < num_threads; ++t) {
        memset(&args[t], 0, sizeof(args[t]));
        args[t].barrier = &barrier;
        args[t].compress = compress;
        args[t].blocks = blocks;
        args[t].tid = t;
        if (pthread_create(&threads[t], NULL, sha256_worker, &args[t]) != 0) {
            fprintf(stderr, "pthread_create failed\n");
            exit(1);
        }
    }

    double t0 = barrier_release_and_start_clock(&barrier);
    for (int t = 0; t < num_threads; ++t) {
        pthread_join(threads[t], NULL);
    }
    double dt = now_sec() - t0;
    if (dt < 1e-9) dt = 1e-9;
    barrier_destroy(&barrier);

    if (out_tag0 != NULL) *out_tag0 = args[0].tag;
    return ((double)num_threads * (double)mib_per_thread) / dt;
}

typedef struct {
    start_barrier_t *barrier;
    size_t nodes;
    int tid;
    uint8_t tag;
    char pad[64];
} merkle_worker_arg_t;

static void *merkle_node_worker(void *arg_ptr) {
    merkle_worker_arg_t *arg = (merkle_worker_arg_t *)arg_ptr;
    uint8_t left[32], right[32], out[32] = {0};
    for (int i = 0; i < 32; ++i) {
        left[i] = (uint8_t)(i + arg->tid * 7);
        right[i] = (uint8_t)(255 - i - arg->tid * 3);
    }

    if (arg->barrier != NULL) {
        barrier_worker_wait(arg->barrier);
    }
    for (size_t i = 0u; i < arg->nodes; ++i) {
        kairos_sha256_merkle_node(left, right, out);
        left[0] = out[0];
        right[31] = out[31];
    }
    arg->tag = out[0];
    return NULL;
}

static double bench_merkle_nodes_mt(int num_threads, size_t nodes_per_thread, uint8_t *out_tag) {
    if (num_threads <= 1) {
        merkle_worker_arg_t arg;
        memset(&arg, 0, sizeof(arg));
        arg.nodes = nodes_per_thread;
        double t0 = now_sec();
        merkle_node_worker(&arg);
        double dt = now_sec() - t0;
        if (dt < 1e-9) dt = 1e-9;
        if (out_tag != NULL) *out_tag = arg.tag;
        return ((double)nodes_per_thread / 1e6) / dt; /* Million nodes/sec */
    }

    pthread_t threads[16];
    merkle_worker_arg_t args[16];
    if (num_threads > 16) num_threads = 16;

    start_barrier_t barrier;
    barrier_init(&barrier, num_threads);
    for (int t = 0; t < num_threads; ++t) {
        memset(&args[t], 0, sizeof(args[t]));
        args[t].barrier = &barrier;
        args[t].nodes = nodes_per_thread;
        args[t].tid = t;
        if (pthread_create(&threads[t], NULL, merkle_node_worker, &args[t]) != 0) {
            fprintf(stderr, "pthread_create failed\n");
            exit(1);
        }
    }
    double t0 = barrier_release_and_start_clock(&barrier);
    for (int t = 0; t < num_threads; ++t) {
        pthread_join(threads[t], NULL);
    }
    double dt = now_sec() - t0;
    if (dt < 1e-9) dt = 1e-9;
    barrier_destroy(&barrier);

    if (out_tag != NULL) *out_tag = args[0].tag;
    return (((double)num_threads * (double)nodes_per_thread) / 1e6) / dt;
}

static volatile uint64_t g_sink = 0u;

int main(void) {
    /* 1. Verify FIPS 180-4 KATs on portable scalar C11 core. */
    if (!verify_sha256_kats(kairos_sha256_compress_scalar, "scalar-c11")) {
        return 1;
    }

    int hw_parity_ok = 0;
    kairos_sha256_compress_fn active_compress = kairos_sha256_compress_scalar;

#if KAIROS_HAS_ARMV8_SHA256
    if (!verify_sha256_kats(kairos_sha256_compress_hw, "armv8-crypto")) {
        return 1;
    }
    /* Differential 4 KiB multi-block parity between scalar C11 and ARMv8-A FEAT_SHA256 HW. */
    uint8_t parity_buf[4096];
    for (size_t i = 0u; i < sizeof(parity_buf); ++i) {
        parity_buf[i] = (uint8_t)((i * 37u + 11u) & 0xffu);
    }
    uint8_t d_scalar[32], d_hw[32];
    kairos_sha256_with_fn(kairos_sha256_compress_scalar, parity_buf, sizeof(parity_buf), d_scalar);
    kairos_sha256_with_fn(kairos_sha256_compress_hw, parity_buf, sizeof(parity_buf), d_hw);
    if (memcmp(d_scalar, d_hw, 32u) != 0) {
        fprintf(stderr, "SHA-256 4 KiB scalar vs ARMv8-A FEAT_SHA256 HW parity FAILED\n");
        return 1;
    }
    hw_parity_ok = 1;
    active_compress = kairos_sha256_compress_hw;
#endif

    /* 2. Verify RFC 6962 HashLeaf and HashNode fast-path parity. */
    if (!verify_merkle_fastpath_parity()) {
        return 1;
    }

    /* 3. Throughput sweep: Scalar 1T baseline vs Active 1T / 4T / 8T. */
    uint32_t scalar_tag = 0u, active_tag_1t = 0u;
    double sha_scalar_1t_mbs = bench_sha256_mt(kairos_sha256_compress_scalar, 1, 32u, &scalar_tag);
    double sha_1t_mbs = bench_sha256_mt(active_compress, 1, 64u, &active_tag_1t);
    double sha_4t_mbs = bench_sha256_mt(active_compress, 4, 64u, NULL);
    double sha_8t_mbs = bench_sha256_mt(active_compress, 8, 64u, NULL);

    /* 4. RFC 6962 65-byte interior node hashing throughput (1T and 8T). */
    size_t merkle_iters = KAIROS_HAS_ARMV8_SHA256 ? 2000000u : 200000u;
    uint8_t mtag1 = 0u, mtag8 = 0u;
    double merkle_1t_mnps = bench_merkle_nodes_mt(1, merkle_iters, &mtag1);
    double merkle_8t_mnps = bench_merkle_nodes_mt(8, merkle_iters, &mtag8);

    g_sink = (uint64_t)scalar_tag ^ (uint64_t)active_tag_1t ^ (uint64_t)mtag1 ^ (uint64_t)mtag8;

    printf(
        "{"
        "\"arch\":\"%s\","
        "\"sha256_hw_accel\":%s,"
        "\"sha256_kat_empty_ok\":true,"
        "\"sha256_kat_1block_ok\":true,"
        "\"sha256_kat_2block_ok\":true,"
        "\"sha256_hw_parity_ok\":%s,"
        "\"rfc6962_fastpath_parity_ok\":true,"
        "\"sha256_tag\":\"%08x\","
        "\"sha256_scalar_1t_mbs\":%.1f,"
        "\"sha256_1t_mbs\":%.1f,"
        "\"sha256_1t_gibs\":%.3f,"
        "\"sha256_4t_mbs\":%.1f,"
        "\"sha256_4t_gibs\":%.3f,"
        "\"sha256_8t_mbs\":%.1f,"
        "\"sha256_8t_gibs\":%.3f,"
        "\"sha256_hw_speedup_1t_x\":%.2f,"
        "\"sha256_hw_speedup_8t_vs_scalar1t_x\":%.2f,"
        "\"rfc6962_node_1t_mnodes_per_sec\":%.2f,"
        "\"rfc6962_node_8t_mnodes_per_sec\":%.2f"
        "}\n",
        KAIROS_SHA256_ARCH,
        KAIROS_HAS_ARMV8_SHA256 ? "true" : "false",
        hw_parity_ok ? "true" : "false",
        active_tag_1t,
        sha_scalar_1t_mbs,
        sha_1t_mbs, sha_1t_mbs / 1024.0,
        sha_4t_mbs, sha_4t_mbs / 1024.0,
        sha_8t_mbs, sha_8t_mbs / 1024.0,
        sha_1t_mbs / sha_scalar_1t_mbs,
        sha_8t_mbs / sha_scalar_1t_mbs,
        merkle_1t_mnps,
        merkle_8t_mnps
    );
    return 0;
}
