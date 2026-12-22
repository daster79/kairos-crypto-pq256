/* SPDX-License-Identifier: MIT
 * Copyright 2026 Kairos Rails Cryptography Contributors
 *
 * Hand-written AArch64 ARMv8-A Cryptography Extensions (FEAT_SHA256)
 * FIPS 180-4 SHA-256 single-block compression kernel.
 *
 * Signature (AAPCS64):
 *   void kairos_sha256_compress_arm64_asm(uint32_t state[8], const uint8_t block[64]);
 *
 * Uses native sha256h, sha256h2, sha256su0, sha256su1 instructions and only
 * caller-saved SIMD registers (v0-v7, v16-v18), requiring zero stack spills.
 * Cross-platform: assembles cleanly on Apple Silicon macOS (Mach-O) and Linux aarch64 (ELF).
 */

#if defined(__APPLE__)
#define KAIROS_SYM(name)        _##name
#define KAIROS_LOCAL(name)      L##name
#define KAIROS_FUNC_TYPE(name)
#define KAIROS_FUNC_SIZE(name)
#define KAIROS_RODATA           .const
#else
.arch armv8-a+crypto
#define KAIROS_SYM(name)        name
#define KAIROS_LOCAL(name)      .L##name
#define KAIROS_FUNC_TYPE(name)  .type KAIROS_SYM(name), %function
#define KAIROS_FUNC_SIZE(name)  .size KAIROS_SYM(name), . - KAIROS_SYM(name)
#define KAIROS_RODATA           .section .rodata
#endif

.macro sha256_round4_sched m0, m1, m2, m3
    ld1         {v16.4s}, [x2], #16
    add         v17.4s, \m0, v16.4s
    sha256su0   \m0, \m1
    sha256su1   \m0, \m2, \m3
    mov         v18.16b, v0.16b
    sha256h     q0, q1, v17.4s
    sha256h2    q1, q18, v17.4s
.endm

.macro sha256_round4_final m0
    ld1         {v16.4s}, [x2], #16
    add         v17.4s, \m0, v16.4s
    mov         v18.16b, v0.16b
    sha256h     q0, q1, v17.4s
    sha256h2    q1, q18, v17.4s
.endm

    .text
    .p2align 4
    .globl KAIROS_SYM(kairos_sha256_compress_arm64_asm)
    KAIROS_FUNC_TYPE(kairos_sha256_compress_arm64_asm)
KAIROS_SYM(kairos_sha256_compress_arm64_asm):
    /* Load SHA-256 state[0..7] into v0 (a,b,c,d) and v1 (e,f,g,h), saving copies in v2, v3. */
    ld1         {v0.4s, v1.4s}, [x0]
    mov         v2.16b, v0.16b
    mov         v3.16b, v1.16b

    /* Load 64-byte message block into v4..v7 and convert big-endian words on little-endian hosts. */
    ld1         {v4.16b, v5.16b, v6.16b, v7.16b}, [x1]
#if !defined(__AARCH64EB__)
    rev32       v4.16b, v4.16b
    rev32       v5.16b, v5.16b
    rev32       v6.16b, v6.16b
    rev32       v7.16b, v7.16b
#endif

    /* Load address of 16-byte-aligned FIPS 180-4 round constants K[0..63]. */
#if defined(__APPLE__)
    adrp        x2, KAIROS_LOCAL(sha256_k_arm64)@PAGE
    add         x2, x2, KAIROS_LOCAL(sha256_k_arm64)@PAGEOFF
#else
    adrp        x2, KAIROS_LOCAL(sha256_k_arm64)
    add         x2, x2, :lo12:KAIROS_LOCAL(sha256_k_arm64)
#endif

    /* Rounds 0..47: interleaved 4-round compression + hardware message schedule update. */
    sha256_round4_sched v4.4s, v5.4s, v6.4s, v7.4s
    sha256_round4_sched v5.4s, v6.4s, v7.4s, v4.4s
    sha256_round4_sched v6.4s, v7.4s, v4.4s, v5.4s
    sha256_round4_sched v7.4s, v4.4s, v5.4s, v6.4s

    sha256_round4_sched v4.4s, v5.4s, v6.4s, v7.4s
    sha256_round4_sched v5.4s, v6.4s, v7.4s, v4.4s
    sha256_round4_sched v6.4s, v7.4s, v4.4s, v5.4s
    sha256_round4_sched v7.4s, v4.4s, v5.4s, v6.4s

    sha256_round4_sched v4.4s, v5.4s, v6.4s, v7.4s
    sha256_round4_sched v5.4s, v6.4s, v7.4s, v4.4s
    sha256_round4_sched v6.4s, v7.4s, v4.4s, v5.4s
    sha256_round4_sched v7.4s, v4.4s, v5.4s, v6.4s

    /* Rounds 48..63: final 16 rounds using schedule words already resident in v4..v7. */
    sha256_round4_final v4.4s
    sha256_round4_final v5.4s
    sha256_round4_final v6.4s
    sha256_round4_final v7.4s

    /* Davies-Meyer feed-forward addition and store updated state[0..7]. */
    add         v0.4s, v0.4s, v2.4s
    add         v1.4s, v1.4s, v3.4s
    st1         {v0.4s, v1.4s}, [x0]
    ret
    KAIROS_FUNC_SIZE(kairos_sha256_compress_arm64_asm)

    KAIROS_RODATA
    .p2align 4
KAIROS_LOCAL(sha256_k_arm64):
    .word 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5
    .word 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5
    .word 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3
    .word 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174
    .word 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc
    .word 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da
    .word 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7
    .word 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967
    .word 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13
    .word 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85
    .word 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3
    .word 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070
    .word 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5
    .word 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3
    .word 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208
    .word 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2

#if defined(__linux__) && defined(__ELF__)
    .section .note.GNU-stack,"",@progbits
#endif
