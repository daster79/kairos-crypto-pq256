/* SPDX-License-Identifier: MIT
 * Copyright 2026 Kairos Rails Cryptography Contributors
 *
 * Hand-written x86_64 System V ABI Intel/AMD SHA-NI (SHA Extensions)
 * FIPS 180-4 SHA-256 single-block compression kernel.
 *
 * Signature (System V AMD64 ABI):
 *   void kairos_sha256_compress_x86_64_shani_asm(uint32_t state[8], const uint8_t block[64]);
 *
 * Uses native sha256rnds2, sha256msg1, sha256msg2 (plus SSSE3/SSE4.1 pshufb/palignr/pblendw)
 * and caller-saved XMM registers only (zero stack spills).
 * Callers MUST verify CPUID SHA-NI (leaf 7, subleaf 0, EBX bit 29) before invoking.
 * Cross-platform: assembles cleanly on Linux x86_64 (ELF) and macOS x86_64 (Mach-O).
 */

#if defined(__APPLE__)
#define KAIROS_SYM(name)        _##name
#define KAIROS_LOCAL(name)      L##name
#define KAIROS_FUNC_TYPE(name)
#define KAIROS_FUNC_SIZE(name)
#define KAIROS_RODATA           .const
#else
#define KAIROS_SYM(name)        name
#define KAIROS_LOCAL(name)      .L##name
#define KAIROS_FUNC_TYPE(name)  .type KAIROS_SYM(name), @function
#define KAIROS_FUNC_SIZE(name)  .size KAIROS_SYM(name), . - KAIROS_SYM(name)
#define KAIROS_RODATA           .section .rodata
#endif

/* Register plan (all caller-saved under System V AMD64 ABI):
 *   %rdi   : uint32_t state[8]
 *   %rsi   : const uint8_t block[64]
 *   %rdx   : pointer to 16-byte-aligned K[0..63]
 *   %xmm0  : implicit WK0|WK1 input to sha256rnds2
 *   %xmm1  : STATE0 = [A, B, E, F] (lane3=A, lane2=B, lane1=E, lane0=F)
 *   %xmm2  : STATE1 = [C, D, G, H] (lane3=C, lane2=D, lane1=G, lane0=H)
 *   %xmm3  : scratch for palignr message schedule alignment
 *   %xmm4  : MSG0 (W0..W3  -> W16..W19 -> W32..W35 -> W48..W51)
 *   %xmm5  : MSG1 (W4..W7  -> W20..W23 -> W36..W39 -> W52..W55)
 *   %xmm6  : MSG2 (W8..W11 -> W24..W27 -> W40..W43 -> W56..W59)
 *   %xmm7  : MSG3 (W12..W15 -> W28..W31 -> W44..W47 -> W60..W63)
 *   %xmm8  : ABEF_SAVE (initial STATE0)
 *   %xmm9  : CDGH_SAVE (initial STATE1)
 *   %xmm10 : byte-swap shuffle mask for big-endian 32-bit block words
 */

.macro shani_round4_sched m0, m1, m2, m3, koff
    movdqa      \m0, %xmm0
    paddd       \koff(%rdx), %xmm0
    sha256rnds2 %xmm0, %xmm1, %xmm2
    sha256msg1  \m1, \m0
    pshufd      $0x0E, %xmm0, %xmm0
    sha256rnds2 %xmm0, %xmm2, %xmm1
    movdqa      \m3, %xmm3
    palignr     $4, \m2, %xmm3
    paddd       %xmm3, \m0
    sha256msg2  \m3, \m0
.endm

.macro shani_round4_final m0, koff
    movdqa      \m0, %xmm0
    paddd       \koff(%rdx), %xmm0
    sha256rnds2 %xmm0, %xmm1, %xmm2
    pshufd      $0x0E, %xmm0, %xmm0
    sha256rnds2 %xmm0, %xmm2, %xmm1
.endm

    .text
    .p2align 4
    .globl KAIROS_SYM(kairos_sha256_compress_x86_64_shani_asm)
    KAIROS_FUNC_TYPE(kairos_sha256_compress_x86_64_shani_asm)
KAIROS_SYM(kairos_sha256_compress_x86_64_shani_asm):
    /* Load initial state[0..7] = [A,B,C,D,E,F,G,H] and permute into SHA-NI lanes:
     *   %xmm1 (STATE0) = (3:A, 2:B, 1:E, 0:F)
     *   %xmm2 (STATE1) = (3:C, 2:D, 1:G, 0:H)
     */
    movdqu      0(%rdi), %xmm1          /* (3:D, 2:C, 1:B, 0:A) */
    movdqu      16(%rdi), %xmm2         /* (3:H, 2:G, 1:F, 0:E) */
    pshufd      $0xB1, %xmm1, %xmm1     /* (3:C, 2:D, 1:A, 0:B) */
    pshufd      $0x1B, %xmm2, %xmm2     /* (3:E, 2:F, 1:G, 0:H) */
    movdqa      %xmm1, %xmm3
    palignr     $8, %xmm2, %xmm1        /* (3:A, 2:B, 1:E, 0:F) */
    pblendw     $0xF0, %xmm3, %xmm2     /* (3:C, 2:D, 1:G, 0:H) */

    /* Save initial state for Davies-Meyer feed-forward addition. */
    movdqa      %xmm1, %xmm8
    movdqa      %xmm2, %xmm9

    /* Load 64-byte message block and byte-swap each 32-bit big-endian word. */
    movdqa      KAIROS_LOCAL(shuf_mask_x86)(%rip), %xmm10
    movdqu      0(%rsi), %xmm4
    movdqu      16(%rsi), %xmm5
    movdqu      32(%rsi), %xmm6
    movdqu      48(%rsi), %xmm7
    pshufb      %xmm10, %xmm4
    pshufb      %xmm10, %xmm5
    pshufb      %xmm10, %xmm6
    pshufb      %xmm10, %xmm7

    leaq        KAIROS_LOCAL(sha256_k_x86)(%rip), %rdx

    /* Rounds 0..47: 12 interleaved 4-round compression + message schedule steps. */
    shani_round4_sched %xmm4, %xmm5, %xmm6, %xmm7, 0
    shani_round4_sched %xmm5, %xmm6, %xmm7, %xmm4, 16
    shani_round4_sched %xmm6, %xmm7, %xmm4, %xmm5, 32
    shani_round4_sched %xmm7, %xmm4, %xmm5, %xmm6, 48

    shani_round4_sched %xmm4, %xmm5, %xmm6, %xmm7, 64
    shani_round4_sched %xmm5, %xmm6, %xmm7, %xmm4, 80
    shani_round4_sched %xmm6, %xmm7, %xmm4, %xmm5, 96
    shani_round4_sched %xmm7, %xmm4, %xmm5, %xmm6, 112

    shani_round4_sched %xmm4, %xmm5, %xmm6, %xmm7, 128
    shani_round4_sched %xmm5, %xmm6, %xmm7, %xmm4, 144
    shani_round4_sched %xmm6, %xmm7, %xmm4, %xmm5, 160
    shani_round4_sched %xmm7, %xmm4, %xmm5, %xmm6, 176

    /* Rounds 48..63: final 16 rounds using schedule words resident in xmm4..xmm7. */
    shani_round4_final %xmm4, 192
    shani_round4_final %xmm5, 208
    shani_round4_final %xmm6, 224
    shani_round4_final %xmm7, 240

    /* Davies-Meyer feed-forward addition. */
    paddd       %xmm8, %xmm1            /* (3:A, 2:B, 1:E, 0:F) */
    paddd       %xmm9, %xmm2            /* (3:C, 2:D, 1:G, 0:H) */

    /* Permute back to memory layout [A,B,C,D] and [E,F,G,H] and store to state[0..7]. */
    pshufd      $0x1B, %xmm1, %xmm1     /* (3:F, 2:E, 1:B, 0:A) */
    pshufd      $0xB1, %xmm2, %xmm2     /* (3:D, 2:C, 1:H, 0:G) */
    movdqa      %xmm1, %xmm3
    pblendw     $0xF0, %xmm2, %xmm1     /* (3:D, 2:C, 1:B, 0:A) */
    palignr     $8, %xmm3, %xmm2        /* (3:H, 2:G, 1:F, 0:E) */
    movdqu      %xmm1, 0(%rdi)
    movdqu      %xmm2, 16(%rdi)
    ret
    KAIROS_FUNC_SIZE(kairos_sha256_compress_x86_64_shani_asm)

    KAIROS_RODATA
    .p2align 4
KAIROS_LOCAL(shuf_mask_x86):
    .byte 3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12

    .p2align 4
KAIROS_LOCAL(sha256_k_x86):
    .long 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5
    .long 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5
    .long 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3
    .long 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174
    .long 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc
    .long 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da
    .long 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7
    .long 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967
    .long 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13
    .long 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85
    .long 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3
    .long 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070
    .long 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5
    .long 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3
    .long 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208
    .long 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2

#if defined(__linux__) && defined(__ELF__)
    .section .note.GNU-stack,"",@progbits
#endif
