---
license: mit
language:
  - en
pretty_name: "Kairos Crypto PQ-256: Hybrid ML-KEM-1024 + P-256, ARMv8-A FEAT_SHA256 HW SHA-256 & 1M-Leaf RFC 6962 Merkle Suite"
tags:
  - cryptography
  - post-quantum
  - ml-kem-1024
  - sha256
  - merkle-tree
  - arm64-simd
  - kairos-rails
size_categories:
  - n<1K
task_categories:
  - other
---

# Kairos Crypto PQ-256 (`kairos-crypto-pq256`)

A clean-room, zero-dependency, **MIT-licensed** cryptographic specification, cross-language test vector corpus (`vectors/crypto_test_vectors.json`), and multi-language reference implementation (Go 1.24+, ISO C11, ISO C++20, Node.js 20+ / TypeScript) from the **Kairos Rails Cryptography** family.

## Highlights

- **Hybrid Post-Quantum Quantum-256 Authenticated Envelopes (`go/quantum256.go`):**
  Combines **NIST FIPS 203 `ML-KEM-1024`** (Category 5 PQ, `1,568 B` encapsulation key / `1,568 B` ciphertext / `32 B` shared secret) + **ECDH NIST P-256** + length-prefixed **FIPS 202 `SHA3-256`** SP 800-227 / X-Wing style KEM combiner + **`AES-256-GCM`** + canonical **P-256 Low-S** signatures with mandatory constant-time sender key pinning and secret zeroization.
- **ARMv8-A Cryptography Extensions (`FEAT_SHA256`) Hardware-Accelerated FIPS 180-4 SHA-256 (`c11-hw-sha256/`):**
  Zero-dependency ISO C11 implementation using ARMv8-A `FEAT_SHA256` intrinsics (`vsha256hq_u32`, `vsha256h2q_u32`, `vsha256su0q_u32`, `vsha256su1q_u32`; enabled by default on Apple Silicon and via `-march=armv8-a+sha2` on Linux `arm64`) with an automatic portable scalar C11 fallback (`-DKAIROS_DISABLE_HW`), exceeding **12 GiB/s** across 8 cores on consumer Apple M4 ARM64 silicon (~30x–37x vs single-thread scalar C11).
- **1,000,000-Leaf RFC 6962 / RFC 9162 Tamper-Evident Merkle Audit Engine (`cpp20-merkle/`, `go/`, `js-npm/`):**
  Second-preimage-resistant (`0x00 || leaf`, `0x01 || L || R`) append-only transparency logs achieving **<160 ms sequential** and **<35 ms parallel** 1,000,000-leaf builds (`61.035 MiB` exact RAM for `1,999,993` stored hashes), **`640 B`** max inclusion proofs (`20 × 32 B`), **`0 allocs/op`** Go verification, and **100.00%** 1-bit tamper rejection.
- **Canonical Cross-Language Identifiers & Anti-Injection Framing (`IDENTIFIERS_SPEC.md`, `vectors/crypto_test_vectors.json`):**
  Bidirectional `v2PublicKeyId` (87-char unpadded base64url uncompressed SEC1) $\leftrightarrow$ `66-char lowercase compressed SEC1 hex`, canonical Low-S ($1 \le s \le \lfloor n/2 \rfloor$), `uint32be` injective transcript framing, and deterministic SHA-256 anti-Sybil audit bucketing (`kairos/audit-bucket/v2`).

## Repository Contents

| Path | Description |
| --- | --- |
| `OVERVIEW.md` (`README.md` on GitHub) | Full repository overview, Go/npm quick start, wire-format summary, and locally measured benchmarks |
| `HUGGINGFACE_CARD.md` (`README.md` on HF Hub) | Hugging Face Hub YAML dataset card (published at `README.md` on Hugging Face Hub) |
| `WHITEPAPER.md` | Formal standalone cryptographic whitepaper with math, complexity & security proofs |
| `IDENTIFIERS_SPEC.md` | Normative Kairos Key ID v2, framing, Quantum-256, and Merkle wire specification |
| `TESTS_AND_FINDINGS.md` | Complete verification catalog, measured benchmarks, and security engineering findings |
| `vectors/crypto_test_vectors.json` | Machine-verifiable cross-language KATs (verified identically in Go, C11, C++20, Node.js) |
| `go/` | Zero-dependency Go 1.24+ reference module (`github.com/kairos-rails/kairos-crypto-pq256/go`, `-race` tests + benchmarks) |
| `c11-hw-sha256/` | ISO C11 ARMv8-A `FEAT_SHA256` HW SHA-256 library + portable scalar fallback + multi-core benchmark |
| `cpp20-merkle/` | ISO C++20 1,000,000-leaf RFC 6962 Merkle audit benchmark + ASan/UBSan self-test |
| `js-npm/` | Zero-dependency Node.js 20+ / TypeScript npm package (`kairos-crypto-pq256`) |
| `scripts/verify_all.sh` | Single-command reproducible verification suite across all 4 languages |

## Reproducibility

```bash
bash scripts/verify_all.sh
```

## License

Released under the **MIT License** (`LICENSE`). See `CITATION.cff` for citation metadata.
