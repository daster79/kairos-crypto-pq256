---
license: mit
language:
  - en
pretty_name: "Kairos Crypto PQ-256: Hybrid ML-KEM-1024 + P-256, ARM64/x86_64 HW SHA-256 & 1M-Leaf RFC 6962 Merkle Suite"
tags:
  - cryptography
  - post-quantum
  - ml-kem-1024
  - sha256
  - merkle-tree
  - arm64-simd
  - x86-shani
  - kairos-rails
size_categories:
  - n<1K
task_categories:
  - other
---

# Kairos Crypto PQ-256 (`kairos-crypto-pq256`)

A clean-room, zero-dependency, **MIT-licensed** cryptographic specification, cross-language test vector corpus (`vectors/crypto_test_vectors.json`), and polyglot reference implementation across **Go 1.24+**, **ISO C11**, **Hand-Written Assembly (`ARM64 FEAT_SHA256` + `x86_64 SHA-NI`)**, **ISO C++20**, **Rust**, **Java 21**, **Node.js 20+ / TypeScript**, and **Python 3** from the **Kairos Rails Cryptography** family.

## Highlights

- **Hybrid Post-Quantum Quantum-256 Authenticated Envelopes (`go/quantum256.go`):**
  Combines **NIST FIPS 203 `ML-KEM-1024`** (Category 5 PQ, `1,568 B` encapsulation key / `1,568 B` ciphertext / `32 B` shared secret) + **ECDH NIST P-256** + length-prefixed **FIPS 202 `SHA3-256`** SP 800-227 / X-Wing style KEM combiner + **`AES-256-GCM`** + canonical **P-256 Low-S** signatures with mandatory constant-time sender key pinning and secret zeroization.
- **Hardware-Accelerated FIPS 180-4 SHA-256 (`c11-hw-sha256/`, `asm/`):**
  Zero-dependency ISO C11 ARMv8-A `FEAT_SHA256` intrinsics (`vsha256*`, exceeding **14 GiB/s** across 8 cores on Apple M4) plus hand-written cross-platform assembly (`asm/kairos_sha256_arm64.S` at `2.67 GiB/s` 1T and `asm/kairos_sha256_x86_64.S` using Intel/AMD SHA-NI with runtime CPUID detection) and an automatic portable scalar C11 fallback (`-DKAIROS_DISABLE_HW`).
- **1,000,000-Leaf RFC 6962 / RFC 9162 Tamper-Evident Merkle Audit Engine (`cpp20-merkle/`, `go/`, `rust/`, `java/`, `js-npm/`, `python/`):**
  Second-preimage-resistant (`0x00 || leaf`, `0x01 || L || R`) append-only transparency logs achieving **<150 ms sequential** and **<35 ms parallel** 1,000,000-leaf builds in C++20 (`61.035 MiB` exact RAM for `1,999,993` stored hashes), **`640 B`** max inclusion proofs (`20 × 32 B`), **`0 allocs/op`** Go verification, **100.00%** 1-bit tamper rejection, and **7-way cross-language root parity**.
- **Canonical Cross-Language Identifiers & Anti-Injection Framing (`IDENTIFIERS_SPEC.md`, `vectors/crypto_test_vectors.json`):**
  Bidirectional `v2PublicKeyId` (87-char unpadded base64url uncompressed SEC1) $\leftrightarrow$ `66-char lowercase compressed SEC1 hex`, canonical Low-S ($1 \le s \le \lfloor n/2 \rfloor$), `uint32be` injective transcript framing, and deterministic SHA-256 anti-Sybil audit bucketing (`kairos/audit-bucket/v2`).

## Repository Contents

| Path | Description |
| --- | --- |
| `OVERVIEW.md` (`README.md` on GitHub) | Full repository overview, Go/npm quick start, wire-format summary, and locally measured benchmarks |
| `HUGGINGFACE_CARD.md` (`README.md` on HF Hub) | Hugging Face Hub YAML dataset card (published at `README.md` on Hugging Face Hub) |
| `WHITEPAPER.md` | Formal standalone cryptographic whitepaper with math, complexity & security proofs |
| `IDENTIFIERS_SPEC.md` | Normative Kairos Key ID v2, framing, Quantum-256, and Merkle wire specification |
| `TESTS_AND_FINDINGS.md` | Complete 10-gate verification catalog, measured benchmarks, and security engineering findings |
| `vectors/crypto_test_vectors.json` | Machine-verifiable cross-language KATs (7-way RFC 6962 root parity) |
| `go/` | Zero-dependency Go 1.24+ reference module (`github.com/daster79/kairos-crypto-pq256/go`, `-race` tests + benchmarks) |
| `c11-hw-sha256/` | ISO C11 ARMv8-A `FEAT_SHA256` HW SHA-256 library + portable scalar fallback + multi-core benchmark |
| `asm/` | Cross-platform hand-written ARM64 `FEAT_SHA256` & x86_64 SHA-NI assembly kernels + test/benchmark harness |
| `cpp20-merkle/` | ISO C++20 1,000,000-leaf RFC 6962 Merkle audit benchmark + ASan/UBSan self-test |
| `rust/` | Zero-dependency Rust implementation (SHA-256, SHA3-256, framing, audit buckets, Quantum-256 KDF, Merkle) |
| `java/` | Zero-dependency Java 21 implementation (Key ID v2, Low-S ECDSA, framing, audit buckets, Quantum-256 KDF, Merkle) |
| `js-npm/` | Zero-dependency Node.js 20+ / TypeScript npm package (`kairos-crypto-pq256`) + native TS smoke check |
| `python/` | Zero-dependency Python 3 stdlib-only implementation + full `unittest` vector parity suite |
| `Makefile` & `.github/workflows/ci.yml` | Local `make verify` / `make test` / `make clean` + Linux GitHub Actions CI |
| `scripts/verify_all.sh` | Single-command reproducible 10-gate verification suite across macOS & Linux |

## Reproducibility

```bash
make verify
# or: bash scripts/verify_all.sh
```

## License

Released under the **MIT License** (`LICENSE`). See `CITATION.cff` for citation metadata.
