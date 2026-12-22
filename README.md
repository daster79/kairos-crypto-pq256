# `kairos-crypto-pq256`

**Zero-Dependency, Clean-Room MIT Polyglot Cryptography Stack (Kairos Rails Cryptography Family)**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go 1.24+ Stdlib Only](https://img.shields.io/badge/Go-1.24%2B%20stdlib%20only-00ADD8.svg)](go/go.mod)
[![ISO C11 ARMv8-A FEAT_SHA256](https://img.shields.io/badge/C11-ARMv8--A%20FEAT__SHA256-orange.svg)](c11-hw-sha256/kairos_sha256.h)
[![ISO C++20 1M Merkle](https://img.shields.io/badge/C%2B%2B20-1M%20RFC%206962%20Merkle-00599C.svg)](cpp20-merkle/kairos_merkle_1m.cpp)
[![Node.js 20+ Zero-Dep](https://img.shields.io/badge/npm-kairos--crypto--pq256-CB3837.svg)](js-npm/package.json)

`kairos-crypto-pq256` is an open-source, clean-room cryptographic architecture, formal specification, cross-language test vector corpus, and zero-dependency reference implementation across **Go 1.24+**, **ISO C11**, **ISO C++20**, and **Node.js 20+ / TypeScript**.

---

## Why This Stack Was Engineered

Peer-to-peer compute networks, verifiable audit trails, edge/IoT telemetry meshes, and long-lived encrypted archives require a cryptographic core that solves four real-world failure modes simultaneously without dragging in heavy native dependency chains:

1. **Hardware-Pipelined SHA-256 (`>12 GiB/s`, `34.2x` vs Scalar C11):** Dedicated ARMv8-A Cryptography Extensions (`FEAT_SHA256`: `vsha256hq_u32` / `vsha256h2q_u32` / `vsha256su0q_u32` / `vsha256su1q_u32`; default on Apple Silicon, `-march=armv8-a+sha2` on Linux `arm64`) with a clean portable ISO C11 fallback turn 1,000,000-leaf Merkle audit checkpoints from batch background jobs into sub-150 ms real-time primitives (`132.90 ms` sequential / `26.95 ms` parallel on consumer Apple M4 silicon).
2. **Harvest-Now, Decrypt-Later Defense (`Quantum-256`):** Hybrid `ML-KEM-1024` (NIST FIPS 203, Category 5) + `ECDH NIST P-256` combined via an injective length-prefixed `SHA3-256` (NIST FIPS 202) KEM combiner, `AES-256-GCM`, and canonical P-256 Low-S signatures with mandatory constant-time sender pinning and explicit secret zeroization. Confidentiality holds as long as *either* ML-KEM-1024 or ECDH-P256 remains unbroken.
3. **Polyglot Parsing Determinism (`Kairos Key ID Spec v2` & `uint32be` Framing):** Eliminates cross-language key ambiguity, ECDSA High-S signature malleability, non-canonical base64url trailing-bit/newline smuggling, and delimiter-injection attacks across Go, C11, C++20, Node.js/TypeScript, Rust, and Java 21.
4. **Tamper-Evident Transparency Logs (`RFC 6962 / RFC 9162`):** Second-preimage-resistant Merkle audit logs with `640 B` maximum inclusion proofs for `1,000,000` events, `0 allocs/op` Go verification, `O(log2 N)` append-only consistency proofs, and P-256 Low-S Signed Tree Heads (STH).

---

## Deep-Dive Documentation

- **[WHITEPAPER.md](WHITEPAPER.md)** — Formal standalone cryptographic whitepaper (threat model, ARMv8-A `FEAT_SHA256` pipelining, Quantum-256 IND-CCA2 security sketch, Low-S & `uint32be` injectivity proofs, exact complexity/RAM/bandwidth math).
- **[IDENTIFIERS_SPEC.md](IDENTIFIERS_SPEC.md)** — Normative RFC-2119 specification for `v2PublicKeyId` $\leftrightarrow$ compressed SEC 1 hex, Low-S ECDSA, `uint32be` framing, Quantum-256 wire schema, deterministic SHA-256 audit bucketing, and RFC 6962 Merkle trees.
- **[TESTS_AND_FINDINGS.md](TESTS_AND_FINDINGS.md)** — Complete verification matrix, NIST FIPS 180-4 KATs, 1-bit tamper fuzzing, measured benchmarks, and adversarial review findings fixed in code.
- **[SECURITY.md](SECURITY.md)** — Security invariants, scope/non-goals, and vulnerability disclosure policy.
- **[HUGGINGFACE_CARD.md](HUGGINGFACE_CARD.md)** — Ready-to-publish Hugging Face Hub YAML card.
- **[vectors/crypto_test_vectors.json](vectors/crypto_test_vectors.json)** — Machine-readable cross-language test vectors verified simultaneously in Go, C11, C++20, and Node.js.

---

## Cryptographic Identifier & Wire Format Summary

See [IDENTIFIERS_SPEC.md](IDENTIFIERS_SPEC.md) for normative validation algorithms and rejection vectors.

| Primitive / Identifier | Standard / Spec | Raw Size | Canonical Wire Encoding | Key Security Invariant |
| --- | --- | --- | --- | --- |
| **`v2PublicKeyId`** | SEC 1 Uncompressed P-256 | `65 B` (`0x04\|\|X\|\|Y`) | `87`-char unpadded `base64url` | Strict on-curve check + zero trailing pad bits |
| **`compressedSec1Hex`** | SEC 1 Compressed P-256 | `33 B` (`02/03\|\|X`) | `66`-char lowercase hex | Bijective decompression via $y = z^{(p+1)/4} \bmod p$ |
| **Canonical Low-S Sig** | FIPS 186-5 / IEEE P1363 | `64 B` (`r\|\|s`) | `86`-char unpadded `base64url` | $1 \le s \le \lfloor n/2 \rfloor$; rejects High-S & NUL domains |
| **Transcript Framing** | Kairos `uint32be` | `4 + len(f)` per field | `uint32be(len(f)) \|\| f` | Provably injective; zero delimiter collisions |
| **ML-KEM-1024 EK / CT / SS** | NIST FIPS 203 (Cat. 5) | `1,568 B` / `1,568 B` / `32 B` | `2,091`-char unpadded `base64url` | Post-quantum IND-CCA2 + FO implicit rejection |
| **Quantum-256 Combiner** | FIPS 202 `SHA3-256` | `32 B` AEAD key | SP 800-227 / X-Wing style | Binds `ss_pq`, `ss_cl`, `ct`, `eph`, `H_recip`, `sender`, `aad` |
| **Quantum-256 Overhead** | Hybrid AEAD + Low-S | `1,822 B` binary fixed | JSON + strict `base64url` | `2.78%` overhead on 64 KiB frames; sign-before-decap |
| **Audit Bucketing** | `kairos/audit-bucket/v2` | `32 B` SHA-256 | `uint64be(D[0:8]) mod 10000` | Relative modulo bias $\le 5.421 \times 10^{-16}$ |
| **RFC 6962 Merkle Tree** | IETF RFC 6962 / 9162 | `32 B` per hash | `0x00\|\|leaf`, `0x01\|\|L\|\|R` | `640 B` max inclusion proof for `1,000,000` leaves |

---

## Exact Mathematical Calculations & Real Local Benchmarks

Every number below was measured live via `bash scripts/verify_all.sh` on **Apple M4 (8 cores: 4P + 4E, `arm64`)**, `go 1.27.4 darwin/arm64`, `Apple clang 21.0.0`, and `Node.js v22.23.4`:

### 1. ISO C11 Hardware-Accelerated SHA-256 (`c11-hw-sha256/`)

| Mode | 1 Thread | 4 Threads | 8 Threads | Speedup vs 1T Scalar | RFC 6962 Interior Nodes (1T / 8T) |
| --- | --- | --- | --- | --- | --- |
| **ARMv8-A Cryptography Extensions (`FEAT_SHA256` / `vsha256*`)** | `2,301.9 MiB/s` (`2.248 GiB/s`) | `8,726.8 MiB/s` (`8.522 GiB/s`) | **`14,102.7 MiB/s` (`13.772 GiB/s`)** | **`5.58x` (1T) / `34.20x` (8T)** | **`18.74M/s` / `113.91M/s`** |
| **Portable Scalar C11 (`-DKAIROS_DISABLE_HW`)** | `412.3 MiB/s` (`0.403 GiB/s`) | `1,566.7 MiB/s` (`1.530 GiB/s`) | `1,806.2 MiB/s` (`1.764 GiB/s`) | `1.00x` | `3.31M/s` / `16.13M/s` |

- Triple NIST FIPS 180-4 KATs (`""`, `"abc"`, 56 B 2-block) + 4 KiB differential HW/scalar parity + RFC 6962 fast-path parity: **100% PASS** (identical stream tag `34b476e8`).

### 2. ISO C++20 1,000,000-Leaf RFC 6962 Merkle Audit Engine (`cpp20-merkle/`)

- **Exact Node & Memory Identity:** $S(N) = 2N - \text{popcount}(N)$. For $N = 1{,}000{,}000$ ($\text{popcount} = 7$), exact stored nodes = **`1,999,993`**, exact RAM = **`63,999,776 B` (`61.035 MiB`)**.
- **1,000,000-Leaf Build Latency:** **`132.90 ms` sequential** (`7.52M leaves/sec`) and **`26.95 ms` parallel (8T)** (`37.10M leaves/sec`) with bit-for-bit identical root hash (`73556c8eb4962a5e...59ba43c82`).
- **10,000 Inclusion Proofs (Generate + Verify):** **`16.14 ms`** (**`619,411 proofs/sec`**), maximum proof length = `20` hashes = **`640 B`** (average `639.3 B`).
- **1,000 Consistency Proofs (Generate + Verify):** **`3.09 ms`** (**`323,978 proofs/sec`**), maximum proof length = `21` hashes (`672 B`).
- **Adversarial 1-Bit Tamper Rejection:** **`1,000 / 1,000` (`100.00%` rejected)** across 5 bit-flip modes (inclusion leaf payload, inclusion sibling hash, inclusion expected root, consistency proof hash, consistency `new_root`); **ASan + UBSan** clean (`0` errors).

### 3. Go 1.24+ Stdlib-Only Cryptographic Benchmarks (`go/`)

| Operation | Latency (`ns/op`) | Throughput | Allocations |
| --- | ---: | ---: | ---: |
| `MerkleAppend` (amortized) | **`196.5 ns/op`** | `~5.09M appends/s` | **`0 allocs/op`** |
| `MerkleInclusionProof100k` (generate) | **`392.4 ns/op`** | `~2.55M proofs/s` | `2 allocs/op` (`624 B`) |
| `MerkleVerifyInclusionProof100k` | **`1,287 ns/op`** | `~777k verifies/s` | **`0 B/op`, `0 allocs/op`** |
| `MerkleVerifyConsistencyProof100k` | **`1,292 ns/op`** | `~774k verifies/s` | **`0 B/op`, `0 allocs/op`** |
| `P256LowSSign` / `P256LowSVerify` | `16,489 ns` / `38,709 ns` | `~60.6k` / `~25.8k ops/s` | `66` / `62 allocs/op` |
| `MLKEM1024` KeyGen / Encap / Decap | `46,663 ns` / `34,794 ns` / `52,891 ns` | `~21.4k` / `~28.7k` / `~18.9k ops/s` | `2 allocs/op` each |
| `Quantum256HybridSeal` / `Open` (`1 KiB`) | `97,607 ns` / `130,499 ns` | `10.49 MB/s` / `7.85 MB/s` | `96` / `93 allocs/op` |
| `Quantum256HybridSeal` / `Open` (`64 KiB`) | **`173,224 ns` / `233,672 ns`** | **`378.33 MB/s` / `280.46 MB/s`** | `96` / `93 allocs/op` |

- **Tamper & Nonce Torture Rejection:** `17` top-level `Test*` suites + `14` benchmarks; `100.00%` 1-bit tamper rejection across ciphertext, GCM tag, AAD, nonce, ML-KEM-1024 ciphertext, and High-S twins; `0` nonce/ciphertext/ephemeral collisions across `1,000` consecutive seals; `0` data races under `go test -race`.

### 4. Node.js 20+ / TypeScript Package (`js-npm/`)

- `node --test`: **9 / 9 suites PASS**, verifying 100% parity with `vectors/crypto_test_vectors.json` across P-256 identity exchange, Low-S/High-S, strict `prime256v1` curve enforcement, `uint32be` framing, deterministic audit buckets, Quantum-256 SHA3-256 KDF guards, >`2^32` BigInt Merkle consistency proofs, unsafe-integer rejection, fail-closed malformed proof checks, and RFC 6962 Merkle roots/proofs/tamper/fork checks.
- `npm pack --dry-run`: `kairos-crypto-pq256@0.1.0` (5 files, `0` external dependencies).

---

## Repository Layout

```text
kairos-crypto-pq256/
├── LICENSE                         # Standard MIT License
├── NOTICE                          # Standards attribution notice
├── SECURITY.md                     # Threat model, invariants & disclosure policy
├── CITATION.cff                    # Academic / software citation metadata (MIT)
├── README.md                       # Architecture overview & measured benchmarks
├── WHITEPAPER.md                   # Formal cryptographic whitepaper & proofs
├── IDENTIFIERS_SPEC.md             # Normative Kairos Key ID v2 & wire spec
├── TESTS_AND_FINDINGS.md           # Full verification catalog & security findings
├── HUGGINGFACE_CARD.md             # Hugging Face Hub YAML model/dataset card
├── vectors/
│   └── crypto_test_vectors.json    # Canonical cross-language test vectors
├── go/                             # Zero-dependency Go 1.24+ reference library
│   ├── go.mod                      # module github.com/kairos-rails/kairos-crypto-pq256/go
│   ├── crypto.go                   # P-256 Key IDs, Low-S, AES-GCM, framing, audit buckets
│   ├── quantum256.go               # ML-KEM-1024 + ECDH-P256 + SHA3-256 + AES-256-GCM
│   ├── merkle_audit.go             # RFC 6962 / 9162 Merkle log, proofs & Low-S STH
│   └── *_test.go                   # -race unit, tamper, vector parity & bench suites
├── c11-hw-sha256/                  # Zero-dependency ISO C11 SHA-256
│   ├── kairos_sha256.h             # ARMv8-A FEAT_SHA256 + portable scalar fallback
│   └── kairos_sha256_bench.c       # Triple FIPS 180-4 KATs + 1T/4T/8T pthread sweep
├── cpp20-merkle/                   # Zero-dependency ISO C++20 1M-Leaf Merkle engine
│   └── kairos_merkle_1m.cpp        # 1M build + 10k inclusion + 1k consistency + 1k tamper
├── js-npm/                         # Publish-ready zero-dependency npm package
│   ├── package.json                # "name": "kairos-crypto-pq256", "license": "MIT"
│   ├── LICENSE & README.md
│   ├── src/index.mjs & index.d.ts  # ESM + TypeScript definitions (node:crypto only)
│   └── test/kairos_crypto_pq256.test.mjs
└── scripts/
    ├── verify_all.sh               # Reproducible 6-gate verification & benchmark suite
    └── publish-checklist.sh        # Dry-run GitHub / npm / Hugging Face publish guide
```

---

## Quick Start & Reproducibility

### Run All 6 Verification & Benchmark Gates
```bash
bash scripts/verify_all.sh
```

### Install as a Library

```bash
# Go 1.24+ submodule (tagged at go/v0.1.0)
go get github.com/kairos-rails/kairos-crypto-pq256/go@v0.1.0
# In Go code: import pq256 "github.com/kairos-rails/kairos-crypto-pq256/go"

# Node.js 20+ / TypeScript zero-dependency package
npm install kairos-crypto-pq256
```

### Run Individual Runtimes
```bash
# Go (1.24+ stdlib only)
cd go && go test -v -race -count=1 ./... && go test -bench=. -benchmem -count=1 ./...

# C11 ARMv8-A FEAT_SHA256 HW SHA-256 (on Linux arm64 add -march=armv8-a+sha2;
# force portable scalar fallback on any arch with -DKAIROS_DISABLE_HW)
cc -std=c11 -O3 -Wall -Wextra -Werror -pthread c11-hw-sha256/kairos_sha256_bench.c -o /tmp/kairos_sha256 && /tmp/kairos_sha256

# C++20 1,000,000-Leaf RFC 6962 Merkle Engine (on Linux arm64 add -march=armv8-a+sha2)
c++ -std=c++20 -O3 -Wall -Wextra -Werror -pthread cpp20-merkle/kairos_merkle_1m.cpp -o /tmp/kairos_merkle && /tmp/kairos_merkle

# Node.js 20+ / TypeScript npm package
cd js-npm && npm test
```

### Dry-Run Release Checklist (GitHub + npm + Hugging Face)
```bash
bash scripts/publish-checklist.sh
```

---

## License

Released under the **MIT License** — see [LICENSE](LICENSE).
