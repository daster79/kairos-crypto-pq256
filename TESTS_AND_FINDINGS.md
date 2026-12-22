# Verification Suites, Benchmarks & Cryptographic Engineering Findings

**License:** MIT (`SPDX-License-Identifier: MIT`)
**Reproduce Everything:** `make verify` (or `bash scripts/verify_all.sh`)
**Reference Host:** Apple M4 (8 cores: 4P + 4E, `arm64`, macOS Darwin 27.3.0), `go 1.27.4 darwin/arm64`, `Apple clang 21.0.0`, `rustc 1.98.0`, `OpenJDK 21.0.12.1`, `Node.js v22.23.4`, `Python 3.15.3`
**CI Pipeline:** `.github/workflows/ci.yml` (`ubuntu-latest` Linux `x86_64`, Go 1.24, OpenJDK 21, Node 22, Python 3.12, Rust stable, GCC/G++)

---

## 1. Automated Verification Gate Matrix (10 Gates, 8 Targets, 7-Way Parity)

Running `bash scripts/verify_all.sh` (or `make verify`) compiles everything in a temporary directory (leaving zero untracked build artifacts in the repo) and executes every test, sanitizer, cross-language parity check, and benchmark in one reproducible command:

| Gate | Component / Runtime | Compiler / Flags | Verification Coverage | Result |
| --- | --- | --- | --- | --- |
| **[1/10]** | Clean-Room MIT Hygiene | `grep -RInEi` | MIT license intact, `0` legacy license strings, `0` local paths or secret leaks | **PASS** |
| **[2/10]** | Go 1.24+ Reference (`go/`) | `go vet`, `go test -v -race -count=1`, `-benchmem` | 17 top-level `Test*` suites (unit, adversarial tamper, 1,000-envelope nonce, race, JSON vectors) + 14 benchmarks | **PASS** |
| **[3/10]** | C11 HW SHA-256 (`c11-hw-sha256/`) | `-std=c11 -O3 -Wall -Wextra -Werror -pthread` (+ `-DKAIROS_DISABLE_HW`; auto `-march=armv8-a+sha2` on Linux `aarch64`) | Triple NIST FIPS 180-4 KATs, streaming chunk parity, ctx zeroization, 4 KiB HW-vs-scalar parity, RFC 6962 fast-path parity, 1T/4T/8T sweep | **PASS** |
| **[4/10]** | Hand-Written Assembly (`asm/`) | ARM64 `FEAT_SHA256` (`kairos_sha256_arm64.S`) & x86_64 SHA-NI (`kairos_sha256_x86_64.S`) | Native 3/3 NIST KATs, streaming parity, 4 KiB differential parity, RFC 6962 2-block parity, CPUID runtime detection on x86_64, 1T benchmark, Mach-O + ELF cross-platform macros | **PASS** |
| **[5/10]** | C++20 1M Merkle (`cpp20-merkle/`) | `-std=c++20 -O3 -Wall -Wextra -Werror -pthread` + ASan/UBSan + `-DKAIROS_DISABLE_HW` | 1,000,000-leaf seq+par build, 10,000 inclusion proofs, 1,000 consistency proofs, 1,000 1-bit tamper trials, edge-flag guards, ASan/UBSan clean | **PASS** |
| **[6/10]** | Zero-Dep Rust (`rust/`) | `rustc --test -D warnings` & `rustc -O -D warnings` | Zero-crate FIPS 180-4 SHA-256 & FIPS 202 SHA3-256 (Keccak-f[1600]), framing, audit buckets, Quantum-256 KDF, RFC 6962 roots/proofs + 1-bit tamper & fork rejection | **PASS** |
| **[7/10]** | Zero-Dep Java 21 (`java/`) | `javac --release 21 -Xlint:all -Werror` | `java.base` + `jdk.crypto.ec` only: Key ID v2 Euler decompression, `SHA256withECDSAinP1363Format` Low-S sign/verify & High-S rejection, all invalid keys, framing, audit buckets, Quantum-256 KDF, RFC 6962 Merkle | **PASS** |
| **[8/10]** | Node.js / TS (`js-npm/`) | `node --test`, native Node 22 TS smoke (`test/typescript_smoke.ts`), `npm pack --dry-run` | 9 test suites + TypeScript smoke verifying all JSON vectors, Low-S/High-S, strict P-256 curve guard, >`2^32` BigInt consistency proofs, unsafe-int & malformed-proof fail-closed checks, tarball check | **PASS** |
| **[9/10]** | Zero-Dep Python 3 (`python/`) | `python3 -m unittest discover -s python` | 7 stdlib-only unittest suites verifying SHA-256 KATs, Key ID v2 Euler decompression + invalid key rejection, framing, audit buckets, Quantum-256 SHA3-256 KDF, RFC 6962 proofs/tamper & `> 2^32` consistency proofs | **PASS** |
| **[10/10]** | 7-Way Cross-Language Parity | JSON == Go == C++20 == Rust == Java 21 == Node/TS == Python 3 | Bit-for-bit 256-bit RFC 6962 root(100) match (`20faa2604d9bd7c1ad97341242c1d19fd5e5c221997490167c952e455a2e4922`) | **PASS** |

---

## 2. Detailed Test Suite Catalog

### 2.1 NIST FIPS 180-4 SHA-256 & FIPS 202 SHA3-256 Tests (`c11-hw-sha256/`, `asm/`, `rust/`, `java/`, `go/`, `js-npm/`, `python/`)
- **KAT 0 (Empty string / RFC 6962 Empty Root):** `SHA-256("")` = `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- **KAT 1 (1-block):** `SHA-256("abc")` = `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`
- **KAT 2 (2-block, 56 bytes):** `SHA-256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")` = `248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1`
- **FIPS 202 SHA3-256 KATs (Rust Keccak-f[1600] + Go/Java/Node/Python):** `SHA3-256("") = a7ffc6f8...f8434a`, `SHA3-256("abc") = 3a985da7...11431532`, plus exact Quantum-256 recipient hash (`8eb8d9b0...`) and hybrid AEAD key (`4e45e7bb...`).
- **Streaming Chunk Parity & Zeroization:** Feeding KAT 2 across non-aligned chunk sizes `[1, 7, 13, 19, 16]` bytes matches one-shot output on scalar C11, ARMv8-A `FEAT_SHA256` intrinsics, hand-written Assembly, and zero-dep Rust, and verifies `kairos_sha256_final_with_fn` clears `ctx` state and tail buffers via volatile writes.
- **4 KiB Differential & Assembly Parity:** Both C11 `kairos_sha256_compress_hw` and hand-written `kairos_sha256_compress_arm64_asm` match `kairos_sha256_compress_scalar` byte-for-byte on a 4,096-byte multi-block buffer and produce identical stream tags (`34b476e8` for C11, `3b668051` for ASM). On `x86_64`, `asm/test_asm.c` checks CPUID leaf 7 EBX bit 29 (SHA-NI) + SSSE3/SSE4.1 at runtime, executing `kairos_sha256_compress_x86_64_shani_asm` when present or verifying clean symbol link + scalar parity on VMs without SHA-NI.
- **RFC 6962 Fast-Path Parity:** Stack-optimized `kairos_sha256_merkle_leaf` (all payload lengths `0..256 B`) and 2-block `kairos_sha256_merkle_node` (`65 B`) match general scalar SHA-256 byte-for-byte.

### 2.2 Canonical P-256 Key ID Interchange & Low-S Malleability Tests (`go/`, `java/`, `js-npm/`, `python/`)
- **Valid Cross-Language Vectors:** Both `even-y-with-leading-zero-coordinate` (`02cc6e...8fcb` $\leftrightarrow$ `BMxuQZc0...hC-WuI`) and `odd-y` (`039da0...537f` $\leftrightarrow$ `BJ2gDTOe...kOs15U`) round-trip bidirectionally across Go, Java 21, Node.js/TypeScript, and Python 3, and verify cross-language Low-S signatures in Go, Java 21 (`SHA256withECDSAinP1363Format`), and Node.js/TypeScript under `kairos-rails/identity-exchange-test/v1`.
- **Malformed Key Rejection:** Uppercase hex, truncated keys, trailing `\n`, invalid hex chars, uncompressed `04` prefix in compressed decoder, point at infinity (`00` / `AA`), `x >= p`, base64 `=` padding, non-zero trailing base64url bits (`...WuJ`), standard base64 `+` alphabet, hybrid prefix (`0x06`), and off-curve coordinates (`BAAA...`) — **100% rejected** across Go, Java 21, Node.js, and Python 3.
- **High-S Malleability Regression:** `MakeMalleableHighS` flips $(r, s) \mapsto (r, n - s)$ on every valid vector and fresh signature; `VerifyLowS` rejects **100%** of High-S twins in Go, Java 21, and Node.js/TypeScript.
- **Domain Separation & Anti-Injection:** Empty domain `""`, NUL-containing domain `"bad\x00domain"`, and wrong domain `"wrong-domain"` all fail closed. `FrameTranscript` proves `("ab","c") != ("a","bc")` and `("a|b","c") != ("a","b|c")`, plus truncated-header and truncated-body rejection across Go, Rust, Java 21, Node.js/TypeScript, and Python 3.
- **Deterministic Audit Buckets:** Verified against JSON vectors (`bucket_bps` = `6097`, `2207`, `1850`, `3235`) across Go, Rust, Java 21, Node.js/TypeScript, and Python 3, plus statistical uniformity across 20,000 jobs at `800 bps` (within $\pm 5\sigma$).

### 2.3 Quantum-256 Adversarial Torture & Concurrency Suite (`go/quantum256_test.go`)
- **Zero Nonce & Ephemeral Reuse Proof (`TestQuantum256ZeroNonceReuseAcross1000Encryptions`):** Seals 1,000 identical plaintexts to the same recipient and asserts `1,000` distinct 12-byte GCM nonces, `1,000` distinct 1,568-byte ML-KEM-1024 ciphertexts, `1,000` distinct 65-byte ephemeral ECDH public keys, and `1,000` distinct AEAD ciphertexts (`0` collisions).
- **Exhaustive 1-Bit Flip Torture (`TestQuantum256OneBitFlipEveryByteCiphertextTagAAD`):**
  - Every byte of 64-byte ciphertext + 16-byte GCM tag (`80` bytes): tested BOTH raw and re-signed — **160/160 rejected (100%)**.
  - Every byte of AAD (`32` bytes): tested BOTH raw and re-signed — **64/64 rejected (100%)**.
  - Every byte of 12-byte GCM nonce (re-signed) — **12/12 rejected (100%)**.
  - 6 boundary/interior offsets across 1,568-byte ML-KEM-1024 ciphertext (re-signed) — **6/6 rejected (100%)**.
  - Malleable High-S envelope signature — **rejected (100%)**.
- **Cross-Key & Hybrid Independence (`TestQuantum256CrossKeyAndHybridIndependence`):** Verifies both ML-KEM-1024 and ECDH-P256 contributions are strictly mandatory, and verifies `320` concurrent Seal/Open operations under `-race` with **0 races**.

### 2.4 RFC 6962 / RFC 9162 Merkle Audit Suite (`go/`, `cpp20-merkle/`, `rust/`, `java/`, `js-npm/`, `python/`)
- **Second-Preimage Resistance:** Verifies `HashLeaf(L||R) != HashNode(L, R)` and `HashLeaf(0x01||L||R) != HashNode(L, R)` across all 6 Merkle implementations.
- **Exhaustive Differential Verification (Go):** Differential-tests incremental `MerkleAuditLog` against an independent recursive `referenceMTH` across `N = 1..257`; exhaustively tests every `(oldSize, newSize)` consistency pair for `0 <= oldSize <= newSize <= 65` (`2,211` pairs) plus power-of-two boundaries up to `257`, Low-S STH tamper checks, and 8-writer + 4-reader `-race` concurrency.
- **1,000,000-Leaf C++20 Scale & Sanitizer Suite:** Builds 1,000,000 leaves sequentially and in parallel (exact root parity), generates & verifies `10,000` inclusion proofs and `1,000` consistency proofs, rejects `1,000 / 1,000` (100.00%) 1-bit tamper trials, and passes `-fsanitize=address,undefined` with **0 memory errors and 0 undefined behavior**.
- **7-Way Root Parity:** JSON vectors, Go, C++20, Rust, Java 21, Node.js/TypeScript, and Python 3 all independently compute `root(100) = 20faa2604d9bd7c1ad97341242c1d19fd5e5c221997490167c952e455a2e4922`.

---

## 3. Exact Locally Measured Benchmark Results (Apple M4)

### 3.1 C11 & Hand-Written Assembly SHA-256 (`c11-hw-sha256/`, `asm/`)

| Benchmark Mode | 1T Throughput | 4T Throughput | 8T Throughput | Speedup vs 1T Scalar | RFC 6962 Nodes (1T / 8T) |
| --- | --- | --- | --- | --- | --- |
| **Hand-Written ARM64 Assembly (`asm/kairos_sha256_arm64.S`)** | **`2,733.2 MiB/s` (`2.669 GiB/s`)** | — | — | **`7.56x` (1T)** | *2-block parity verified* |
| **C11 ARMv8-A `FEAT_SHA256` (`vsha256*`)** | `2,514.5 MiB/s` (`2.456 GiB/s`) | `8,879.6 MiB/s` (`8.672 GiB/s`) | **`14,439.6 MiB/s` (`14.101 GiB/s`)** | **`6.98x` (1T) / `40.08x` (8T)** | **`20.38M/s` / `125.47M/s`** |
| **Portable Scalar (`-DKAIROS_DISABLE_HW`)** | `360.2–413.1 MiB/s` (`0.403 GiB/s`) | `1,577.2 MiB/s` (`1.540 GiB/s`) | `2,075.4 MiB/s` (`2.027 GiB/s`) | `1.00x` (baseline) | `3.24M/s` / `16.69M/s` |

### 3.2 C++20 1,000,000-Leaf RFC 6962 Merkle Engine (`-O3`, ARMv8-A `FEAT_SHA256` Active)

| Metric | Measured Value | Exact Formula / Verification |
| --- | --- | --- |
| Leaves indexed | `1,000,000` | 64-byte deterministic audit events |
| Total stored tree nodes | `1,999,993` | $2N - \text{popcount}(N) = 2{,}000{,}000 - 7$ |
| Exact RAM footprint | `63,999,776 B` (`61.035 MiB`) | $1{,}999{,}993 \times 32\text{ B}$ |
| Sequential build (1T) | **`136.03 ms`** (`7,351,367 leaves/sec`) | Streaming `append()` |
| Parallel build (8T) | **`26.82 ms`** (`37,283,349 leaves/sec`) | Exact root parity w/ sequential |
| 10,000 inclusion proofs (gen + verify) | **`15.61 ms`** (`640,499 proofs/sec`) | Max `20` hashes = **`640 B`** (avg `639.3 B`) |
| 1,000 consistency proofs (gen + verify) | **`3.11 ms`** (`321,500 proofs/sec`) | Max `21` hashes = `672 B` |
| 1,000 1-bit tamper rejection trials | **`1,000 / 1,000` (`100.00%`)** | 5 modes: inclusion leaf/sibling/root, consistency proof/root |

### 3.3 Go 1.24+ Stdlib-Only Benchmarks (`go test -bench=. -benchmem -count=1`)

| Benchmark | Iterations | Latency (`ns/op`) | Throughput | Memory (`B/op`) | Allocs (`allocs/op`) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `BenchmarkP256LowSSign-8` | `73,599` | `15,945 ns/op` | `~62.7k ops/s` | `6,528 B/op` | `66` |
| `BenchmarkP256LowSVerify-8` | `31,702` | `37,633 ns/op` | `~26.6k ops/s` | `4,273 B/op` | `62` |
| `BenchmarkMerkleAppend-8` | `6,339,940` | **`189.2 ns/op`** | **`~5.29M ops/s`** | `365 B/op` | **`0`** |
| `BenchmarkMerkleInclusionProof100k-8` | `3,164,349` | **`381.4 ns/op`** | **`~2.62M ops/s`** | `624 B/op` | `2` |
| `BenchmarkMerkleVerifyInclusionProof100k-8` | `944,466` | **`1,265 ns/op`** | **`~791k ops/s`** | **`0 B/op`** | **`0`** |
| `BenchmarkMerkleConsistencyProof100k-8` | `751,050` | `1,601 ns/op` | `~625k ops/s` | `624 B/op` | `2` |
| `BenchmarkMerkleVerifyConsistencyProof100k-8` | `961,348` | **`1,273 ns/op`** | **`~786k ops/s`** | **`0 B/op`** | **`0`** |
| `BenchmarkMLKEM1024KeyGen-8` | `25,036` | `45,360 ns/op` | `~22.0k ops/s` | `13,576 B/op` | `2` |
| `BenchmarkMLKEM1024Encapsulate-8` | `35,323` | `33,947 ns/op` | `~29.5k ops/s` | `1,856 B/op` | `2` |
| `BenchmarkMLKEM1024Decapsulate-8` | `23,722` | `50,518 ns/op` | `~19.8k ops/s` | `64 B/op` | `2` |
| `BenchmarkQuantum256HybridSeal1KiB-8` | `12,649` | `95,167 ns/op` | `10.76 MB/s` | `29,489 B/op` | `125` |
| `BenchmarkQuantum256HybridOpen1KiB-8` | `9,589` | `125,266 ns/op` | `8.17 MB/s` | `25,953 B/op` | `93` |
| `BenchmarkQuantum256HybridSeal64KiB-8` | `7,345` | `163,185 ns/op` | **`401.61 MB/s`** | `365,610 B/op` | `125` |
| `BenchmarkQuantum256HybridOpen64KiB-8` | `5,568` | `216,954 ns/op` | **`302.07 MB/s`** | `426,612 B/op` | `93` |

---

## 4. Key Cryptographic Findings Caught & Hardened During Adversarial Review

| # | Vulnerability Class | Root Cause Caught in Review | Architectural Fix & Regression Guard |
| --- | --- | --- | --- |
| **F1** | **Unauthenticated Sender Self-Assertion (Key Substitution)** | Accepting an envelope whose `sender_public_key_id` is only self-verified without caller pinning allows any attacker with their own P-256 key to pass signature checks. | `OpenQuantum256` and `VerifyTreeHeadSignature` require a non-empty pinned `expectedSenderPublicKeyID`, verified in constant time **before** decapsulation or verification. |
| **F2** | **Delimiter-Collision Transcript Spoofing** | Joining multi-field KDF/signing/audit inputs with `"|"` allows `("a\|b", "c")` and `("a", "b\|c")` to hash identically unless every caller filters `"|"`. | Replaced all multi-field transcripts (`DeriveHybrid256Key`, `envelopeTranscript`, `ComputeRecipientKeyHash`, `AuditEntry.CanonicalBytes`, `DeterministicAuditBucketBps`) with injective `uint32be` length-prefixed framing across all languages. |
| **F3** | **Non-Canonical Base64url & Newline Smuggling** | Standard base64 decoders silently ignore `\r`/`\n` characters and non-zero trailing pad bits, creating distinct wire strings for identical decoded bytes (breaking hash-based deduplication). | Enforced strict alphabet checks + exact re-encoding round-trip equality (`Encode(Decode(s)) == s`) across Go, Java 21, Node.js/TypeScript, and Python 3. |
| **F4** | **ECDSA High-S Signature Malleability** | Standard ECDSA accepts both $(r, s)$ and $(r, n-s)$, enabling third parties to forge distinct valid signature strings for signed envelopes and Merkle STHs. | Normalized $s \le \lfloor n/2 \rfloor$ in `SignLowS` and rejected $s > \lfloor n/2 \rfloor$ in `VerifyLowS`; added `MakeMalleableHighS` regression tests across Go, Java 21, and Node.js/TypeScript. |
| **F5** | **Empty / NUL-Byte Signing Domain Ambiguity** | Domain separation `SHA-256(domain \|\| 0x00 \|\| payload)` loses injectivity if `domain` itself contains `0x00` or is empty. | `validateDomain` strictly rejects `domain == ""` or any `0x00` byte in both Sign and Verify paths. |
| **F6** | **Hybrid KEM Context & Secret Residue** | Combining only `ss_pq \|\| ss_cl` without binding ciphertexts, ephemeral keys, recipient hash, sender ID, and AAD risks UKS/re-keying; leaving session keys in heap slices extends exposure window. | Bound all context fields into length-prefixed `SHA3-256` combiner (SP 800-227 / X-Wing style) and explicitly zeroized KDF buffers across Go, Rust, Java 21, Node.js, and Python 3. |
| **F7** | **Merkle Log Unbounded RAM & Proof DoS** | Uncapped append-only logs or arbitrary-length inclusion/consistency proofs allow memory exhaustion attacks. | Enforced fail-closed `MaxLeaves = 1,048,576` ($2^{20}$, `~64 MiB` peak) and `maxProofHashes = 64` verifier cap; rejected truncated and over-long proofs across all 6 Merkle implementations. |
| **F8** | **Cross-Platform Portability (`macOS` vs `Linux`, `ARM64` vs `x86_64`)** | POSIX `pthread_barrier_t` is absent on macOS Darwin; Mach-O vs ELF assembly directives differ; Linux `aarch64` requires explicit `-march=armv8-a+sha2`; generic `x86_64` VMs may lack SHA-NI. | Portable mutex/condvar `start_barrier_t`, dual Mach-O/ELF assembly preprocessor macros in `asm/`, runtime CPUID SHA-NI dispatch in `asm/test_asm.c`, and OS/arch auto-detection in `scripts/verify_all.sh` + GitHub Actions Linux CI. |
