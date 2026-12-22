# Verification Suites, Benchmarks & Cryptographic Engineering Findings

**License:** MIT (`SPDX-License-Identifier: MIT`)
**Reproduce Everything:** `bash scripts/verify_all.sh`
**Reference Host:** Apple M4 (8 cores: 4P + 4E, `arm64`, macOS Darwin 27.3.0), `go 1.27.4 darwin/arm64`, `Apple clang 21.0.0`, `Node.js v22.23.4`

---

## 1. Automated Verification Gate Matrix (6 Gates, 4 Languages)

Running `bash scripts/verify_all.sh` executes every test, sanitizer, cross-language parity check, and benchmark in one reproducible command:

| Gate | Component / Runtime | Compiler / Flags | Verification Coverage | Result |
| --- | --- | --- | --- | --- |
| **[1/6]** | Clean-Room MIT Hygiene | `grep -RInEi` | MIT license intact, `0` legacy license strings, `0` private IP or secret leaks | **PASS** |
| **[2/6]** | Go 1.24+ Reference (`go/`) | `go vet`, `go test -v -race -count=1`, `-benchmem` | 17 top-level `Test*` suites (unit, adversarial tamper, 1,000-envelope nonce, race, JSON vectors) + 14 benchmarks | **PASS** |
| **[3/6]** | C11 HW SHA-256 (`c11-hw-sha256/`) | `-std=c11 -O3 -Wall -Wextra -Werror -pthread` (+ `-DKAIROS_DISABLE_HW`; `-march=armv8-a+sha2` on Linux `arm64`) | Triple NIST FIPS 180-4 KATs, streaming chunk parity, ctx zeroization, 4 KiB HW-vs-scalar parity, RFC 6962 fast-path parity, 1T/4T/8T sweep | **PASS** |
| **[4/6]** | C++20 1M Merkle (`cpp20-merkle/`) | `-std=c++20 -O3 -Wall -Wextra -Werror -pthread` + ASan/UBSan + `-DKAIROS_DISABLE_HW` | 1,000,000-leaf seq+par build, 10,000 inclusion proofs, 1,000 consistency proofs, 1,000 1-bit tamper trials, edge-flag guards, ASan/UBSan clean | **PASS** |
| **[5/6]** | Node.js / TS (`js-npm/`) | `node --test`, `npm pack --dry-run` | 9 test suites verifying all JSON vectors, Low-S/High-S, strict P-256 curve guard, >`2^32` BigInt consistency proofs, unsafe-int & malformed-proof fail-closed checks, tarball check | **PASS** |
| **[6/6]** | Cross-Language Parity | JSON == Go == C++20 == Node.js | Bit-for-bit 256-bit RFC 6962 root(100) match (`20faa2604d9bd7c1...5a2e4922`) | **PASS** |

---

## 2. Detailed Test Suite Catalog

### 2.1 NIST FIPS 180-4 SHA-256 Known-Answer & Differential Tests (`c11-hw-sha256/`, `go/`, `js-npm/`)
- **KAT 0 (Empty string / RFC 6962 Empty Root):** `SHA-256("")` = `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- **KAT 1 (1-block):** `SHA-256("abc")` = `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`
- **KAT 2 (2-block, 56 bytes):** `SHA-256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")` = `248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1`
- **Streaming Chunk Parity & Zeroization:** Feeding KAT 2 across non-aligned chunk sizes `[1, 7, 13, 19, 16]` bytes matches one-shot output on BOTH scalar and ARMv8-A `FEAT_SHA256` HW, and verifies `kairos_sha256_final_with_fn` clears `ctx` state and tail buffers via volatile writes.
- **4 KiB Differential Parity:** `kairos_sha256_compress_hw` matches `kairos_sha256_compress_scalar` byte-for-byte on a 4,096-byte multi-block buffer and produces identical stream tag `34b476e8` across native and `-DKAIROS_DISABLE_HW` builds.
- **RFC 6962 Fast-Path Parity:** Stack-optimized `kairos_sha256_merkle_leaf` (all payload lengths `0..256 B`) and 2-block `kairos_sha256_merkle_node` (`65 B`) match general scalar SHA-256 byte-for-byte.

### 2.2 Canonical P-256 Key ID Interchange & Low-S Malleability Tests (`go/crypto_test.go`, `js-npm/test/`)
- **Valid Cross-Language Vectors:** Both `even-y-with-leading-zero-coordinate` (`02cc6e...8fcb` $\leftrightarrow$ `BMxuQZc0...hC-WuI`) and `odd-y` (`039da0...537f` $\leftrightarrow$ `BJ2gDTOe...kOs15U`) round-trip bidirectionally and verify cross-language Low-S signatures under `kairos-rails/identity-exchange-test/v1`.
- **18 Malformed Key Rejection Cases:** Uppercase hex, truncated keys, trailing `\n`, invalid hex chars, uncompressed `04` prefix in compressed decoder, point at infinity (`00` / `AA`), `x >= p`, base64 `=` padding, non-zero trailing base64url bits (`...WuJ`), standard base64 `+` alphabet, hybrid prefix (`0x06`), and off-curve coordinates (`BAAA...`) — **18/18 rejected**.
- **High-S Malleability Regression:** `MakeMalleableHighS` flips $(r, s) \mapsto (r, n - s)$ on every valid vector and fresh signature; `VerifyLowS` rejects **100%** of High-S twins while accepting Low-S originals.
- **Domain Separation & Anti-Injection:** Empty domain `""`, NUL-containing domain `"bad\x00domain"`, and wrong domain `"wrong-domain"` all fail closed. `FrameTranscript` proves `("ab","c") != ("a","bc")`, `("a|b","c") != ("a","b|c")`, `("a\x00b","c") != ("a","b\x00c")`, plus truncated-header and truncated-body rejection.
- **Deterministic Audit Buckets:** Verified against JSON vectors (`bucket_bps` = `6097`, `2207`, `1850`, `3235`), delimiter-shift collision immunity (`room|1` + `gen` vs `room` + `1|gen`), and statistical uniformity across 20,000 jobs at `800 bps` (within $\pm 5\sigma$).

### 2.3 Quantum-256 Adversarial Torture & Concurrency Suite (`go/quantum256_test.go`)
- **Zero Nonce & Ephemeral Reuse Proof (`TestQuantum256ZeroNonceReuseAcross1000Encryptions`):** Seals 1,000 identical plaintexts to the same recipient and asserts `1,000` distinct 12-byte GCM nonces, `1,000` distinct 1,568-byte ML-KEM-1024 ciphertexts, `1,000` distinct 65-byte ephemeral ECDH public keys, and `1,000` distinct AEAD ciphertexts (`0` collisions).
- **Exhaustive 1-Bit Flip Torture (`TestQuantum256OneBitFlipEveryByteCiphertextTagAAD`):**
  - Every byte of 64-byte ciphertext + 16-byte GCM tag (`80` bytes): tested BOTH raw (signature layer) AND re-signed by the legitimate sender (directly exercising AES-256-GCM tag verification) — **160/160 rejected (100%)**.
  - Every byte of AAD (`32` bytes): tested BOTH raw AND re-signed (exercising SHA3-256 KDF + GCM AAD binding) — **64/64 rejected (100%)**.
  - Every byte of 12-byte GCM nonce (re-signed) — **12/12 rejected (100%)**.
  - 6 boundary/interior offsets across 1,568-byte ML-KEM-1024 ciphertext (re-signed, exercising FIPS 203 Fujisaki-Okamoto implicit rejection + GCM tag failure) — **6/6 rejected (100%)**.
  - Malleable High-S envelope signature — **rejected (100%)**.
- **Cross-Key & Hybrid Independence (`TestQuantum256CrossKeyAndHybridIndependence`):**
  - Direct cross-recipient open fails on `RecipientKeyHash`.
  - Retargeted & re-signed cross-recipient open fails decapsulation/AEAD.
  - Matching ECDH + wrong ML-KEM-1024 key fails (**proving PQ contribution is mandatory**).
  - Matching ML-KEM-1024 + wrong ECDH key fails (**proving classical contribution is mandatory**).
- **Fail-Closed Pinning & Race Safety:** Rejects empty `expectedSenderPublicKeyID`, mismatched sender key, suite downgrade (`ECDH-P256-ONLY`), newline-smuggled base64url, and nil-field identity structs. `TestQuantum256ConcurrentRaceSafety` executes 16 goroutines $\times$ 20 Seal/Open cycles (`320` concurrent operations) under Go's `-race` detector with **0 races**.

### 2.4 RFC 6962 / RFC 9162 Merkle Audit Suite (`go/merkle_audit_test.go`, `cpp20-merkle/kairos_merkle_1m.cpp`, `js-npm/test/`)
- **Second-Preimage Resistance:** Verifies `HashLeaf(L||R) != HashNode(L, R)` and `HashLeaf(0x01||L||R) != HashNode(L, R)`.
- **Exhaustive Differential Verification (Go):** Differential-tests incremental `MerkleAuditLog` against an independent recursive `referenceMTH` across `N = 1..257`; exhaustively tests every `(oldSize, newSize)` consistency pair for `0 <= oldSize <= newSize <= 65` (`2,211` pairs) plus power-of-two boundaries up to `257`, 1-bit leaf/sibling/root mutations, truncated/over-long proofs, forked-history rewrite attacks, Low-S STH tamper checks, and 8-writer + 4-reader `-race` concurrency (`1,024` appends + concurrent STH & consistency proofs).
- **1,000,000-Leaf C++20 Scale & Sanitizer Suite:** Builds 1,000,000 leaves sequentially and in parallel (asserting exact root parity), generates & verifies `10,000` inclusion proofs and `1,000` consistency proofs, rejects `1,000 / 1,000` (100.00%) 1-bit tamper trials, and passes `-fsanitize=address,undefined` with **0 memory errors and 0 undefined behavior**.

---

## 3. Exact Locally Measured Benchmark Results (Apple M4)

### 3.1 C11 ARMv8-A Cryptography Extensions (`FEAT_SHA256`) vs Portable Scalar Fallback

| Benchmark Mode | 1T Throughput | 4T Throughput | 8T Throughput | Speedup vs 1T Scalar | RFC 6962 Nodes (1T / 8T) |
| --- | --- | --- | --- | --- | --- |
| **ARMv8-A `FEAT_SHA256` (`vsha256*`)** | `2,301.9 MiB/s` (`2.248 GiB/s`) | `8,726.8 MiB/s` (`8.522 GiB/s`) | **`14,102.7 MiB/s` (`13.772 GiB/s`)** | **`5.58x` (1T) / `34.20x` (8T)** | **`18.74M/s` / `113.91M/s`** |
| **Portable Scalar (`-DKAIROS_DISABLE_HW`)** | `412.3 MiB/s` (`0.403 GiB/s`) | `1,566.7 MiB/s` (`1.530 GiB/s`) | `1,806.2 MiB/s` (`1.764 GiB/s`) | `1.00x` (baseline) | `3.31M/s` / `16.13M/s` |

### 3.2 C++20 1,000,000-Leaf RFC 6962 Merkle Engine (`-O3`, ARMv8-A `FEAT_SHA256` Active)

| Metric | Measured Value | Exact Formula / Verification |
| --- | --- | --- |
| Leaves indexed | `1,000,000` | 64-byte deterministic audit events |
| Total stored tree nodes | `1,999,993` | $2N - \text{popcount}(N) = 2{,}000{,}000 - 7$ |
| Exact RAM footprint | `63,999,776 B` (`61.035 MiB`) | $1{,}999{,}993 \times 32\text{ B}$ |
| Sequential build (1T) | **`132.90 ms`** (`7,524,287 leaves/sec`) | Streaming `append()` |
| Parallel build (8T) | **`26.95 ms`** (`37,100,761 leaves/sec`) | Exact root parity w/ sequential |
| 10,000 inclusion proofs (gen + verify) | **`16.14 ms`** (`619,411 proofs/sec`) | Max `20` hashes = **`640 B`** (avg `639.3 B`) |
| 1,000 consistency proofs (gen + verify) | **`3.09 ms`** (`323,978 proofs/sec`) | Max `21` hashes = `672 B` |
| 1,000 1-bit tamper rejection trials | **`1,000 / 1,000` (`100.00%`)** | 5 modes: inclusion leaf, inclusion sibling, inclusion root, consistency proof hash, consistency `new_root` |

### 3.3 Go 1.24+ Stdlib-Only Benchmarks (`go test -bench=. -benchmem -count=1`)

| Benchmark | Iterations | Latency (`ns/op`) | Throughput | Memory (`B/op`) | Allocs (`allocs/op`) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `BenchmarkP256LowSSign-8` | `72,382` | `16,489 ns/op` | `~60.6k ops/s` | `6,528 B/op` | `66` |
| `BenchmarkP256LowSVerify-8` | `30,950` | `38,709 ns/op` | `~25.8k ops/s` | `4,273 B/op` | `62` |
| `BenchmarkMerkleAppend-8` | `5,827,010` | **`196.5 ns/op`** | **`~5.09M ops/s`** | `364 B/op` | **`0`** |
| `BenchmarkMerkleInclusionProof100k-8` | `3,069,344` | **`392.4 ns/op`** | **`~2.55M ops/s`** | `624 B/op` | `2` |
| `BenchmarkMerkleVerifyInclusionProof100k-8` | `921,177` | **`1,287 ns/op`** | **`~777k ops/s`** | **`0 B/op`** | **`0`** |
| `BenchmarkMerkleConsistencyProof100k-8` | `732,204` | `1,650 ns/op` | `~606k ops/s` | `624 B/op` | `2` |
| `BenchmarkMerkleVerifyConsistencyProof100k-8` | `928,600` | **`1,292 ns/op`** | **`~774k ops/s`** | **`0 B/op`** | **`0`** |
| `BenchmarkMLKEM1024KeyGen-8` | `25,671` | `46,663 ns/op` | `~21.4k ops/s` | `13,576 B/op` | `2` |
| `BenchmarkMLKEM1024Encapsulate-8` | `34,622` | `34,794 ns/op` | `~28.7k ops/s` | `1,856 B/op` | `2` |
| `BenchmarkMLKEM1024Decapsulate-8` | `21,772` | `52,891 ns/op` | `~18.9k ops/s` | `64 B/op` | `2` |
| `BenchmarkQuantum256HybridSeal1KiB-8` | `12,144` | `97,607 ns/op` | `10.49 MB/s` | `27,272 B/op` | `96` |
| `BenchmarkQuantum256HybridOpen1KiB-8` | `9,246` | `130,499 ns/op` | `7.85 MB/s` | `25,953 B/op` | `93` |
| `BenchmarkQuantum256HybridSeal64KiB-8` | `7,008` | `173,224 ns/op` | **`378.33 MB/s`** | `363,274 B/op` | `96` |
| `BenchmarkQuantum256HybridOpen64KiB-8` | `5,254` | `233,672 ns/op` | **`280.46 MB/s`** | `426,610 B/op` | `93` |

---

## 4. Key Cryptographic Findings Caught & Hardened During Adversarial Review

| # | Vulnerability Class | Root Cause Caught in Review | Architectural Fix & Regression Guard |
| --- | --- | --- | --- |
| **F1** | **Unauthenticated Sender Self-Assertion (Key Substitution)** | Accepting an envelope whose `sender_public_key_id` is only self-verified without caller pinning allows any attacker with their own P-256 key to pass signature checks. | `OpenQuantum256` and `VerifyTreeHeadSignature` require a non-empty pinned `expectedSenderPublicKeyID`, verified in constant time **before** decapsulation or verification. |
| **F2** | **Delimiter-Collision Transcript Spoofing** | Joining multi-field KDF/signing/audit inputs with `"|"` allows `("a\|b", "c")` and `("a", "b\|c")` to hash identically unless every caller filters `"|"`. | Replaced all multi-field transcripts (`DeriveHybrid256Key`, `envelopeTranscript`, `ComputeRecipientKeyHash`, `AuditEntry.CanonicalBytes`, `DeterministicAuditBucketBps`) with injective `uint32be` length-prefixed framing. |
| **F3** | **Non-Canonical Base64url & Newline Smuggling** | Standard base64 decoders silently ignore `\r`/`\n` characters and non-zero trailing pad bits, creating distinct wire strings for identical decoded bytes (breaking hash-based deduplication). | Enforced `base64.RawURLEncoding.Strict()` + exact re-encoding round-trip equality (`EncodeToString(raw) == input`) across Go and Node.js. |
| **F4** | **ECDSA High-S Signature Malleability** | Standard ECDSA accepts both $(r, s)$ and $(r, n-s)$, enabling third parties to forge distinct valid signature strings for signed envelopes and Merkle STHs. | Normalized $s \le \lfloor n/2 \rfloor$ in `SignLowS` and rejected $s > \lfloor n/2 \rfloor$ in `VerifyLowS`; added `MakeMalleableHighS` regression tests across all suites. |
| **F5** | **Empty / NUL-Byte Signing Domain Ambiguity** | Domain separation `SHA-256(domain \|\| 0x00 \|\| payload)` loses injectivity if `domain` itself contains `0x00` or is empty. | `validateDomain` strictly rejects `domain == ""` or any `0x00` byte in both Sign and Verify paths. |
| **F6** | **Hybrid KEM Context & Secret Residue** | Combining only `ss_pq \|\| ss_cl` without binding ciphertexts, ephemeral keys, recipient hash, sender ID, and AAD risks UKS/re-keying; leaving session keys in heap slices extends exposure window. | Bound all context fields into length-prefixed `SHA3-256` combiner (SP 800-227 / X-Wing style) and zeroized `pqShared`, `classicalShared`, `key32`, and KDF buffer via `clear(...)` / `.fill(0)`. |
| **F7** | **Merkle Log Unbounded RAM & Proof DoS** | Uncapped append-only logs or arbitrary-length inclusion/consistency proofs allow memory exhaustion attacks. | Enforced fail-closed `MaxLeaves = 1,048,576` ($2^{20}$, `~64 MiB` peak) and `maxProofHashes = 64` verifier cap; rejected truncated and over-long proofs. |
| **F8** | **Cross-Platform Barrier Portability (`macOS` vs `Linux`)** | POSIX `pthread_barrier_t` is absent on macOS Darwin, breaking multi-core C11 benchmarks on Apple Silicon. | Implemented a clean portable `start_barrier_t` using standard `pthread_mutex_t` + dual `pthread_cond_t` (`ready_cv`/`go_cv`), ensuring synchronized multi-core start clocks on both macOS and Linux. |
