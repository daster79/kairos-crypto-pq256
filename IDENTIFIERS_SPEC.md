# Kairos Key ID & Canonical Cryptographic Wire Specification (`v2`)

**License:** MIT (`SPDX-License-Identifier: MIT`)
**Status:** Normative Reference Specification (`kairos-crypto-pq256` v0.1.0)
**Target Runtimes:** Go 1.24+, ISO C11, ISO C++20, Node.js 20+ / TypeScript, Rust, Java 21+

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, and **MAY** in this document are to be interpreted as described in RFC 2119.

---

## 1. NIST P-256 (`secp256r1`) Domain Parameters

All classical signing, identity interchange, and hybrid ECDH operations use the NIST P-256 prime curve ($E(\mathbb{F}_p): y^2 \equiv x^3 + ax + b \pmod p$) per NIST FIPS 186-5 and SEC 1 v2.0:

| Parameter | Hexadecimal Value (Big-Endian) |
| --- | --- |
| Prime modulus $p$ | `ffffffff00000001000000000000000000000000ffffffffffffffffffffffff` |
| Curve coefficient $a = p - 3$ | `ffffffff00000001000000000000000000000000fffffffffffffffffffffffc` |
| Curve coefficient $b$ | `5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b` |
| Base point order $n$ | `ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551` |
| Half order $\lfloor n / 2 \rfloor$ | `7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8` |
| Square-root exponent $(p + 1) / 4$ | `3fffffffc0000000400000000000000000000000400000000000000000000000` |

Because $p \equiv 3 \pmod 4$, modular square roots in $\mathbb{F}_p$ admit the closed-form exponentiation $y = z^{(p+1)/4} \bmod p$ whenever $z$ is a quadratic residue modulo $p$.

---

## 2. Canonical Public Key Identifiers (`Kairos Key ID Spec v2`)

A single NIST P-256 verification key $(x, y) \in [0, p-1]^2$ has **two** normative, bijective string representations to preserve wire compatibility across ecosystems without ambiguity:

| Identifier Format | Raw Binary Layout | Raw Size | Text Encoding | Exact Text Length | Prefix |
| --- | --- | --- | --- | --- | --- |
| **`v2PublicKeyId`** | `0x04 \|\| be32(x) \|\| be32(y)` (Uncompressed SEC 1) | `65 B` | Unpadded `base64url` (RFC 4648 §5, no `=`) | **87 chars** | `B` (`0x04` top 6 bits = `000001`) |
| **`compressedSec1Hex`** | `(0x02 \| (y & 1)) \|\| be32(x)` (Compressed SEC 1) | `33 B` | Strict lowercase hex (`[0-9a-f]`) | **66 chars** | `02` (even $y$) or `03` (odd $y$) |

### 2.1 Derivation: `v2PublicKeyId` $\to$ `compressedSec1Hex`

1. Verify `len(v2PublicKeyId) == 87` and every character matches `[A-Za-z0-9_-]`.
2. Decode strictly as unpadded base64url into `raw[65]`.
3. Re-encode `raw` as unpadded base64url and assert byte-for-byte string equality with the input (rejects non-zero trailing pad bits, e.g., final char `J` instead of `I` for the same 65 bytes).
4. Assert `raw[0] == 0x04`.
5. Parse $x = \text{be32}(raw[1..32])$ and $y = \text{be32}(raw[33..64])$.
6. Assert $0 \le x < p$, $0 \le y < p$, and $y^2 \equiv x^3 + ax + b \pmod p$.
7. Emit `prefix = (y & 1) ? 0x03 : 0x02` followed by `be32(x)`, lowercase hex-encoded (66 chars).

### 2.2 Derivation: `compressedSec1Hex` $\to$ `v2PublicKeyId`

1. Verify `len(compressedSec1Hex) == 66`, prefix is `"02"` or `"03"`, and every character matches `[0-9a-f]` (uppercase hex, whitespace, and `04`/`06`/`07`/`00` prefixes **MUST** be rejected).
2. Decode hex into `raw[33]` and parse $x = \text{be32}(raw[1..32])$.
3. Assert $0 \le x < p$.
4. Compute $\text{rhs} = (x^3 + ax + b) \bmod p$ and candidate root $y = \text{rhs}^{(p+1)/4} \bmod p$.
5. Assert $y^2 \bmod p = \text{rhs}$ (rejects $x$-coordinates with no curve point).
6. Let $\text{wantOdd} = (raw[0] == 0\text{x}03) ? 1 : 0$. If $(y \bmod 2) \ne \text{wantOdd}$, set $y \leftarrow p - y$.
7. Assert $(x, y)$ satisfies the curve equation and re-encoding matches the original 66-char string.
8. Construct `unc[65] = 0x04 || be32(x) || be32(y)` and encode as 87-char unpadded `base64url`.

### 2.3 Mandatory Rejection Vectors

Implementations **MUST** reject all of the following invalid encodings:

- **Compressed hex:** uppercase hex (`02CC...`), truncated (`<66`), trailing whitespace/newline, non-hex chars, uncompressed prefix (`04...`), point at infinity (`00`), out-of-range $x \ge p$ (`02ffff...ffff`), or non-residue $x$.
- **`v2PublicKeyId`:** `=` padding (`88` chars), non-zero trailing base64url bits, standard base64 alphabet (`+`, `/`), hybrid SEC 1 prefix (`0x06`/`0x07`, leading char `Bs...`), compressed SEC 1 (`44` chars), point at infinity (`AA`), off-curve coordinates (`BAAA...`), or coordinates $\ge p$.

---

## 3. Canonical Low-S NIST P-256 ECDSA Signatures

### 3.1 Domain-Separated Signing Digest

Every ECDSA signature is bound to a non-empty, NUL-free UTF-8 domain label `domain`:

$$d = \text{SHA-256}\big(\text{UTF8}(\text{domain}) \;\|\; \texttt{0x00} \;\|\; \text{payload}\big)$$

- `domain` **MUST NOT** be empty (`""`) and **MUST NOT** contain byte `0x00` (prevents domain/payload boundary ambiguity).

### 3.2 Canonical Low-S Normalization & Wire Format

Given ECDSA signature integers $(r, s)$ over digest $d$:

1. If $s > \lfloor n/2 \rfloor$, normalize $s \leftarrow n - s$.
2. Serialize raw IEEE P1363 fixed-width 64-byte form: `sig64 = be32(r) || be32(s)`.
3. Encode `sig64` as **86-character unpadded `base64url`** (`ceil(64 * 8 / 6) = 86` chars, 4 zero pad bits).

### 3.3 Fail-Closed Verification Rules

`VerifyLowS(domain, payload, v2PublicKeyId, signatureB64)` **MUST** return `false` unless ALL conditions hold:

1. `domain` is non-empty and contains no `0x00` byte.
2. `v2PublicKeyId` passes §2.1 validation.
3. `len(signatureB64) == 86`, decodes strictly to 64 bytes, and re-encodes identically to `signatureB64`.
4. $1 \le r < n$ and **$1 \le s \le \lfloor n/2 \rfloor$** (strictly rejecting malleable high-$S$ twin $(r, n-s)$).
5. Standard NIST P-256 ECDSA verification of $(r, s)$ succeeds on $d = \text{SHA-256}(\text{domain} \,\|\, \texttt{0x00} \,\|\, \text{payload})$.

---

## 4. `uint32be` Canonical Transcript Framing (Anti-Injection)

Concatenating variable-length strings with a delimiter (e.g., `a + "|" + b`) is vulnerable to delimiter injection when any field contains `"|"` (or requires ad-hoc forbidden-character filters). Kairos enforces unambiguous length-prefixed framing for all multi-field cryptographic inputs:

$$\text{Frame}(f_0, f_1, \dots, f_{k-1}) = \big\|_{i=0}^{k-1} \Big( \text{uint32be}(\text{len}(f_i)) \;\|\; f_i \Big)$$

- Each field length is encoded as a 4-byte unsigned big-endian integer ($0 \le \text{len}(f_i) \le 2^{32}-1$).
- **Theorem (Injectivity):** For any two finite tuples of byte strings $A = (a_0, \dots, a_{m-1})$ and $B = (b_0, \dots, b_{n-1})$, $\text{Frame}(A) = \text{Frame}(B) \iff (m = n \land \forall i,\; a_i = b_i)$.
  *Proof:* By induction on the prefix offset. The first 4 bytes uniquely determine $\text{len}(a_0) = \text{len}(b_0)$, which fixes the exact slice $a_0 = b_0$ and the unique offset $4 + \text{len}(a_0)$ of the next field; empty remaining slice terminates iff $m = n$. $\square$

Example collision elimination (verified in `vectors/crypto_test_vectors.json`):
- `Frame("ab", "c")` = `0000000261620000000163`
- `Frame("a", "bc")` = `0000000161000000026263`
- `Frame("a|b", "c")` = `00000003617c620000000163`
- `Frame("a", "b|c")` = `000000016100000003627c63`

---

## 5. Quantum-256 Hybrid Post-Quantum Envelope Wire Specification

**Suite Identifier:** `ML-KEM-1024+ECDH-P256+SHA3-256+AES-256-GCM+Kairos-LowS`

### 5.1 Primitive Component Sizes

| Component | Standard | Raw Bytes | Unpadded `base64url` Chars |
| --- | --- | --- | --- |
| ML-KEM-1024 Encapsulation Key (`ek`) | NIST FIPS 203 (Cat. 5) | `1,568 B` | `2,091` |
| ML-KEM-1024 Ciphertext (`ct_kem`) | NIST FIPS 203 (Cat. 5) | `1,568 B` | `2,091` |
| ML-KEM-1024 Shared Secret (`ss_pq`) | NIST FIPS 203 | `32 B` | *(never on wire)* |
| ECDH-P256 Uncompressed Public Key (`eph_pub`) | SEC 1 v2.0 / FIPS 186-5 | `65 B` | `87` |
| ECDH-P256 Shared Secret (`ss_cl`) | SP 800-56A Rev. 3 | `32 B` | *(never on wire)* |
| Recipient Key Hash (`recip_hash`) | FIPS 202 SHA3-256 | `32 B` | `43` |
| AES-256-GCM Nonce (`iv12`) | NIST SP 800-38D | `12 B` | `16` |
| AES-256-GCM Authentication Tag | NIST SP 800-38D | `16 B` | *(appended to ciphertext)* |
| Sender `v2PublicKeyId` | Kairos Key ID v2 | `65 B` | `87` |
| Envelope Low-S Signature (`sig`) | Kairos Low-S P-256 | `64 B` | `86` |

Total fixed cryptographic binary overhead per sealed envelope (excluding JSON keys and AAD):
$$32 + 65 + 1568 + 12 + 16 + 65 + 64 = 1{,}822\text{ B} \quad (2{,}431\text{–}2{,}432\text{ base64url chars before JSON framing})$$

### 5.2 Recipient Key Hash Derivation

$$H_{\text{recip}} = \text{SHA3-256}\Big(\text{Frame}\big(\texttt{"kairos/quantum256/recipient-id/v2"},\; \text{ek}_{1568},\; \text{ecdh\_pub}_{65}\big)\Big)$$

### 5.3 Hybrid KEM Combiner (SP 800-227 / X-Wing Style)

$$K_{\text{aead}} = \text{SHA3-256}\Big(\text{Frame}\big(\texttt{"kairos/quantum256/hybrid-kdf/v2"},\; ss_{\text{pq}},\; ss_{\text{cl}},\; ct_{\text{kem}},\; \text{eph\_pub},\; H_{\text{recip}},\; \text{sender\_id},\; \text{aad}\big)\Big)$$

All intermediate secret slices (`ss_pq`, `ss_cl`, `K_aead`, and the framed KDF input buffer) **MUST** be zeroized before returning from Seal/Open.

### 5.4 Envelope JSON Schema & Signing Transcript

```json
{
  "suite": "ML-KEM-1024+ECDH-P256+SHA3-256+AES-256-GCM+Kairos-LowS",
  "sender_public_key_id": "<87-char v2PublicKeyId>",
  "recipient_key_hash_b64": "<43-char base64url of 32B H_recip>",
  "ephemeral_ecdh_pub_b64": "<87-char base64url of 65B eph_pub>",
  "mlkem1024_ciphertext_b64": "<2091-char base64url of 1568B ct_kem>",
  "nonce12_b64": "<16-char base64url of 12B iv12>",
  "ciphertext_b64": "<base64url of ciphertext || 16B GCM tag>",
  "aad": "<UTF-8 associated authenticated data>",
  "signature_low_s_b64": "<86-char base64url Low-S P-256 signature>"
}
```

The sender signs:
$$T_{\text{env}} = \text{Frame}\big(\text{suite},\; \text{sender\_public\_key\_id},\; \text{recipient\_key\_hash\_b64},\; \text{ephemeral\_ecdh\_pub\_b64},\; \text{mlkem1024\_ciphertext\_b64},\; \text{nonce12\_b64},\; \text{ciphertext\_b64},\; \text{aad}\big)$$
under signing domain `kairos/quantum256/envelope-sig/v2`.

### 5.5 Fail-Closed Decryption Order (`OpenQuantum256`)

Receivers **MUST** execute checks strictly in this order (authenticating sender before decapsulation):
1. Reject nil recipient keys/envelope or empty `expectedSenderPublicKeyId`.
2. Assert exact `env.suite == Quantum256SuiteName`.
3. Constant-time compare `env.sender_public_key_id == expectedSenderPublicKeyId`.
4. Strictly decode `recipient_key_hash_b64` (32 B) and constant-time compare against local $H_{\text{recip}}$.
5. Verify canonical Low-S signature over `T_env` under `kairos/quantum256/envelope-sig/v2`.
6. Strictly decode `mlkem1024_ciphertext_b64` (1,568 B) and decapsulate `ss_pq`.
7. Strictly decode `ephemeral_ecdh_pub_b64` (65 B), validate on-curve P-256, and compute `ss_cl`.
8. Strictly decode `nonce12_b64` (12 B) and `ciphertext_b64` ($\ge 16$ B).
9. Derive $K_{\text{aead}}$, decrypt and authenticate via AES-256-GCM with AAD, and zeroize all secrets.

---

## 6. Deterministic SHA-256 Anti-Sybil Audit Bucketing

To make randomized job audit selection independently reproducible by any observer without coordinator equivocation or delimiter-injection:

$$D = \text{SHA-256}\Big(\text{Frame}\big(\texttt{"kairos/audit-bucket/v2"},\; \text{namespace},\; \text{genesis\_id},\; \text{job\_id},\; \text{worker\_id},\; \text{epoch\_entropy}\big)\Big)$$

$$\text{bucket} = \text{uint64be}(D[0..7]) \bmod 10000 \in [0, 9999]$$

A job is audited iff $\text{bucket} < \text{rate\_bps}$ (with $\text{rate\_bps} \in [0, 10000]$).

**Exact Modulo-Bias Bound:** Since $2^{64} = 1{,}844{,}674{,}407{,}370{,}955 \times 10{,}000 + 1{,}616$, buckets $0..1615$ have $q+1$ preimages and buckets $1616..9999$ have $q$ preimages where $q = \lfloor 2^{64}/10000 \rfloor$. The relative probability deviation between any two buckets is bounded by:
$$\frac{1}{q} = \frac{1}{1{,}844{,}674{,}407{,}370{,}955} \approx 5.421 \times 10^{-16}$$
and the total variation distance from the exact discrete uniform distribution on $[0, 10000)$ is $\frac{1616 \cdot (10000 - 1616)}{10000 \cdot 2^{64}} \approx 7.34 \times 10^{-17}$, which is statistically indistinguishable from exact uniformity for all physically realizable sample sizes.

---

## 7. RFC 6962 / RFC 9162 Tamper-Evident Merkle Audit Trees

### 7.1 Domain-Separated Hash Functions

- **Empty Tree Root:** $\text{MTH}(\{\}) = \text{SHA-256}(\text{""}) = \texttt{e3b0c442...7852b855}$.
- **Leaf Hash:** $\text{HashLeaf}(d) = \text{SHA-256}(\texttt{0x00} \,\|\, d)$.
- **Interior Node Hash:** $\text{HashNode}(L, R) = \text{SHA-256}(\texttt{0x01} \,\|\, L \,\|\, R)$ where $|L| = |R| = 32\text{ B}$.
- **Merkle Tree Head (MTH):** For $n > 1$ leaves, let $k = 2^{\lfloor \log_2(n-1) \rfloor}$ be the largest power of two strictly less than $n$:
  $$\text{MTH}(D[0..n]) = \text{HashNode}\big(\text{MTH}(D[0..k]),\; \text{MTH}(D[k..n])\big)$$

Because every leaf preimage begins with `0x00` and every interior node preimage begins with `0x01`, a single leaf cannot forge an interior node hash even if its payload is $L \| R$ or $\texttt{0x01} \| L \| R$.

### 7.2 Structured Audit Entry Canonical Serialization

`AuditEntry` records are canonically framed prior to `HashLeaf`:
$$\text{CanonicalBytes}(e) = \text{Frame}\big(\texttt{"kairos/merkle-entry/v1"},\; \text{type},\; \text{uint64be}(\text{timestamp\_unix}),\; \text{subject\_id},\; \text{payload}\big)$$

### 7.3 Signed Tree Head (STH) Binary Transcript

The STH commits to `(TreeSize, RootHash, TimestampUnix)` via a fixed 48-byte binary transcript signed under domain `kairos/merkle-sth/v1` with canonical Low-S P-256 ECDSA:
$$T_{\text{STH}} = \text{uint64be}(\text{TreeSize}) \;\|\; \text{RootHash}_{32} \;\|\; \text{uint64be}(\text{TimestampUnix})$$

### 7.4 Exact Complexity, Proof Size & Memory Bounds ($N = 1{,}000{,}000$)

- **Complete subtree node storage across levels $0..\lfloor \log_2 N \rfloor$:**
  $$S(N) = \sum_{h=0}^{\lfloor \log_2 N \rfloor} \left\lfloor \frac{N}{2^h} \right\rfloor = 2N - \text{popcount}(N)$$
  For $N = 1{,}000{,}000$ ($2^{19}+2^{18}+2^{17}+2^{16}+2^{14}+2^9+2^6$, $\text{popcount} = 7$):
  $$S(1{,}000{,}000) = 1{,}999{,}993 \text{ hashes} \times 32\text{ B} = 63{,}999{,}776\text{ B} = 61.035\text{ MiB}$$
- **Fail-closed capacity cap:** $N_{\max} = 2^{20} = 1{,}048{,}576$ leaves ($S(2^{20}) = 2{,}097{,}151$ hashes $= 63.99997\text{ MiB}$).
- **Inclusion proof size:** At most $\lceil \log_2 N \rceil$ hashes. For $N = 1{,}000{,}000$, $\lceil \log_2(1{,}000{,}000) \rceil = 20$ hashes $\times 32\text{ B} = \mathbf{640\text{ B}}$ maximum proof payload.
- **Consistency proof size:** At most $\lceil \log_2 N \rceil + 1$ hashes ($21 \times 32\text{ B} = \mathbf{672\text{ B}}$ max for $N = 1{,}000{,}000$).
- **Anti-DoS verifier cap:** Proofs exceeding `64` hashes (`2,048 B`, sufficient for $2^{63}$ leaves) **MUST** be rejected immediately.

---

## 8. Cross-Language Test Vectors

Normative machine-readable test vectors covering FIPS 180-4 SHA-256 KATs, bidirectional P-256 Key ID interchange & Low-S signatures, `uint32be` framing, deterministic audit buckets, RFC 6962 Merkle roots/proofs, and Quantum-256 SHA3-256 KDF outputs are published in [vectors/crypto_test_vectors.json](vectors/crypto_test_vectors.json) and verified simultaneously across Go, C11, C++20, and Node.js via `bash scripts/verify_all.sh`.
