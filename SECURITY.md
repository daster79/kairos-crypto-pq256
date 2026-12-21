# Security Policy

## Supported Versions

| Version | Supported | Notes |
| ------- | --------- | ----- |
| `0.1.x` (`main`) | Yes | Active reference implementation and specification |

## Cryptographic Security Invariants

`kairos-crypto-pq256` enforces the following fail-closed invariants across its reference implementations:

1. **Hybrid Post-Quantum Confidentiality (`Quantum-256`):** Combines NIST FIPS 203 `ML-KEM-1024` (NIST Category 5) with classical `ECDH-P256` through a length-prefixed `SHA3-256` (NIST FIPS 202) KEM combiner binding both shared secrets, both ciphertexts/ephemeral keys, the recipient key hash, the sender key identifier, and Associated Authenticated Data (AAD). Confidentiality holds provided *either* ML-KEM-1024 or ECDH-P256 remains unbroken.
2. **Mandatory Sender Pinning & Sign-Before-Decapsulate:** `OpenQuantum256` requires a non-empty `expectedSenderPublicKeyID` compared in constant time (`subtle.ConstantTimeCompare`), checks `RecipientKeyHash` in constant time, and verifies the canonical Low-S sender signature *before* running decapsulation or AEAD decryption.
3. **Zero Signature Malleability (Canonical Low-S):** All NIST P-256 ECDSA signatures normalize $s \le \lfloor n/2 \rfloor$ during signing and strictly reject high-$S$ signatures ($s > \lfloor n/2 \rfloor$), non-canonical base64url padding/trailing bits, empty or NUL-containing domains, and off-curve public keys.
4. **Canonical Encoding & Anti-Injection Framing:** Multi-field cryptographic transcripts and KDF inputs use unambiguous `uint32be` length-prefixed encoding, eliminating delimiter-collision attacks across Go, C11, C++20, Rust, Java, and TypeScript.
5. **Second-Preimage-Resistant Merkle Trees:** RFC 6962 / RFC 9162 domain tags (`0x00` for leaves, `0x01` for interior nodes) prevent forging an interior node hash as a leaf payload. Inclusion and consistency proof verifiers bound proof length (`<= 64` hashes) and reject truncated, over-long, or 1-bit-mutated proofs.
6. **Memory Hygiene & DoS Bounds:** Session shared secrets, derived 256-bit AEAD keys, and KDF input buffers are explicitly cleared (`clear(...)`) before returning. The in-memory `MerkleAuditLog` enforces a hard `MaxLeaves = 1,048,576` ($2^{20}$) cap to fail closed before unbounded heap growth.

## Scope & Known Non-Goals

- **Side-channel resistance in educational/portable scalar C11:** `kairos_sha256_compress_scalar` and `kairos_sha256_compress_hw` compute public/non-secret or high-throughput SHA-256 digests with fixed data-independent control flow and no secret-dependent table lookups (all `K256` accesses are index-sequential). However, Go `math/big` operations used in `FromCompressedHex` (public key decompression) and `SignLowS` `s`-normalization operate on public points or post-signature scalars; ECDSA signing itself delegates scalar multiplication to Go's standard library constant-time `crypto/ecdsa` (P-256 assembly on amd64/arm64).
- **Post-quantum signatures:** Quantum-256 provides post-quantum *confidentiality* (mitigating harvest-now-decrypt-later attacks) paired with classical P-256 Low-S authentication for compact cross-language identity compatibility. Adding a hybrid ML-DSA (FIPS 204) signature profile is tracked for a future v3 envelope revision.
- **No external cryptographic audit claim:** This is an open-source reference library and specification. Perform an independent cryptographic audit appropriate to your threat model before deploying in regulated or safety-critical systems.

## Reporting a Vulnerability

Please **do not** disclose cryptographic or memory-safety vulnerabilities in public issues prior to coordinated triage.

Report vulnerabilities privately to the maintainers with:

- Affected component (`go/`, `c11-hw-sha256/`, `cpp20-merkle/`, or `IDENTIFIERS_SPEC.md`)
- Minimal reproducible proof-of-concept or failing test vector
- Impact assessment (confidentiality, integrity, malleability, DoS, or memory safety)

We aim to acknowledge reports within 48 hours and publish a verified fix along with a regression test vector.
