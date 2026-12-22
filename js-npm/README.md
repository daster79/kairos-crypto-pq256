# `kairos-crypto-pq256` (Node.js / TypeScript Reference Package)

Zero-dependency MIT-licensed JavaScript/TypeScript reference implementation of the **Kairos Rails Cryptography PQ-256** cross-language primitives using only Node.js built-in `node:crypto` (Node 20+).

## Features

- **Kairos Key ID v2 Bidirectional Derivation:** Strict on-curve conversion between 87-char unpadded base64url `v2PublicKeyId` (65-byte uncompressed SEC1 NIST P-256) and 66-char lowercase hexadecimal compressed SEC1 (`02`/`03` prefix).
- **Canonical Low-S NIST P-256 ECDSA:** Domain-separated `SHA-256(domain || 0x00 || payload)` signing & verification enforcing $1 \le s \le \lfloor n/2 \rfloor$ and rejecting malleable High-S signatures, non-canonical base64url, and NUL-byte domains.
- **Anti-Injection `uint32be` Canonical Framing:** `frameTranscript` / `unframeTranscript` eliminating delimiter-collision attacks across Go, C11, C++20, Rust, Java 21, and TypeScript.
- **Deterministic SHA-256 Anti-Sybil Audit Bucketing:** `deterministicAuditBucketBps` over `kairos/audit-bucket/v2` returning `[0, 10000)`.
- **Quantum-256 Hybrid KDF Helpers:** `computeRecipientKeyHash` and `deriveHybrid256Key` using FIPS 202 `SHA3-256`.
- **RFC 6962 / RFC 9162 Merkle Audit Engine:** `hashLeaf` (`0x00 || leaf`), `hashNode` (`0x01 || L || R`), `MerkleAuditLog`, `verifyInclusionProof`, and `verifyConsistencyProof`.

## Install

```bash
npm install kairos-crypto-pq256
```

## Quick Start (TypeScript / ESM)

```ts
import {
  fromCompressedHex,
  verifyLowS,
  frameTranscript,
  MerkleAuditLog,
  verifyInclusionProof,
  type PublicIdentity,
  type InclusionProof,
} from "kairos-crypto-pq256";

const pub: PublicIdentity = fromCompressedHex(
  "02cc6e4197344fd7b7a1bd907e1f7225cdde8630d2da6f2fce009697948fee8fcb"
);
console.log(pub.v2PublicKeyId);
// BMxuQZc0T9e3ob2Qfh9yJc3ehjDS2m8vzgCWl5SP7o_LABxK3btdX6BTRDGBP14V8uHkqVpQovTMlisq5hC-WuI

const log = new MerkleAuditLog();
log.append("event-0");
log.append("event-1");
const proof: InclusionProof = log.generateInclusionProof(0, 2);
console.log(verifyInclusionProof(proof, "event-0", log.root())); // true
```

## Run Tests

```bash
npm test
```

## License

MIT — see [LICENSE](./LICENSE).
