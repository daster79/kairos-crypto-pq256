// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Rails Cryptography Contributors
//
// Zero-dependency Node.js (20+) ESM implementation of Kairos Key ID v2,
// Canonical P-256 Low-S ECDSA, uint32be anti-injection framing, deterministic
// SHA-256 anti-Sybil audit bucketing, Quantum-256 SHA3-256 hybrid KDF,
// and RFC 6962 / RFC 9162 Merkle audit trees.

import crypto from "node:crypto";

// NIST P-256 (secp256r1) curve constants (FIPS 186-5 / SEC 1 v2.0)
export const P256_P =
  0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
export const P256_A = P256_P - 3n;
export const P256_B =
  0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
export const P256_N =
  0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
export const P256_HALF_N = P256_N >> 1n;
const P256_SQRT_EXP = (P256_P + 1n) >> 2n; // (p + 1) / 4 since p == 3 (mod 4)

export const AUDIT_BUCKET_BPS_DENOMINATOR = 10_000n;
export const AUDIT_BUCKET_DOMAIN = "kairos/audit-bucket/v2";
export const QUANTUM256_SUITE_NAME =
  "ML-KEM-1024+ECDH-P256+SHA3-256+AES-256-GCM+Kairos-LowS";
export const QUANTUM256_KDF_DOMAIN = "kairos/quantum256/hybrid-kdf/v2";
export const QUANTUM256_SIG_DOMAIN = "kairos/quantum256/envelope-sig/v2";
export const QUANTUM256_RECIPIENT_DOMAIN = "kairos/quantum256/recipient-id/v2";

export const MERKLE_LEAF_PREFIX = 0x00;
export const MERKLE_NODE_PREFIX = 0x01;
export const MAX_LEAVES = 1_048_576;
const MAX_PROOF_HASHES = 64;

const STRICT_BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const STRICT_COMPRESSED_HEX_RE = /^0[23][0-9a-f]{64}$/;

function toBytes(input) {
  if (Buffer.isBuffer(input)) return input;
  if (input instanceof Uint8Array) return Buffer.from(input.buffer, input.byteOffset, input.byteLength);
  if (typeof input === "string") return Buffer.from(input, "utf8");
  throw new TypeError("kairos pq256: expected string, Buffer, or Uint8Array");
}

function toBase64Url(buf) {
  return Buffer.from(buf).toString("base64url");
}

function decodeStrictBase64Url(str, expectedBytes) {
  if (typeof str !== "string" || str.length === 0 || !STRICT_BASE64URL_RE.test(str)) {
    throw new Error("kairos pq256: invalid base64url characters or padding");
  }
  const buf = Buffer.from(str, "base64url");
  if (buf.toString("base64url") !== str) {
    throw new Error("kairos pq256: noncanonical base64url encoding (trailing bits)");
  }
  if (expectedBytes !== undefined && buf.length !== expectedBytes) {
    throw new Error(`kairos pq256: expected ${expectedBytes} bytes, got ${buf.length}`);
  }
  return buf;
}

function bytesToBigInt(buf) {
  let acc = 0n;
  for (let i = 0; i < buf.length; i++) {
    acc = (acc << 8n) | BigInt(buf[i]);
  }
  return acc;
}

function bigIntToFixed32(v) {
  if (v < 0n) {
    throw new Error("kairos pq256: coordinate must be non-negative");
  }
  const hex = v.toString(16);
  if (hex.length > 64) {
    throw new Error("kairos pq256: coordinate exceeds 32 bytes");
  }
  return Buffer.from(hex.padStart(64, "0"), "hex");
}

function modPow(base, exp, mod) {
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % mod;
    }
    e >>= 1n;
    b = (b * b) % mod;
  }
  return result;
}

/**
 * Checks whether (x, y) lies in [0, p-1]^2 and satisfies y^2 == x^3 - 3x + b (mod p).
 */
export function isOnP256Curve(x, y) {
  if (typeof x !== "bigint" || typeof y !== "bigint") return false;
  if (x < 0n || x >= P256_P || y < 0n || y >= P256_P) return false;
  const lhs = (y * y) % P256_P;
  const rhs = (modPow(x, 3n, P256_P) + P256_A * x + P256_B) % P256_P;
  const normRhs = (rhs + P256_P) % P256_P;
  return lhs === normRhs;
}

function buildPublicIdentity(x, y) {
  if (!isOnP256Curve(x, y)) {
    throw new Error("kairos pq256: point not on NIST P-256 curve");
  }
  const x32 = bigIntToFixed32(x);
  const y32 = bigIntToFixed32(y);

  const uncompressed65 = Buffer.allocUnsafe(65);
  uncompressed65[0] = 0x04;
  x32.copy(uncompressed65, 1);
  y32.copy(uncompressed65, 33);

  const compressed33 = Buffer.allocUnsafe(33);
  compressed33[0] = (y & 1n) === 1n ? 0x03 : 0x02;
  x32.copy(compressed33, 1);

  const keyObject = crypto.createPublicKey({
    key: {
      kty: "EC",
      crv: "P-256",
      x: toBase64Url(x32),
      y: toBase64Url(y32),
    },
    format: "jwk",
  });

  return Object.freeze({
    x,
    y,
    compressed33: Uint8Array.from(compressed33),
    uncompressed65: Uint8Array.from(uncompressed65),
    compressedSec1Hex: compressed33.toString("hex"),
    v2PublicKeyId: toBase64Url(uncompressed65),
    keyObject,
  });
}

/**
 * Imports a canonical 66-char lowercase compressed SEC1 NIST P-256 key (02/03 prefix),
 * decompresses y = (x^3 - 3x + b)^((p+1)/4) mod p, and validates on-curve membership.
 */
export function fromCompressedHex(value) {
  if (typeof value !== "string" || !STRICT_COMPRESSED_HEX_RE.test(value)) {
    throw new Error("kairos pq256: compressed SEC1 hex must be 66 lowercase hex chars starting with 02 or 03");
  }
  const raw = Buffer.from(value, "hex");
  const x = bytesToBigInt(raw.subarray(1, 33));
  if (x >= P256_P) {
    throw new Error("kairos pq256: x coordinate out of P-256 field range");
  }
  const rhs = ((modPow(x, 3n, P256_P) + P256_A * x + P256_B) % P256_P + P256_P) % P256_P;
  let y = modPow(rhs, P256_SQRT_EXP, P256_P);
  if ((y * y) % P256_P !== rhs) {
    throw new Error("kairos pq256: compressed x coordinate has no square root on NIST P-256");
  }
  const wantOdd = raw[0] === 0x03 ? 1n : 0n;
  if ((y & 1n) !== wantOdd) {
    y = P256_P - y;
  }
  const pub = buildPublicIdentity(x, y);
  if (pub.compressedSec1Hex !== value) {
    throw new Error("kairos pq256: noncanonical compressed SEC1 encoding");
  }
  return pub;
}

/**
 * Imports a canonical 87-char unpadded base64url Kairos Key ID v2 (65-byte uncompressed SEC1).
 */
export function fromV2PublicKeyID(value) {
  if (typeof value !== "string" || value.length !== 87) {
    throw new Error("kairos pq256: v2PublicKeyId must be exactly 87 unpadded base64url chars");
  }
  const raw = decodeStrictBase64Url(value, 65);
  if (raw[0] !== 0x04) {
    throw new Error("kairos pq256: v2PublicKeyId must start with uncompressed SEC1 tag 0x04");
  }
  const x = bytesToBigInt(raw.subarray(1, 33));
  const y = bytesToBigInt(raw.subarray(33, 65));
  return buildPublicIdentity(x, y);
}

/**
 * Generates a fresh NIST P-256 signing identity with canonical v2PublicKeyId and compressedSec1Hex.
 */
export function generateIdentity() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  const jwk = publicKey.export({ format: "jwk" });
  const x = bytesToBigInt(Buffer.from(jwk.x, "base64url"));
  const y = bytesToBigInt(Buffer.from(jwk.y, "base64url"));
  const pub = buildPublicIdentity(x, y);
  return Object.freeze({
    privateKey,
    publicIdentity: pub,
    v2PublicKeyId: pub.v2PublicKeyId,
    compressedSec1Hex: pub.compressedSec1Hex,
  });
}

function validateDomain(domain) {
  if (typeof domain !== "string" || domain.length === 0 || domain.includes("\0")) {
    throw new Error("kairos pq256: signing domain must be non-empty and must not contain NUL bytes");
  }
}

function domainMessageBytes(domain, payload) {
  validateDomain(domain);
  return Buffer.concat([Buffer.from(domain, "utf8"), Buffer.from([0x00]), toBytes(payload)]);
}

/**
 * Computes SHA-256(domain || 0x00 || payload) for domain-separated signing.
 */
export function sha256DomainDigest(domain, payload) {
  return crypto.createHash("sha256").update(domainMessageBytes(domain, payload)).digest();
}

function assertP256KeyObject(keyObj, expectedType) {
  if (
    keyObj?.type !== expectedType ||
    keyObj.asymmetricKeyType !== "ec" ||
    keyObj.asymmetricKeyDetails?.namedCurve !== "prime256v1"
  ) {
    throw new TypeError(
      `kairos pq256: expected NIST P-256 (prime256v1) ${expectedType} KeyObject`
    );
  }
}

/**
 * Signs SHA-256(domain || 0x00 || payload) with NIST P-256 ECDSA, normalizes s into low-S form
 * (1 <= s <= floor(n/2)), and returns 86 unpadded base64url chars of IEEE P1363 (r || s).
 */
export function signLowS(domain, payload, privateKey) {
  assertP256KeyObject(privateKey, "private");
  const msg = domainMessageBytes(domain, payload);
  const raw = crypto.sign("sha256", msg, {
    key: privateKey,
    dsaEncoding: "ieee-p1363",
  });
  if (raw.length !== 64) {
    throw new Error("kairos pq256: unexpected P-256 IEEE P1363 signature length");
  }
  const r = bytesToBigInt(raw.subarray(0, 32));
  let s = bytesToBigInt(raw.subarray(32, 64));
  if (s > P256_HALF_N) {
    s = P256_N - s;
  }
  const out = Buffer.concat([bigIntToFixed32(r), bigIntToFixed32(s)]);
  return toBase64Url(out);
}

/**
 * Verifies a canonical 86-char low-S P-256 signature over SHA-256(domain || 0x00 || payload).
 * Strictly rejects high-S signatures (s > floor(n/2)), empty/NUL domains, non-P-256 keys, and off-curve keys.
 */
export function verifyLowS(domain, payload, publicKeyOrV2Id, signatureB64) {
  try {
    validateDomain(domain);
    if (typeof signatureB64 !== "string" || signatureB64.length !== 86) {
      return false;
    }
    const pub =
      typeof publicKeyOrV2Id === "string"
        ? fromV2PublicKeyID(publicKeyOrV2Id)
        : publicKeyOrV2Id;
    const keyObj = pub?.keyObject;
    assertP256KeyObject(keyObj, "public");
    const raw = decodeStrictBase64Url(signatureB64, 64);
    const r = bytesToBigInt(raw.subarray(0, 32));
    const s = bytesToBigInt(raw.subarray(32, 64));
    if (r <= 0n || r >= P256_N || s <= 0n || s > P256_HALF_N) {
      return false;
    }
    const msg = domainMessageBytes(domain, payload);
    return crypto.verify(
      "sha256",
      msg,
      { key: keyObj, dsaEncoding: "ieee-p1363" },
      raw
    );
  } catch {
    return false;
  }
}

/**
 * Converts a canonical low-S signature into its malleable high-S twin (r, n - s) for regression tests.
 */
export function makeMalleableHighS(signatureB64) {
  if (typeof signatureB64 !== "string" || signatureB64.length !== 86) {
    throw new Error("kairos pq256: invalid canonical signature length");
  }
  const raw = decodeStrictBase64Url(signatureB64, 64);
  const s = bytesToBigInt(raw.subarray(32, 64));
  if (s <= 0n || s > P256_HALF_N) {
    throw new Error("kairos pq256: signature is not in canonical low-S form");
  }
  const highS = P256_N - s;
  return toBase64Url(Buffer.concat([raw.subarray(0, 32), bigIntToFixed32(highS)]));
}

/**
 * Encodes an ordered list of fields with unambiguous uint32be length prefixes:
 * uint32be(len(f_0)) || f_0 || uint32be(len(f_1)) || f_1 || ...
 */
export function frameTranscript(...fields) {
  const parts = [];
  for (const field of fields) {
    const buf = toBytes(field);
    if (buf.length > 0xffffffff) {
      throw new RangeError("kairos pq256: field exceeds uint32 maximum length");
    }
    const lenBuf = Buffer.allocUnsafe(4);
    lenBuf.writeUInt32BE(buf.length, 0);
    parts.push(lenBuf, buf);
  }
  return Buffer.concat(parts);
}

/**
 * Decodes a uint32be length-prefixed transcript back into its exact field tuple.
 */
export function unframeTranscript(framed) {
  const buf = toBytes(framed);
  const out = [];
  let off = 0;
  while (off < buf.length) {
    if (buf.length - off < 4) {
      throw new Error("kairos pq256: truncated uint32be length prefix");
    }
    const len = buf.readUInt32BE(off);
    off += 4;
    if (buf.length - off < len) {
      throw new Error("kairos pq256: field length exceeds remaining buffer");
    }
    out.push(Buffer.from(buf.subarray(off, off + len)));
    off += len;
  }
  return out;
}

/**
 * Computes a collision-resistant deterministic SHA-256 audit bucket in [0, 10000).
 */
export function deterministicAuditBucketBps(namespace, genesisId, jobId, workerId, epochEntropy) {
  const framed = frameTranscript(
    AUDIT_BUCKET_DOMAIN,
    namespace,
    genesisId,
    jobId,
    workerId,
    epochEntropy
  );
  const digest = crypto.createHash("sha256").update(framed).digest();
  const sample = digest.readBigUInt64BE(0);
  return {
    bucketBps: Number(sample % AUDIT_BUCKET_BPS_DENOMINATOR),
    digest,
    digestHex: digest.toString("hex"),
  };
}

/**
 * Derives the 32-byte SHA3-256 Quantum-256 recipient key hash.
 */
export function computeRecipientKeyHash(mlkemPubBytes, ecdhPubBytes) {
  const framed = frameTranscript(
    QUANTUM256_RECIPIENT_DOMAIN,
    toBytes(mlkemPubBytes),
    toBytes(ecdhPubBytes)
  );
  return crypto.createHash("sha3-256").update(framed).digest();
}

/**
 * Implements the Quantum-256 length-prefixed FIPS 202 SHA3-256 hybrid KEM combiner.
 */
export function deriveHybrid256Key(
  pqSecret,
  classicalSecret,
  mlkemCT,
  ephPubBytes,
  recipHash,
  senderKeyId,
  aad
) {
  if (typeof senderKeyId !== "string" || typeof aad !== "string") {
    throw new TypeError("kairos quantum256: senderKeyId and aad must be strings");
  }
  const pq = toBytes(pqSecret);
  const cl = toBytes(classicalSecret);
  if (pq.length !== 32 || cl.length !== 32) {
    throw new Error("kairos quantum256: shared secrets must be 32 bytes each");
  }
  const framed = frameTranscript(
    QUANTUM256_KDF_DOMAIN,
    pq,
    cl,
    toBytes(mlkemCT),
    toBytes(ephPubBytes),
    toBytes(recipHash),
    senderKeyId,
    aad
  );
  const key = crypto.createHash("sha3-256").update(framed).digest();
  framed.fill(0);
  return key;
}

// ============================================================================
// RFC 6962 / RFC 9162 Tamper-Evident Merkle Audit Engine
// ============================================================================

const EMPTY_TREE_HASH = crypto.createHash("sha256").update(Buffer.alloc(0)).digest();

export function emptyTreeRoot() {
  return Buffer.from(EMPTY_TREE_HASH);
}

export function hashLeaf(payload) {
  const data = toBytes(payload);
  return crypto
    .createHash("sha256")
    .update(Buffer.from([MERKLE_LEAF_PREFIX]))
    .update(data)
    .digest();
}

export function hashNode(left, right) {
  const l = toBytes(left);
  const r = toBytes(right);
  if (l.length !== 32 || r.length !== 32) {
    throw new Error("kairos merkle: child hashes must be exactly 32 bytes");
  }
  return crypto
    .createHash("sha256")
    .update(Buffer.from([MERKLE_NODE_PREFIX]))
    .update(l)
    .update(r)
    .digest();
}

function largestPowerOfTwoLessThan(n) {
  let k = 1;
  while (k * 2 < n) {
    k *= 2;
  }
  return k;
}

function trailingZeros(n) {
  let tz = 0;
  while ((n & 1) === 0) {
    n >>>= 1;
    tz++;
  }
  return tz;
}

export class MerkleAuditLog {
  constructor(maxLeaves = MAX_LEAVES) {
    if (!Number.isSafeInteger(maxLeaves) || maxLeaves < 1 || maxLeaves > MAX_LEAVES) {
      throw new RangeError(`kairos merkle: maxLeaves must be in [1, ${MAX_LEAVES}]`);
    }
    this.maxLeaves = maxLeaves;
    this.size = 0;
    this.levels = Array.from({ length: 21 }, () => []);
  }

  append(payload) {
    if (this.size >= this.maxLeaves) {
      throw new Error("kairos merkle: audit log reached maximum leaf capacity");
    }
    const leafHash = hashLeaf(payload);
    const idx = this.size;
    this.size++;
    this.levels[0].push(leafHash);

    let cur = leafHash;
    for (let lvl = 0; lvl + 1 < this.levels.length; lvl++) {
      const n = this.levels[lvl].length;
      if ((n & 1) !== 0) break;
      const parent = hashNode(this.levels[lvl][n - 2], cur);
      this.levels[lvl + 1].push(parent);
      cur = parent;
    }
    return { index: idx, leafHash };
  }

  root() {
    if (this.size === 0) return emptyTreeRoot();
    return this._subtreeHash(0, this.size);
  }

  rootAt(treeSize) {
    if (!Number.isSafeInteger(treeSize) || treeSize < 0 || treeSize > this.size) {
      throw new RangeError("kairos merkle: invalid treeSize");
    }
    if (treeSize === 0) return emptyTreeRoot();
    return this._subtreeHash(0, treeSize);
  }

  generateInclusionProof(leafIndex, treeSize = this.size) {
    if (!Number.isSafeInteger(treeSize) || treeSize <= 0 || treeSize > this.size) {
      throw new RangeError("kairos merkle: invalid treeSize");
    }
    if (!Number.isSafeInteger(leafIndex) || leafIndex < 0 || leafIndex >= treeSize) {
      throw new RangeError("kairos merkle: leafIndex out of bounds");
    }
    const hashes = [];
    this._buildInclusionPath(leafIndex, 0, treeSize, hashes);
    return { leafIndex, treeSize, hashes };
  }

  generateConsistencyProof(oldSize, newSize = this.size) {
    if (!Number.isSafeInteger(oldSize) || !Number.isSafeInteger(newSize) || oldSize < 0 || oldSize > newSize || newSize > this.size) {
      throw new RangeError("kairos merkle: invalid consistency sizes");
    }
    if (oldSize === 0 || oldSize === newSize) {
      return { oldSize, newSize, hashes: [] };
    }
    const hashes = [];
    this._buildConsistencyPath(oldSize, 0, newSize, true, hashes);
    return { oldSize, newSize, hashes };
  }

  _subtreeHash(start, end) {
    let rem = end - start;
    let cur = end;
    let h = trailingZeros(rem);
    let step = 1 << h;
    cur -= step;
    let acc = this.levels[h][cur >>> h];
    rem ^= step;

    while (rem > 0) {
      h = trailingZeros(rem);
      step = 1 << h;
      cur -= step;
      const left = this.levels[h][cur >>> h];
      acc = hashNode(left, acc);
      rem ^= step;
    }
    return acc;
  }

  _buildInclusionPath(leafIndex, start, size, out) {
    if (size <= 1) return;
    const k = largestPowerOfTwoLessThan(size);
    if (leafIndex < k) {
      this._buildInclusionPath(leafIndex, start, k, out);
      out.push(this._subtreeHash(start + k, start + size));
    } else {
      this._buildInclusionPath(leafIndex - k, start + k, size - k, out);
      out.push(this._subtreeHash(start, start + k));
    }
  }

  _buildConsistencyPath(m, start, size, complete, out) {
    if (m === size) {
      if (!complete) {
        out.push(this._subtreeHash(start, start + size));
      }
      return;
    }
    const k = largestPowerOfTwoLessThan(size);
    if (m <= k) {
      this._buildConsistencyPath(m, start, k, complete, out);
      out.push(this._subtreeHash(start + k, start + size));
    } else {
      this._buildConsistencyPath(m - k, start + k, size - k, false, out);
      out.push(this._subtreeHash(start, start + k));
    }
  }
}

export function verifyInclusionProofByHash(proof, leafHash, expectedRoot) {
  try {
    if (!proof || !Array.isArray(proof.hashes)) return false;
    const { leafIndex, treeSize, hashes } = proof;
    if (
      !Number.isSafeInteger(treeSize) ||
      treeSize <= 0 ||
      !Number.isSafeInteger(leafIndex) ||
      leafIndex < 0 ||
      leafIndex >= treeSize
    ) {
      return false;
    }
    if (hashes.length > MAX_PROOF_HASHES) return false;
    const lh = toBytes(leafHash);
    const er = toBytes(expectedRoot);
    if (lh.length !== 32 || er.length !== 32) return false;

    let fn = BigInt(leafIndex);
    let sn = BigInt(treeSize) - 1n;
    let r = lh;

    for (const pRaw of hashes) {
      if (sn === 0n) return false;
      const p = toBytes(pRaw);
      if (p.length !== 32) return false;
      if ((fn & 1n) === 1n || fn === sn) {
        r = hashNode(p, r);
        while ((fn & 1n) === 0n && fn !== 0n) {
          fn >>= 1n;
          sn >>= 1n;
        }
      } else {
        r = hashNode(r, p);
      }
      fn >>= 1n;
      sn >>= 1n;
    }
    return sn === 0n && crypto.timingSafeEqual(r, er);
  } catch {
    return false;
  }
}

export function verifyInclusionProof(proof, leafPayload, expectedRoot) {
  try {
    return verifyInclusionProofByHash(proof, hashLeaf(leafPayload), expectedRoot);
  } catch {
    return false;
  }
}

export function verifyConsistencyProof(proof, oldRoot, newRoot) {
  try {
    if (!proof || !Array.isArray(proof.hashes)) return false;
    const { oldSize, newSize, hashes } = proof;
    if (
      !Number.isSafeInteger(oldSize) ||
      !Number.isSafeInteger(newSize) ||
      oldSize < 0 ||
      oldSize > newSize ||
      hashes.length > MAX_PROOF_HASHES
    ) {
      return false;
    }
    const orBuf = toBytes(oldRoot);
    const nrBuf = toBytes(newRoot);
    if (orBuf.length !== 32 || nrBuf.length !== 32) return false;

    if (oldSize === 0) {
      if (hashes.length !== 0 || !crypto.timingSafeEqual(orBuf, EMPTY_TREE_HASH)) {
        return false;
      }
      return newSize !== 0 || crypto.timingSafeEqual(nrBuf, EMPTY_TREE_HASH);
    }
    if (oldSize === newSize) {
      return hashes.length === 0 && crypto.timingSafeEqual(orBuf, nrBuf);
    }
    if (hashes.length === 0) return false;

    const oldSizeBig = BigInt(oldSize);
    const newSizeBig = BigInt(newSize);

    let fr, sr, startIdx;
    if ((oldSizeBig & (oldSizeBig - 1n)) === 0n) {
      fr = orBuf;
      sr = orBuf;
      startIdx = 0;
    } else {
      const firstNode = toBytes(hashes[0]);
      if (firstNode.length !== 32) return false;
      fr = firstNode;
      sr = firstNode;
      startIdx = 1;
    }

    let fn = oldSizeBig - 1n;
    let sn = newSizeBig - 1n;
    while ((fn & 1n) === 1n) {
      fn >>= 1n;
      sn >>= 1n;
    }

    for (let i = startIdx; i < hashes.length; i++) {
      if (sn === 0n) return false;
      const c = toBytes(hashes[i]);
      if (c.length !== 32) return false;
      if ((fn & 1n) === 1n || fn === sn) {
        fr = hashNode(c, fr);
        sr = hashNode(c, sr);
        while ((fn & 1n) === 0n && fn !== 0n) {
          fn >>= 1n;
          sn >>= 1n;
        }
      } else {
        sr = hashNode(sr, c);
      }
      fn >>= 1n;
      sn >>= 1n;
    }

    return (
      sn === 0n &&
      crypto.timingSafeEqual(fr, orBuf) &&
      crypto.timingSafeEqual(sr, nrBuf)
    );
  } catch {
    return false;
  }
}
