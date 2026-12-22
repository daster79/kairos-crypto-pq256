// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Rails Cryptography Contributors

import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  P256_N,
  P256_HALF_N,
  fromCompressedHex,
  fromV2PublicKeyID,
  generateIdentity,
  signLowS,
  verifyLowS,
  makeMalleableHighS,
  frameTranscript,
  unframeTranscript,
  deterministicAuditBucketBps,
  computeRecipientKeyHash,
  deriveHybrid256Key,
  emptyTreeRoot,
  hashLeaf,
  hashNode,
  MerkleAuditLog,
  verifyInclusionProof,
  verifyInclusionProofByHash,
  verifyConsistencyProof,
} from "../src/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectorsPath = path.resolve(__dirname, "../../vectors/crypto_test_vectors.json");
const vectors = JSON.parse(fs.readFileSync(vectorsPath, "utf8"));

test("Cross-language P-256 identity exchange vectors & Low-S verification", () => {
  const { domain, payload_utf8, valid, invalid_compressed_sec1_hex, invalid_v2_public_key_id } =
    vectors.p256_identity_exchange;

  for (const v of valid) {
    const fromComp = fromCompressedHex(v.compressed_sec1_hex);
    assert.equal(fromComp.v2PublicKeyId, v.v2_public_key_id);
    assert.equal(fromComp.compressedSec1Hex, v.compressed_sec1_hex);
    assert.equal(verifyLowS(domain, payload_utf8, fromComp, v.signature_low_s_b64), true);

    const fromV2 = fromV2PublicKeyID(v.v2_public_key_id);
    assert.equal(fromV2.compressedSec1Hex, v.compressed_sec1_hex);
    assert.equal(verifyLowS(domain, payload_utf8, v.v2_public_key_id, v.signature_low_s_b64), true);

    // High-S malleable twin MUST be rejected
    const highS = makeMalleableHighS(v.signature_low_s_b64);
    assert.equal(verifyLowS(domain, payload_utf8, v.v2_public_key_id, highS), false);

    // Wrong domain MUST be rejected
    assert.equal(verifyLowS("wrong-domain", payload_utf8, v.v2_public_key_id, v.signature_low_s_b64), false);
  }

  for (const bad of invalid_compressed_sec1_hex) {
    assert.throws(() => fromCompressedHex(bad));
  }
  for (const bad of invalid_v2_public_key_id) {
    assert.throws(() => fromV2PublicKeyID(bad));
  }
});

test("Fresh P-256 identity generation, Low-S sign/verify, High-S rejection, and NUL domain rejection", () => {
  const id = generateIdentity();
  assert.equal(id.v2PublicKeyId.length, 87);
  assert.equal(id.compressedSec1Hex.length, 66);

  const rt = fromCompressedHex(id.compressedSec1Hex);
  assert.equal(rt.v2PublicKeyId, id.v2PublicKeyId);

  const domain = "kairos/js-npm/test/v2";
  const payload = "authenticated cross-language payload";
  const sig = signLowS(domain, payload, id.privateKey);
  assert.equal(sig.length, 86);
  assert.equal(verifyLowS(domain, payload, id.v2PublicKeyId, sig), true);

  const highS = makeMalleableHighS(sig);
  assert.equal(verifyLowS(domain, payload, id.v2PublicKeyId, highS), false);

  assert.throws(() => signLowS("", payload, id.privateKey));
  assert.throws(() => signLowS("bad\0domain", payload, id.privateKey));
});

test("uint32be canonical transcript framing anti-injection & round-trip parity", () => {
  for (const tc of vectors.canonical_framing_uint32be) {
    const framed = frameTranscript(...tc.fields_utf8);
    assert.equal(framed.toString("hex"), tc.framed_hex);
    const decoded = unframeTranscript(framed).map((b) => b.toString("utf8"));
    assert.deepEqual(decoded, tc.fields_utf8);
  }

  assert.notEqual(
    frameTranscript("ab", "c").toString("hex"),
    frameTranscript("a", "bc").toString("hex")
  );
  assert.notEqual(
    frameTranscript("a|b", "c").toString("hex"),
    frameTranscript("a", "b|c").toString("hex")
  );
  assert.throws(() => unframeTranscript(Buffer.from([0x00, 0x00, 0x05, 0x61])));
});

test("Deterministic SHA-256 anti-Sybil audit buckets parity", () => {
  for (const c of vectors.deterministic_audit_buckets.cases) {
    const res = deterministicAuditBucketBps(
      c.namespace,
      c.genesis_id,
      c.job_id,
      c.worker_id,
      c.epoch_entropy
    );
    assert.equal(res.digestHex, c.sha256_hex);
    assert.equal(res.bucketBps, c.bucket_bps);
  }
});

test("Quantum-256 SHA3-256 recipient key hash & hybrid KDF vector parity", () => {
  const vec = vectors.quantum256_hybrid_kdf;
  const mlkemPub = Buffer.alloc(1568);
  for (let i = 0; i < 1568; i++) mlkemPub[i] = (i * 13 + 7) & 0xff;
  const ecdhPub = Buffer.alloc(65);
  ecdhPub[0] = 0x04;
  for (let i = 0; i < 64; i++) ecdhPub[1 + i] = (i * 17 + 3) & 0xff;

  const recipHash = computeRecipientKeyHash(mlkemPub, ecdhPub);
  assert.equal(recipHash.toString("hex"), vec.expected_recipient_key_hash_hex);

  const pqSS = Buffer.alloc(32);
  const clSS = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) {
    pqSS[i] = i;
    clSS[i] = 0xff - i;
  }
  const mlkemCT = Buffer.alloc(1568);
  for (let i = 0; i < 1568; i++) mlkemCT[i] = (i * 29 + 11) & 0xff;
  const ephPub = Buffer.alloc(65);
  ephPub[0] = 0x04;
  for (let i = 0; i < 64; i++) ephPub[1 + i] = (i * 23 + 5) & 0xff;

  const hybridKey = deriveHybrid256Key(
    pqSS,
    clSS,
    mlkemCT,
    ephPub,
    recipHash,
    vec.sender_v2_public_key_id,
    vec.aad_utf8
  );
  assert.equal(hybridKey.toString("hex"), vec.expected_hybrid_aead_key_hex);
});

test("RFC 6962 / RFC 9162 Merkle roots, proofs, second-preimage resistance, and 1-bit tamper rejection", () => {
  assert.equal(
    emptyTreeRoot().toString("hex"),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  );

  // Second-preimage resistance: HashLeaf(L||R) != HashNode(L, R)
  const l0 = hashLeaf("rec-0");
  const l1 = hashLeaf("rec-1");
  const internal = hashNode(l0, l1);
  assert.notEqual(hashLeaf(Buffer.concat([l0, l1])).toString("hex"), internal.toString("hex"));
  assert.notEqual(
    hashLeaf(Buffer.concat([Buffer.from([0x01]), l0, l1])).toString("hex"),
    internal.toString("hex")
  );

  const log = new MerkleAuditLog();
  for (let i = 0; i < 100; i++) {
    log.append(`kairos-vector-leaf-${i}`);
  }

  for (const [szStr, wantHex] of Object.entries(vectors.rfc6962_merkle.roots_by_size)) {
    const sz = Number(szStr);
    assert.equal(log.rootAt(sz).toString("hex"), wantHex);
  }

  // Inclusion proof vector + 1-bit tamper rejection
  const incVec = vectors.rfc6962_merkle.inclusion_proof;
  const incProof = log.generateInclusionProof(incVec.leaf_index, incVec.tree_size);
  assert.deepEqual(
    incProof.hashes.map((h) => h.toString("hex")),
    incVec.hashes_hex
  );
  const leafStr = `kairos-vector-leaf-${incVec.leaf_index}`;
  assert.equal(verifyInclusionProof(incProof, leafStr, log.root()), true);
  assert.equal(verifyInclusionProof(incProof, leafStr + "!", log.root()), false);

  // 1-bit flip on every sibling hash in inclusion proof
  for (let i = 0; i < incProof.hashes.length; i++) {
    const badHashes = incProof.hashes.map((h) => Buffer.from(h));
    badHashes[i][0] ^= 0x01;
    assert.equal(
      verifyInclusionProof({ ...incProof, hashes: badHashes }, leafStr, log.root()),
      false
    );
  }

  // Consistency proof vector + 1-bit tamper & forked-history rejection
  const consVec = vectors.rfc6962_merkle.consistency_proof;
  const consProof = log.generateConsistencyProof(consVec.old_size, consVec.new_size);
  assert.deepEqual(
    consProof.hashes.map((h) => h.toString("hex")),
    consVec.hashes_hex
  );
  const oldRoot = log.rootAt(consVec.old_size);
  const newRoot = log.root();
  assert.equal(verifyConsistencyProof(consProof, oldRoot, newRoot), true);

  for (let i = 0; i < consProof.hashes.length; i++) {
    const badHashes = consProof.hashes.map((h) => Buffer.from(h));
    badHashes[i][31] ^= 0x80;
    assert.equal(
      verifyConsistencyProof({ ...consProof, hashes: badHashes }, oldRoot, newRoot),
      false
    );
  }

  // Forked history attack
  const forked = new MerkleAuditLog();
  for (let i = 0; i < 100; i++) {
    forked.append(i === 5 ? "kairos-vector-leaf-5-FORKED" : `kairos-vector-leaf-${i}`);
  }
  const forkedProof = forked.generateConsistencyProof(33, 100);
  assert.equal(verifyConsistencyProof(forkedProof, oldRoot, forked.root()), false);
});

test("H3 regression: >2^32 consistency proof BigInt power-of-two & unsafe integer rejection", () => {
  // Construct exact RFC 6962 consistency proof for oldSize = 2^32 + 1 -> newSize = 2^32 + 2.
  // In 32-bit JS bitwise arithmetic, ((2**32 + 1) & (2**32)) mistakenly wraps to (1 & 0) === 0!
  const oldSize = 2 ** 32 + 1;
  const newSize = 2 ** 32 + 2;
  const leftSubtree2Pow32 = crypto.createHash("sha256").update("complete-subtree-2pow32").digest();
  const leafA = hashLeaf("leaf-at-2pow32");
  const leafB = hashLeaf("leaf-at-2pow32-plus-1");
  const oldRoot = hashNode(leftSubtree2Pow32, leafA);
  const newRoot = hashNode(leftSubtree2Pow32, hashNode(leafA, leafB));

  // Valid RFC 6962 consistency proof for (2^32 + 1 -> 2^32 + 2): [leafA, leafB, leftSubtree2Pow32]
  const validProof = { oldSize, newSize, hashes: [leafA, leafB, leftSubtree2Pow32] };
  assert.equal(verifyConsistencyProof(validProof, oldRoot, newRoot), true);

  // 1-bit flip in any proof hash MUST be rejected
  for (let i = 0; i < validProof.hashes.length; i++) {
    const tampered = validProof.hashes.map((h) => Buffer.from(h));
    tampered[i][0] ^= 0x01;
    assert.equal(
      verifyConsistencyProof({ oldSize, newSize, hashes: tampered }, oldRoot, newRoot),
      false
    );
  }

  // Power-of-two-shaped 2-hash proof MUST NOT verify for oldSize = 2^32 + 1
  assert.equal(
    verifyConsistencyProof({ oldSize, newSize, hashes: [leafB, leftSubtree2Pow32] }, oldRoot, newRoot),
    false
  );

  // Unsafe integer (2**53 + 2 is an integer in JS, but NOT a safe integer) MUST be rejected
  const unsafeInt = 2 ** 53 + 2;
  assert.equal(Number.isInteger(unsafeInt), true);
  assert.equal(Number.isSafeInteger(unsafeInt), false);

  assert.equal(
    verifyConsistencyProof({ oldSize: unsafeInt, newSize: unsafeInt, hashes: [] }, oldRoot, oldRoot),
    false
  );
  assert.equal(
    verifyConsistencyProof({ oldSize: 1, newSize: unsafeInt, hashes: [leafB] }, oldRoot, newRoot),
    false
  );
  assert.equal(
    verifyInclusionProofByHash({ leafIndex: 0, treeSize: unsafeInt, hashes: [] }, leafA, oldRoot),
    false
  );
  assert.equal(
    verifyInclusionProofByHash({ leafIndex: unsafeInt, treeSize: unsafeInt, hashes: [] }, leafA, oldRoot),
    false
  );
  assert.throws(() => new MerkleAuditLog(unsafeInt), RangeError);
  const smallLog = new MerkleAuditLog(4);
  smallLog.append("a");
  assert.throws(() => smallLog.rootAt(unsafeInt), RangeError);
  assert.throws(() => smallLog.generateInclusionProof(0, unsafeInt), RangeError);
  assert.throws(() => smallLog.generateConsistencyProof(0, unsafeInt), RangeError);
});

test("H4 regression: strict NIST P-256 curve guard rejects secp256k1 & non-EC keys in signLowS/verifyLowS", () => {
  const secp = crypto.generateKeyPairSync("ec", { namedCurve: "secp256k1" });
  const ed = crypto.generateKeyPairSync("ed25519");
  const p256 = generateIdentity();
  const domain = "kairos/curve-guard/v2";
  const payload = "strict-p256-only";

  // signLowS MUST reject secp256k1, Ed25519, public keys, and null
  assert.throws(() => signLowS(domain, payload, secp.privateKey), TypeError);
  assert.throws(() => signLowS(domain, payload, ed.privateKey), TypeError);
  assert.throws(() => signLowS(domain, payload, p256.publicIdentity.keyObject), TypeError);
  assert.throws(() => signLowS(domain, payload, null), TypeError);

  // Produce a genuinely valid low-S secp256k1 signature (r < P256_N, s <= P256_HALF_N)
  // and verify that verifyLowS strictly rejects { keyObject: secp.publicKey }!
  const msg = Buffer.concat([Buffer.from(domain, "utf8"), Buffer.from([0x00]), Buffer.from(payload, "utf8")]);
  let secpSigB64 = null;
  for (let attempt = 0; attempt < 32 && !secpSigB64; attempt++) {
    const raw = crypto.sign("sha256", msg, { key: secp.privateKey, dsaEncoding: "ieee-p1363" });
    const r = BigInt("0x" + raw.subarray(0, 32).toString("hex"));
    const s = BigInt("0x" + raw.subarray(32, 64).toString("hex"));
    if (r > 0n && r < P256_N && s > 0n && s <= P256_HALF_N) {
      secpSigB64 = raw.toString("base64url");
    }
  }
  assert.ok(secpSigB64, "failed to obtain low-S secp256k1 fixture signature");
  assert.equal(verifyLowS(domain, payload, { keyObject: secp.publicKey }, secpSigB64), false);

  // verifyLowS MUST also reject a private key object or Ed25519 public key
  const validP256Sig = signLowS(domain, payload, p256.privateKey);
  assert.equal(verifyLowS(domain, payload, { keyObject: p256.privateKey }, validP256Sig), false);
  assert.equal(verifyLowS(domain, payload, { keyObject: ed.publicKey }, validP256Sig), false);
});

test("M1 regression: fail-closed Merkle verifiers & deriveHybrid256Key string guards", () => {
  const zero32 = Buffer.alloc(32);

  // Malformed proofs and non-buffer inputs MUST return false cleanly (never throw TypeError)
  assert.equal(verifyInclusionProofByHash({ leafIndex: 0, treeSize: 2, hashes: [null] }, zero32, zero32), false);
  assert.equal(verifyInclusionProofByHash({ leafIndex: 0, treeSize: 2, hashes: [12345] }, zero32, zero32), false);
  assert.equal(verifyInclusionProofByHash({ leafIndex: 0, treeSize: 1, hashes: [] }, null, zero32), false);
  assert.equal(verifyInclusionProofByHash({ leafIndex: 0, treeSize: 1, hashes: [] }, zero32, {}), false);
  assert.equal(verifyInclusionProof({ leafIndex: 0, treeSize: 1, hashes: [] }, null, zero32), false);

  assert.equal(verifyConsistencyProof({ oldSize: 1, newSize: 2, hashes: [null] }, zero32, zero32), false);
  assert.equal(verifyConsistencyProof({ oldSize: 3, newSize: 4, hashes: [null, zero32] }, zero32, zero32), false);
  assert.equal(verifyConsistencyProof({ oldSize: 1, newSize: 2, hashes: [zero32] }, null, zero32), false);
  assert.equal(verifyConsistencyProof({ oldSize: 1, newSize: 2, hashes: [zero32] }, zero32, 42), false);

  // deriveHybrid256Key MUST enforce string types for senderKeyId and aad (no silent String(undefined))
  assert.throws(
    () => deriveHybrid256Key(zero32, zero32, zero32, zero32, zero32, undefined, "aad"),
    TypeError
  );
  assert.throws(
    () => deriveHybrid256Key(zero32, zero32, zero32, zero32, zero32, null, "aad"),
    TypeError
  );
  assert.throws(
    () => deriveHybrid256Key(zero32, zero32, zero32, zero32, zero32, "sender", undefined),
    TypeError
  );
  assert.throws(
    () => deriveHybrid256Key(zero32, zero32, zero32, zero32, zero32, "sender", 123),
    TypeError
  );
});
