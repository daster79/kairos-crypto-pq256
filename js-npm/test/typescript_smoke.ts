// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Rails Cryptography Contributors
//
// Zero-dependency TypeScript smoke verification executed directly by Node 22+
// native TypeScript type-stripping (without any external compiler or packages).

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import type {
  AuditBucketResult,
  ConsistencyProof,
  Identity,
  InclusionProof,
  PublicIdentity,
} from "../src/index.d.ts";
import {
  MerkleAuditLog,
  computeRecipientKeyHash,
  deriveHybrid256Key,
  deterministicAuditBucketBps,
  frameTranscript,
  fromCompressedHex,
  fromV2PublicKeyID,
  generateIdentity,
  makeMalleableHighS,
  signLowS,
  verifyConsistencyProof,
  verifyInclusionProof,
  verifyLowS,
} from "../src/index.mjs";

interface VectorBundle {
  p256_identity_exchange: {
    domain: string;
    payload_utf8: string;
    valid: Array<{
      name: string;
      compressed_sec1_hex: string;
      v2_public_key_id: string;
      signature_low_s_b64: string;
    }>;
  };
  deterministic_audit_buckets: {
    cases: Array<{
      namespace: string;
      genesis_id: string;
      job_id: string;
      worker_id: string;
      epoch_entropy: string;
      sha256_hex: string;
      bucket_bps: number;
    }>;
  };
  quantum256_hybrid_kdf: {
    sender_v2_public_key_id: string;
    aad_utf8: string;
    expected_recipient_key_hash_hex: string;
    expected_hybrid_aead_key_hex: string;
  };
  rfc6962_merkle: {
    roots_by_size: Record<string, string>;
    inclusion_proof: { leaf_index: number; tree_size: number; hashes_hex: string[] };
    consistency_proof: { old_size: number; new_size: number; hashes_hex: string[] };
  };
}

const here: string = path.dirname(fileURLToPath(import.meta.url));
const vectors: VectorBundle = JSON.parse(
  fs.readFileSync(path.resolve(here, "../../vectors/crypto_test_vectors.json"), "utf8")
);

// 1. Typed P-256 identity exchange + Low-S/High-S verification
for (const v of vectors.p256_identity_exchange.valid) {
  const pubC: PublicIdentity = fromCompressedHex(v.compressed_sec1_hex);
  const pubV: PublicIdentity = fromV2PublicKeyID(v.v2_public_key_id);
  assert.equal(pubC.v2PublicKeyId, v.v2_public_key_id);
  assert.equal(pubV.compressedSec1Hex, v.compressed_sec1_hex);
  assert.equal(
    verifyLowS(
      vectors.p256_identity_exchange.domain,
      vectors.p256_identity_exchange.payload_utf8,
      pubC,
      v.signature_low_s_b64
    ),
    true
  );
  const highS: string = makeMalleableHighS(v.signature_low_s_b64);
  assert.equal(
    verifyLowS(
      vectors.p256_identity_exchange.domain,
      vectors.p256_identity_exchange.payload_utf8,
      v.v2_public_key_id,
      highS
    ),
    false
  );
}

const fresh: Identity = generateIdentity();
const freshSig: string = signLowS("kairos/ts-smoke/v2", "typed-payload", fresh.privateKey);
assert.equal(verifyLowS("kairos/ts-smoke/v2", "typed-payload", fresh.v2PublicKeyId, freshSig), true);

// 2. Typed framing + audit bucket + Quantum-256 KDF
const framed: Buffer = frameTranscript("ab", "c");
assert.equal(framed.toString("hex"), "0000000261620000000163");

const firstCase = vectors.deterministic_audit_buckets.cases[0];
const bucketRes: AuditBucketResult = deterministicAuditBucketBps(
  firstCase.namespace,
  firstCase.genesis_id,
  firstCase.job_id,
  firstCase.worker_id,
  firstCase.epoch_entropy
);
assert.equal(bucketRes.bucketBps, firstCase.bucket_bps);
assert.equal(bucketRes.digestHex, firstCase.sha256_hex);

const mlkemPub: Buffer = Buffer.alloc(1568);
for (let i = 0; i < 1568; i++) mlkemPub[i] = (i * 13 + 7) & 0xff;
const ecdhPub: Buffer = Buffer.alloc(65);
ecdhPub[0] = 0x04;
for (let i = 0; i < 64; i++) ecdhPub[1 + i] = (i * 17 + 3) & 0xff;
const recipHash: Buffer = computeRecipientKeyHash(mlkemPub, ecdhPub);
assert.equal(recipHash.toString("hex"), vectors.quantum256_hybrid_kdf.expected_recipient_key_hash_hex);

const pqSS: Buffer = Buffer.alloc(32);
const clSS: Buffer = Buffer.alloc(32);
for (let i = 0; i < 32; i++) {
  pqSS[i] = i;
  clSS[i] = 0xff - i;
}
const mlkemCT: Buffer = Buffer.alloc(1568);
for (let i = 0; i < 1568; i++) mlkemCT[i] = (i * 29 + 11) & 0xff;
const ephPub: Buffer = Buffer.alloc(65);
ephPub[0] = 0x04;
for (let i = 0; i < 64; i++) ephPub[1 + i] = (i * 23 + 5) & 0xff;
const hybridKey: Buffer = deriveHybrid256Key(
  pqSS,
  clSS,
  mlkemCT,
  ephPub,
  recipHash,
  vectors.quantum256_hybrid_kdf.sender_v2_public_key_id,
  vectors.quantum256_hybrid_kdf.aad_utf8
);
assert.equal(hybridKey.toString("hex"), vectors.quantum256_hybrid_kdf.expected_hybrid_aead_key_hex);

// 3. Typed RFC 6962 MerkleAuditLog + proofs + root(100) parity output
const log: MerkleAuditLog = new MerkleAuditLog();
for (let i = 0; i < 100; i++) {
  log.append(`kairos-vector-leaf-${i}`);
}
const root100Hex: string = log.root().toString("hex");
assert.equal(root100Hex, vectors.rfc6962_merkle.roots_by_size["100"]);

const incProof: InclusionProof = log.generateInclusionProof(37, 100);
assert.equal(verifyInclusionProof(incProof, "kairos-vector-leaf-37", log.root()), true);

const consProof: ConsistencyProof = log.generateConsistencyProof(33, 100);
assert.equal(verifyConsistencyProof(consProof, log.rootAt(33), log.root()), true);

console.log(
  JSON.stringify({
    runtime: "node-typescript-native",
    typescript_smoke_ok: true,
    vector100_root_hex: root100Hex,
  })
);
