// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Rails Cryptography Contributors
/// <reference types="node" />

import type { KeyObject } from "node:crypto";

export type BytesInput = string | Buffer | Uint8Array;

export declare const P256_P: bigint;
export declare const P256_A: bigint;
export declare const P256_B: bigint;
export declare const P256_N: bigint;
export declare const P256_HALF_N: bigint;

export declare const AUDIT_BUCKET_BPS_DENOMINATOR: bigint;
export declare const AUDIT_BUCKET_DOMAIN: string;
export declare const QUANTUM256_SUITE_NAME: string;
export declare const QUANTUM256_KDF_DOMAIN: string;
export declare const QUANTUM256_SIG_DOMAIN: string;
export declare const QUANTUM256_RECIPIENT_DOMAIN: string;
export declare const MERKLE_LEAF_PREFIX: 0;
export declare const MERKLE_NODE_PREFIX: 1;
export declare const MAX_LEAVES: 1048576;

export interface PublicIdentity {
  readonly x: bigint;
  readonly y: bigint;
  readonly compressed33: Uint8Array;
  readonly uncompressed65: Uint8Array;
  readonly compressedSec1Hex: string;
  readonly v2PublicKeyId: string;
  readonly keyObject: KeyObject;
}

export interface Identity {
  readonly privateKey: KeyObject;
  readonly publicIdentity: PublicIdentity;
  readonly v2PublicKeyId: string;
  readonly compressedSec1Hex: string;
}

export interface AuditBucketResult {
  bucketBps: number;
  digest: Buffer;
  digestHex: string;
}

export interface InclusionProof {
  leafIndex: number;
  treeSize: number;
  hashes: Buffer[];
}

export interface ConsistencyProof {
  oldSize: number;
  newSize: number;
  hashes: Buffer[];
}

export declare function isOnP256Curve(x: bigint, y: bigint): boolean;
export declare function fromCompressedHex(value: string): PublicIdentity;
export declare function fromV2PublicKeyID(value: string): PublicIdentity;
export declare function generateIdentity(): Identity;
export declare function sha256DomainDigest(domain: string, payload: BytesInput): Buffer;
export declare function signLowS(domain: string, payload: BytesInput, privateKey: KeyObject): string;
export declare function verifyLowS(
  domain: string,
  payload: BytesInput,
  publicKeyOrV2Id: string | PublicIdentity,
  signatureB64: string
): boolean;
export declare function makeMalleableHighS(signatureB64: string): string;
export declare function frameTranscript(...fields: BytesInput[]): Buffer;
export declare function unframeTranscript(framed: BytesInput): Buffer[];
export declare function deterministicAuditBucketBps(
  namespace: string,
  genesisId: string,
  jobId: string,
  workerId: string,
  epochEntropy: string
): AuditBucketResult;
export declare function computeRecipientKeyHash(mlkemPubBytes: BytesInput, ecdhPubBytes: BytesInput): Buffer;
export declare function deriveHybrid256Key(
  pqSecret: BytesInput,
  classicalSecret: BytesInput,
  mlkemCT: BytesInput,
  ephPubBytes: BytesInput,
  recipHash: BytesInput,
  senderKeyId: string,
  aad: string
): Buffer;
export declare function emptyTreeRoot(): Buffer;
export declare function hashLeaf(payload: BytesInput): Buffer;
export declare function hashNode(left: BytesInput, right: BytesInput): Buffer;

export declare class MerkleAuditLog {
  readonly maxLeaves: number;
  readonly size: number;
  constructor(maxLeaves?: number);
  append(payload: BytesInput): { index: number; leafHash: Buffer };
  root(): Buffer;
  rootAt(treeSize: number): Buffer;
  generateInclusionProof(leafIndex: number, treeSize?: number): InclusionProof;
  generateConsistencyProof(oldSize: number, newSize?: number): ConsistencyProof;
}

export declare function verifyInclusionProofByHash(
  proof: InclusionProof,
  leafHash: BytesInput,
  expectedRoot: BytesInput
): boolean;
export declare function verifyInclusionProof(
  proof: InclusionProof,
  leafPayload: BytesInput,
  expectedRoot: BytesInput
): boolean;
export declare function verifyConsistencyProof(
  proof: ConsistencyProof,
  oldRoot: BytesInput,
  newRoot: BytesInput
): boolean;
