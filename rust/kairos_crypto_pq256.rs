// SPDX-License-Identifier: MIT
// Copyright 2026 Kairos Rails Cryptography Contributors
//
// Zero-dependency Rust reference implementation of Kairos Crypto PQ-256:
//   - FIPS 180-4 SHA-256
//   - FIPS 202 SHA3-256 (Keccak-f[1600])
//   - Injective uint32be canonical transcript framing (frame_transcript / unframe_transcript)
//   - Deterministic SHA-256 anti-Sybil audit bucketing (kairos/audit-bucket/v2)
//   - Quantum-256 SHA3-256 recipient key hash & hybrid KEM combiner KDF
//   - RFC 6962 / RFC 9162 tamper-evident MerkleAuditLog + inclusion & consistency proofs
//
// Build & test (zero external crates):
//   rustc --test -D warnings rust/kairos_crypto_pq256.rs -o /tmp/kairos_rs_test && /tmp/kairos_rs_test
//   rustc -O -D warnings rust/kairos_crypto_pq256.rs -o /tmp/kairos_rs && /tmp/kairos_rs

use std::collections::BTreeMap;
use std::convert::TryFrom;
use std::env;
use std::fs;
use std::path::PathBuf;

pub const AUDIT_BUCKET_BPS_DENOMINATOR: u64 = 10_000;
pub const AUDIT_BUCKET_DOMAIN: &str = "kairos/audit-bucket/v2";
pub const QUANTUM256_KDF_DOMAIN: &str = "kairos/quantum256/hybrid-kdf/v2";
pub const QUANTUM256_RECIPIENT_DOMAIN: &str = "kairos/quantum256/recipient-id/v2";

pub const MERKLE_LEAF_PREFIX: u8 = 0x00;
pub const MERKLE_NODE_PREFIX: u8 = 0x01;
pub const MAX_LEAVES: u64 = 1_048_576;
const MAX_MERKLE_HEIGHT: usize = 21;
const MAX_PROOF_HASHES: usize = 64;

// ============================================================================
// FIPS 180-4 SHA-256 (Zero-Dependency)
// ============================================================================

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        let j = i * 4;
        w[i] = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

pub struct Sha256 {
    state: [u32; 8],
    total_len: u64,
    buf_len: usize,
    buf: [u8; 64],
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: SHA256_IV,
            total_len: 0,
            buf_len: 0,
            buf: [0u8; 64],
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let blk = self.buf;
                sha256_compress(&mut self.state, &blk);
                self.buf_len = 0;
            }
        }

        while data.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[..64]);
            sha256_compress(&mut self.state, &blk);
            data = &data[64..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let mut tail = [0u8; 128];
        if self.buf_len > 0 {
            tail[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
        }
        tail[self.buf_len] = 0x80;
        let padded = if self.buf_len < 56 { 64 } else { 128 };
        let bit_len = self.total_len.wrapping_mul(8);
        tail[padded - 8..padded].copy_from_slice(&bit_len.to_be_bytes());

        let mut blk0 = [0u8; 64];
        blk0.copy_from_slice(&tail[..64]);
        sha256_compress(&mut self.state, &blk0);
        if padded == 128 {
            let mut blk1 = [0u8; 64];
            blk1.copy_from_slice(&tail[64..128]);
            sha256_compress(&mut self.state, &blk1);
        }

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

// ============================================================================
// FIPS 202 SHA3-256 (Keccak-f[1600], Zero-Dependency)
// ============================================================================

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

const KECCAK_ROTC: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PILN: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(a: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut bc = [0u64; 5];
        for i in 0..5 {
            bc[i] = a[i] ^ a[i + 5] ^ a[i + 10] ^ a[i + 15] ^ a[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                a[j + i] ^= t;
            }
        }

        let mut t = a[1];
        for i in 0..24 {
            let j = KECCAK_PILN[i];
            bc[0] = a[j];
            a[j] = t.rotate_left(KECCAK_ROTC[i]);
            t = bc[0];
        }

        for j in (0..25).step_by(5) {
            bc.copy_from_slice(&a[j..j + 5]);
            for i in 0..5 {
                a[j + i] ^= (!bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }

        a[0] ^= rc;
    }
}

pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136; // (1600 - 512) / 8
    let mut state = [0u64; 25];
    let mut block = [0u8; RATE];
    let mut pos = 0usize;

    for &b in data {
        block[pos] = b;
        pos += 1;
        if pos == RATE {
            for i in 0..(RATE / 8) {
                let mut lane = [0u8; 8];
                lane.copy_from_slice(&block[i * 8..i * 8 + 8]);
                state[i] ^= u64::from_le_bytes(lane);
            }
            keccak_f1600(&mut state);
            block.fill(0);
            pos = 0;
        }
    }

    // FIPS 202 SHA-3 domain separation suffix (01) + pad10*1 => 0x06 ... 0x80
    block[pos] ^= 0x06;
    block[RATE - 1] ^= 0x80;
    for i in 0..(RATE / 8) {
        let mut lane = [0u8; 8];
        lane.copy_from_slice(&block[i * 8..i * 8 + 8]);
        state[i] ^= u64::from_le_bytes(lane);
    }
    keccak_f1600(&mut state);

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

// ============================================================================
// Canonical Framing, Deterministic Audit Buckets, and Quantum-256 KDF
// ============================================================================

pub fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn frame_transcript(fields: &[&[u8]]) -> Vec<u8> {
    let total: usize = fields.iter().map(|f| 4 + f.len()).sum();
    let mut out = Vec::with_capacity(total);
    for f in fields {
        let len = u32::try_from(f.len()).expect("kairos pq256: field exceeds uint32 maximum");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

pub fn unframe_transcript(framed: &[u8]) -> Result<Vec<Vec<u8>>, &'static str> {
    let mut fields = Vec::new();
    let mut off = 0usize;
    while off < framed.len() {
        if framed.len() - off < 4 {
            return Err("kairos pq256: truncated uint32be length prefix");
        }
        let n = u32::from_be_bytes([
            framed[off],
            framed[off + 1],
            framed[off + 2],
            framed[off + 3],
        ]) as usize;
        off += 4;
        if framed.len() - off < n {
            return Err("kairos pq256: field length exceeds remaining transcript bytes");
        }
        fields.push(framed[off..off + n].to_vec());
        off += n;
    }
    Ok(fields)
}

pub fn deterministic_audit_bucket_bps(
    namespace: &str,
    genesis_id: &str,
    job_id: &str,
    worker_id: &str,
    epoch_entropy: &str,
) -> (u64, [u8; 32]) {
    let framed = frame_transcript(&[
        AUDIT_BUCKET_DOMAIN.as_bytes(),
        namespace.as_bytes(),
        genesis_id.as_bytes(),
        job_id.as_bytes(),
        worker_id.as_bytes(),
        epoch_entropy.as_bytes(),
    ]);
    let digest = sha256(&framed);
    let sample = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3],
        digest[4], digest[5], digest[6], digest[7],
    ]);
    (sample % AUDIT_BUCKET_BPS_DENOMINATOR, digest)
}

pub fn compute_recipient_key_hash(mlkem_pub: &[u8], ecdh_pub: &[u8]) -> [u8; 32] {
    let framed = frame_transcript(&[
        QUANTUM256_RECIPIENT_DOMAIN.as_bytes(),
        mlkem_pub,
        ecdh_pub,
    ]);
    sha3_256(&framed)
}

pub fn derive_hybrid256_key(
    pq_secret: &[u8],
    classical_secret: &[u8],
    mlkem_ct: &[u8],
    eph_pub: &[u8],
    recip_hash: &[u8],
    sender_key_id: &str,
    aad: &str,
) -> Result<[u8; 32], &'static str> {
    if pq_secret.len() != 32 || classical_secret.len() != 32 {
        return Err("kairos quantum256: shared secrets must be 32 bytes each");
    }
    let mut framed = frame_transcript(&[
        QUANTUM256_KDF_DOMAIN.as_bytes(),
        pq_secret,
        classical_secret,
        mlkem_ct,
        eph_pub,
        recip_hash,
        sender_key_id.as_bytes(),
        aad.as_bytes(),
    ]);
    let key = sha3_256(&framed);
    for b in &mut framed {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    Ok(key)
}

// ============================================================================
// RFC 6962 / RFC 9162 Tamper-Evident Merkle Audit Log
// ============================================================================

pub fn empty_tree_root() -> [u8; 32] {
    sha256(&[])
}

pub fn hash_leaf(payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(&[MERKLE_LEAF_PREFIX]);
    h.update(payload);
    h.finalize()
}

pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = MERKLE_NODE_PREFIX;
    buf[1..33].copy_from_slice(left);
    buf[33..65].copy_from_slice(right);
    sha256(&buf)
}

#[derive(Clone, Debug)]
pub struct InclusionProof {
    pub leaf_index: u64,
    pub tree_size: u64,
    pub hashes: Vec<[u8; 32]>,
}

#[derive(Clone, Debug)]
pub struct ConsistencyProof {
    pub old_size: u64,
    pub new_size: u64,
    pub hashes: Vec<[u8; 32]>,
}

fn largest_power_of_two_less_than(n: u64) -> u64 {
    1u64 << (63 - (n - 1).leading_zeros())
}

pub struct MerkleAuditLog {
    max_leaves: u64,
    size: u64,
    levels: [Vec<[u8; 32]>; MAX_MERKLE_HEIGHT],
}

impl MerkleAuditLog {
    pub fn new() -> Self {
        Self::with_limit(MAX_LEAVES).expect("MAX_LEAVES is valid")
    }

    pub fn with_limit(max_leaves: u64) -> Result<Self, &'static str> {
        if max_leaves == 0 || max_leaves > MAX_LEAVES {
            return Err("kairos merkle: max_leaves must be in [1, MAX_LEAVES]");
        }
        Ok(Self {
            max_leaves,
            size: 0,
            levels: std::array::from_fn(|_| Vec::new()),
        })
    }

    pub fn append(&mut self, payload: &[u8]) -> Result<(u64, [u8; 32]), &'static str> {
        if self.size >= self.max_leaves {
            return Err("kairos merkle: audit log reached maximum leaf capacity");
        }
        let leaf_hash = hash_leaf(payload);
        let idx = self.size;
        self.size += 1;
        self.levels[0].push(leaf_hash);

        let mut cur = leaf_hash;
        for lvl in 0..(MAX_MERKLE_HEIGHT - 1) {
            let n = self.levels[lvl].len();
            if (n & 1) != 0 {
                break;
            }
            let parent = hash_node(&self.levels[lvl][n - 2], &cur);
            self.levels[lvl + 1].push(parent);
            cur = parent;
        }
        Ok((idx, leaf_hash))
    }

    pub fn root(&self) -> [u8; 32] {
        if self.size == 0 {
            return empty_tree_root();
        }
        self.subtree_hash(0, self.size)
    }

    pub fn root_at(&self, tree_size: u64) -> Result<[u8; 32], &'static str> {
        if tree_size > self.size {
            return Err("kairos merkle: requested tree_size exceeds current log size");
        }
        if tree_size == 0 {
            return Ok(empty_tree_root());
        }
        Ok(self.subtree_hash(0, tree_size))
    }

    pub fn inclusion_proof(&self, leaf_index: u64, tree_size: u64) -> Result<InclusionProof, &'static str> {
        if tree_size == 0 || tree_size > self.size {
            return Err("kairos merkle: invalid tree_size");
        }
        if leaf_index >= tree_size {
            return Err("kairos merkle: leaf_index out of bounds");
        }
        let mut hashes = Vec::new();
        self.build_inclusion_path(leaf_index, 0, tree_size, &mut hashes);
        Ok(InclusionProof {
            leaf_index,
            tree_size,
            hashes,
        })
    }

    pub fn consistency_proof(&self, old_size: u64, new_size: u64) -> Result<ConsistencyProof, &'static str> {
        if old_size > new_size || new_size > self.size {
            return Err("kairos merkle: invalid consistency sizes");
        }
        if old_size == 0 || old_size == new_size {
            return Ok(ConsistencyProof {
                old_size,
                new_size,
                hashes: Vec::new(),
            });
        }
        let mut hashes = Vec::new();
        self.build_consistency_path(old_size, 0, new_size, true, &mut hashes);
        Ok(ConsistencyProof {
            old_size,
            new_size,
            hashes,
        })
    }

    fn subtree_hash(&self, start: u64, end: u64) -> [u8; 32] {
        let mut rem = end - start;
        let mut cur = end;

        let mut h = rem.trailing_zeros() as usize;
        let mut step = 1u64 << h;
        cur -= step;
        let mut acc = self.levels[h][(cur >> h) as usize];
        rem ^= step;

        while rem > 0 {
            h = rem.trailing_zeros() as usize;
            step = 1u64 << h;
            cur -= step;
            let left = self.levels[h][(cur >> h) as usize];
            acc = hash_node(&left, &acc);
            rem ^= step;
        }
        acc
    }

    fn build_inclusion_path(&self, leaf_index: u64, start: u64, size: u64, out: &mut Vec<[u8; 32]>) {
        if size <= 1 {
            return;
        }
        let k = largest_power_of_two_less_than(size);
        if leaf_index < k {
            self.build_inclusion_path(leaf_index, start, k, out);
            out.push(self.subtree_hash(start + k, start + size));
        } else {
            self.build_inclusion_path(leaf_index - k, start + k, size - k, out);
            out.push(self.subtree_hash(start, start + k));
        }
    }

    fn build_consistency_path(
        &self,
        m: u64,
        start: u64,
        size: u64,
        complete: bool,
        out: &mut Vec<[u8; 32]>,
    ) {
        if m == size {
            if !complete {
                out.push(self.subtree_hash(start, start + size));
            }
            return;
        }
        let k = largest_power_of_two_less_than(size);
        if m <= k {
            self.build_consistency_path(m, start, k, complete, out);
            out.push(self.subtree_hash(start + k, start + size));
        } else {
            self.build_consistency_path(m - k, start + k, size - k, false, out);
            out.push(self.subtree_hash(start, start + k));
        }
    }
}

pub fn verify_inclusion_proof_by_hash(
    proof: &InclusionProof,
    leaf_hash: &[u8; 32],
    expected_root: &[u8; 32],
) -> bool {
    if proof.tree_size == 0
        || proof.leaf_index >= proof.tree_size
        || proof.hashes.len() > MAX_PROOF_HASHES
    {
        return false;
    }

    let mut fn_idx = proof.leaf_index;
    let mut sn_idx = proof.tree_size - 1;
    let mut r = *leaf_hash;

    for p in &proof.hashes {
        if sn_idx == 0 {
            return false;
        }
        if (fn_idx & 1) == 1 || fn_idx == sn_idx {
            r = hash_node(p, &r);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn_idx >>= 1;
            }
        } else {
            r = hash_node(&r, p);
        }
        fn_idx >>= 1;
        sn_idx >>= 1;
    }

    sn_idx == 0 && constant_time_eq(&r, expected_root)
}

pub fn verify_inclusion_proof(
    proof: &InclusionProof,
    leaf_payload: &[u8],
    expected_root: &[u8; 32],
) -> bool {
    verify_inclusion_proof_by_hash(proof, &hash_leaf(leaf_payload), expected_root)
}

pub fn verify_consistency_proof(
    proof: &ConsistencyProof,
    old_root: &[u8; 32],
    new_root: &[u8; 32],
) -> bool {
    if proof.old_size > proof.new_size || proof.hashes.len() > MAX_PROOF_HASHES {
        return false;
    }
    let empty = empty_tree_root();
    if proof.old_size == 0 {
        if !proof.hashes.is_empty() || !constant_time_eq(old_root, &empty) {
            return false;
        }
        return proof.new_size != 0 || constant_time_eq(new_root, &empty);
    }
    if proof.old_size == proof.new_size {
        return proof.hashes.is_empty() && constant_time_eq(old_root, new_root);
    }
    if proof.hashes.is_empty() {
        return false;
    }

    let first = proof.old_size;
    let second = proof.new_size;

    let (mut fr, mut sr, start_idx) = if (first & (first - 1)) == 0 {
        (*old_root, *old_root, 0usize)
    } else {
        (proof.hashes[0], proof.hashes[0], 1usize)
    };

    let mut fn_idx = first - 1;
    let mut sn_idx = second - 1;
    while (fn_idx & 1) == 1 {
        fn_idx >>= 1;
        sn_idx >>= 1;
    }

    for c in &proof.hashes[start_idx..] {
        if sn_idx == 0 {
            return false;
        }
        if (fn_idx & 1) == 1 || fn_idx == sn_idx {
            fr = hash_node(c, &fr);
            sr = hash_node(c, &sr);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn_idx >>= 1;
            }
        } else {
            sr = hash_node(&sr, c);
        }
        fn_idx >>= 1;
        sn_idx >>= 1;
    }

    sn_idx == 0 && constant_time_eq(&fr, old_root) && constant_time_eq(&sr, new_root)
}

// ============================================================================
// Minimal Zero-Dependency JSON Parser for vectors/crypto_test_vectors.json
// ============================================================================

#[derive(Debug)]
enum JsonVal {
    Null,
    Bool(bool),
    Int(u64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_obj(&self) -> &BTreeMap<String, JsonVal> {
        match self {
            JsonVal::Obj(m) => m,
            _ => panic!("expected JSON object"),
        }
    }
    fn as_arr(&self) -> &[JsonVal] {
        match self {
            JsonVal::Arr(v) => v,
            _ => panic!("expected JSON array"),
        }
    }
    fn as_str(&self) -> &str {
        match self {
            JsonVal::Str(s) => s,
            _ => panic!("expected JSON string"),
        }
    }
    fn as_u64(&self) -> u64 {
        match self {
            JsonVal::Int(n) => *n,
            _ => panic!("expected JSON integer"),
        }
    }
    fn get(&self, key: &str) -> &JsonVal {
        self.as_obj()
            .get(key)
            .unwrap_or_else(|| panic!("missing JSON key: {}", key))
    }
}

struct JsonParser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len() && matches!(self.src[self.pos], b' ' | b'\t' | b'\r' | b'\n') {
            self.pos += 1;
        }
    }

    fn parse_val(&mut self) -> JsonVal {
        self.skip_ws();
        let b = self.src[self.pos];
        match b {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => JsonVal::Str(self.parse_str()),
            b't' => {
                assert_eq!(&self.src[self.pos..self.pos + 4], b"true");
                self.pos += 4;
                JsonVal::Bool(true)
            }
            b'f' => {
                assert_eq!(&self.src[self.pos..self.pos + 5], b"false");
                self.pos += 5;
                JsonVal::Bool(false)
            }
            b'n' => {
                assert_eq!(&self.src[self.pos..self.pos + 4], b"null");
                self.pos += 4;
                JsonVal::Null
            }
            b'0'..=b'9' => self.parse_int(),
            _ => panic!("unexpected JSON byte {} at {}", b, self.pos),
        }
    }

    fn parse_obj(&mut self) -> JsonVal {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.src[self.pos] == b'}' {
            self.pos += 1;
            return JsonVal::Obj(map);
        }
        loop {
            self.skip_ws();
            let k = self.parse_str();
            self.skip_ws();
            assert_eq!(self.src[self.pos], b':');
            self.pos += 1;
            let v = self.parse_val();
            map.insert(k, v);
            self.skip_ws();
            if self.src[self.pos] == b',' {
                self.pos += 1;
            } else {
                assert_eq!(self.src[self.pos], b'}');
                self.pos += 1;
                break;
            }
        }
        JsonVal::Obj(map)
    }

    fn parse_arr(&mut self) -> JsonVal {
        self.pos += 1; // '['
        let mut arr = Vec::new();
        self.skip_ws();
        if self.src[self.pos] == b']' {
            self.pos += 1;
            return JsonVal::Arr(arr);
        }
        loop {
            arr.push(self.parse_val());
            self.skip_ws();
            if self.src[self.pos] == b',' {
                self.pos += 1;
            } else {
                assert_eq!(self.src[self.pos], b']');
                self.pos += 1;
                break;
            }
        }
        JsonVal::Arr(arr)
    }

    fn parse_str(&mut self) -> String {
        assert_eq!(self.src[self.pos], b'"');
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            self.pos += 1;
            if b == b'"' {
                return out;
            }
            if b == b'\\' {
                let esc = self.src[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => panic!("unsupported JSON escape: \\{}", esc as char),
                }
            } else {
                out.push(b as char);
            }
        }
        panic!("unterminated JSON string");
    }

    fn parse_int(&mut self) -> JsonVal {
        let start = self.pos;
        while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.src[start..self.pos]).unwrap();
        JsonVal::Int(s.parse::<u64>().unwrap())
    }
}

fn load_vectors_json(explicit_path: Option<&str>) -> JsonVal {
    let candidates: Vec<PathBuf> = match explicit_path {
        Some(p) => vec![PathBuf::from(p)],
        None => vec![
            PathBuf::from("vectors/crypto_test_vectors.json"),
            PathBuf::from("../vectors/crypto_test_vectors.json"),
        ],
    };
    for p in &candidates {
        if let Ok(text) = fs::read_to_string(p) {
            let mut parser = JsonParser::new(&text);
            let val = parser.parse_val();
            match val {
                JsonVal::Null => panic!("root JSON must be an object, got null"),
                JsonVal::Bool(b) => panic!("root JSON must be an object, got bool {}", b),
                _ => return val,
            }
        }
    }
    panic!("could not locate vectors/crypto_test_vectors.json");
}

fn verify_all_golden_vectors(explicit_path: Option<&str>) -> String {
    let vecs = load_vectors_json(explicit_path);

    // 1. FIPS 180-4 SHA-256 KATs + FIPS 202 SHA3-256 KATs
    for kat in vecs.get("sha256_fips_180_4_kats").as_arr() {
        let input = kat.get("input_utf8").as_str().as_bytes();
        let want = kat.get("sha256_hex").as_str();
        assert_eq!(to_hex(&sha256(input)), want);
    }
    assert_eq!(
        to_hex(&sha3_256(b"")),
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    );
    assert_eq!(
        to_hex(&sha3_256(b"abc")),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );

    // 2. Canonical uint32be transcript framing + unframe round-trip + truncation rejection
    for tc in vecs.get("canonical_framing_uint32be").as_arr() {
        let fields_owned: Vec<String> = tc
            .get("fields_utf8")
            .as_arr()
            .iter()
            .map(|v| v.as_str().to_string())
            .collect();
        let field_slices: Vec<&[u8]> = fields_owned.iter().map(|s| s.as_bytes()).collect();
        let framed = frame_transcript(&field_slices);
        assert_eq!(to_hex(&framed), tc.get("framed_hex").as_str());
        let decoded = unframe_transcript(&framed).expect("unframe round-trip");
        let decoded_strs: Vec<String> = decoded
            .into_iter()
            .map(|b| String::from_utf8(b).unwrap())
            .collect();
        assert_eq!(decoded_strs, fields_owned);
    }
    assert!(unframe_transcript(&[0x00, 0x00, 0x05, 0x61]).is_err());

    // 3. Deterministic SHA-256 anti-Sybil audit buckets
    for c in vecs.get("deterministic_audit_buckets").get("cases").as_arr() {
        let (bucket, digest) = deterministic_audit_bucket_bps(
            c.get("namespace").as_str(),
            c.get("genesis_id").as_str(),
            c.get("job_id").as_str(),
            c.get("worker_id").as_str(),
            c.get("epoch_entropy").as_str(),
        );
        assert_eq!(to_hex(&digest), c.get("sha256_hex").as_str());
        assert_eq!(bucket, c.get("bucket_bps").as_u64());
    }

    // 4. Quantum-256 SHA3-256 recipient key hash & hybrid KEM combiner KDF
    let qv = vecs.get("quantum256_hybrid_kdf");
    let mlkem_pub: Vec<u8> = (0..1568).map(|i| ((i * 13 + 7) & 0xff) as u8).collect();
    let mut ecdh_pub = vec![0x04u8; 65];
    for i in 0..64 {
        ecdh_pub[1 + i] = ((i * 17 + 3) & 0xff) as u8;
    }
    let recip_hash = compute_recipient_key_hash(&mlkem_pub, &ecdh_pub);
    assert_eq!(
        to_hex(&recip_hash),
        qv.get("expected_recipient_key_hash_hex").as_str()
    );

    let pq_ss: Vec<u8> = (0..32).map(|i| i as u8).collect();
    let cl_ss: Vec<u8> = (0..32).map(|i| (0xff - i) as u8).collect();
    let mlkem_ct: Vec<u8> = (0..1568).map(|i| ((i * 29 + 11) & 0xff) as u8).collect();
    let mut eph_pub = vec![0x04u8; 65];
    for i in 0..64 {
        eph_pub[1 + i] = ((i * 23 + 5) & 0xff) as u8;
    }
    let hybrid_key = derive_hybrid256_key(
        &pq_ss,
        &cl_ss,
        &mlkem_ct,
        &eph_pub,
        &recip_hash,
        qv.get("sender_v2_public_key_id").as_str(),
        qv.get("aad_utf8").as_str(),
    )
    .expect("derive_hybrid256_key");
    assert_eq!(
        to_hex(&hybrid_key),
        qv.get("expected_hybrid_aead_key_hex").as_str()
    );
    assert!(derive_hybrid256_key(&[0u8; 31], &cl_ss, &mlkem_ct, &eph_pub, &recip_hash, "s", "a").is_err());

    // 5. RFC 6962 / RFC 9162 MerkleAuditLog + inclusion & consistency + 1-bit tamper rejection
    assert_eq!(
        to_hex(&empty_tree_root()),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    let l0 = hash_leaf(b"rec-0");
    let l1 = hash_leaf(b"rec-1");
    let internal = hash_node(&l0, &l1);
    let mut concat64 = [0u8; 64];
    concat64[..32].copy_from_slice(&l0);
    concat64[32..].copy_from_slice(&l1);
    assert!(!constant_time_eq(&hash_leaf(&concat64), &internal));

    let mut log = MerkleAuditLog::new();
    for i in 0..100u64 {
        let leaf = format!("kairos-vector-leaf-{}", i);
        log.append(leaf.as_bytes()).expect("append leaf");
    }

    let mv = vecs.get("rfc6962_merkle");
    for (sz_str, want_val) in mv.get("roots_by_size").as_obj() {
        let sz: u64 = sz_str.parse().unwrap();
        let got = log.root_at(sz).expect("root_at");
        assert_eq!(to_hex(&got), want_val.as_str());
    }

    let inc_vec = mv.get("inclusion_proof");
    let inc_idx = inc_vec.get("leaf_index").as_u64();
    let inc_sz = inc_vec.get("tree_size").as_u64();
    let inc_proof = log.inclusion_proof(inc_idx, inc_sz).expect("inclusion_proof");
    let want_inc: Vec<&str> = inc_vec.get("hashes_hex").as_arr().iter().map(|v| v.as_str()).collect();
    let got_inc: Vec<String> = inc_proof.hashes.iter().map(|h| to_hex(h)).collect();
    assert_eq!(got_inc, want_inc);

    let root100 = log.root();
    let leaf37 = format!("kairos-vector-leaf-{}", inc_idx);
    assert!(verify_inclusion_proof(&inc_proof, leaf37.as_bytes(), &root100));
    assert!(!verify_inclusion_proof(&inc_proof, format!("{}!", leaf37).as_bytes(), &root100));
    for i in 0..inc_proof.hashes.len() {
        let mut tampered = inc_proof.clone();
        tampered.hashes[i][0] ^= 0x01;
        assert!(!verify_inclusion_proof(&tampered, leaf37.as_bytes(), &root100));
    }

    let cons_vec = mv.get("consistency_proof");
    let old_sz = cons_vec.get("old_size").as_u64();
    let new_sz = cons_vec.get("new_size").as_u64();
    let cons_proof = log.consistency_proof(old_sz, new_sz).expect("consistency_proof");
    let want_cons: Vec<&str> = cons_vec.get("hashes_hex").as_arr().iter().map(|v| v.as_str()).collect();
    let got_cons: Vec<String> = cons_proof.hashes.iter().map(|h| to_hex(h)).collect();
    assert_eq!(got_cons, want_cons);

    let root33 = log.root_at(old_sz).expect("root_at(33)");
    assert!(verify_consistency_proof(&cons_proof, &root33, &root100));
    for i in 0..cons_proof.hashes.len() {
        let mut tampered = cons_proof.clone();
        tampered.hashes[i][31] ^= 0x80;
        assert!(!verify_consistency_proof(&tampered, &root33, &root100));
    }

    // Forked history attack rejection
    let mut forked = MerkleAuditLog::with_limit(100).expect("with_limit");
    for i in 0..100u64 {
        let s = if i == 5 {
            "kairos-vector-leaf-5-FORKED".to_string()
        } else {
            format!("kairos-vector-leaf-{}", i)
        };
        forked.append(s.as_bytes()).expect("append forked");
    }
    assert!(forked.append(b"overflow").is_err());
    let forked_proof = forked.consistency_proof(old_sz, new_sz).expect("forked consistency");
    assert!(!verify_consistency_proof(&forked_proof, &root33, &forked.root()));

    to_hex(&root100)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let explicit = args.get(1).map(|s| s.as_str());
    let root100_hex = verify_all_golden_vectors(explicit);
    println!(
        "{{\"runtime\":\"rust-zero-dep\",\"sha256_kats_ok\":true,\"sha3_256_kats_ok\":true,\"framing_ok\":true,\"audit_buckets_ok\":true,\"quantum256_kdf_ok\":true,\"rfc6962_roots_and_proofs_ok\":true,\"tamper_rejection_ok\":true,\"vector100_root_hex\":\"{}\"}}",
        root100_hex
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_golden_vectors_full_parity() {
        let root100 = verify_all_golden_vectors(None);
        assert_eq!(
            root100,
            "20faa2604d9bd7c1ad97341242c1d19fd5e5c221997490167c952e455a2e4922"
        );
    }

    #[test]
    fn test_sha256_streaming_chunks() {
        let msg = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        let chunks = [1usize, 7, 13, 19, 16];
        let mut h = Sha256::new();
        let mut off = 0;
        for c in chunks {
            h.update(&msg[off..off + c]);
            off += c;
        }
        assert_eq!(
            to_hex(&h.finalize()),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn test_merkle_consistency_power_of_two_and_empty() {
        let mut log = MerkleAuditLog::new();
        for i in 0..32 {
            log.append(format!("leaf-{}", i).as_bytes()).unwrap();
        }
        let empty = empty_tree_root();
        let r16 = log.root_at(16).unwrap();
        let r32 = log.root();

        let p0 = log.consistency_proof(0, 32).unwrap();
        assert!(verify_consistency_proof(&p0, &empty, &r32));

        let p16 = log.consistency_proof(16, 32).unwrap();
        assert!(verify_consistency_proof(&p16, &r16, &r32));

        let psame = log.consistency_proof(32, 32).unwrap();
        assert!(verify_consistency_proof(&psame, &r32, &r32));
    }
}
