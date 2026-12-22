# SPDX-License-Identifier: MIT
# Copyright 2026 Kairos Rails Cryptography Contributors
#
# Zero-dependency Python 3 stdlib-only reference implementation of Kairos Crypto PQ-256:
#   - Canonical NIST P-256 Key ID v2 (v2_to_compressed_hex <-> compressed_hex_to_v2 via Euler sqrt)
#   - Injective uint32be canonical transcript framing (frame_transcript / unframe_transcript)
#   - Deterministic SHA-256 anti-Sybil audit bucketing (kairos/audit-bucket/v2)
#   - Quantum-256 SHA3-256 recipient key hash & hybrid KEM combiner KDF
#   - RFC 6962 / RFC 9162 tamper-evident MerkleAuditLog + inclusion & consistency proofs

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import re
import struct
from typing import List, Sequence, Tuple, Union

# NIST P-256 (secp256r1) curve constants (FIPS 186-5 / SEC 1 v2.0)
P256_P: int = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A: int = P256_P - 3
P256_B: int = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_N: int = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_HALF_N: int = P256_N >> 1
_P256_SQRT_EXP: int = (P256_P + 1) // 4  # p == 3 (mod 4)

AUDIT_BUCKET_BPS_DENOMINATOR: int = 10_000
AUDIT_BUCKET_DOMAIN: str = "kairos/audit-bucket/v2"
QUANTUM256_SUITE_NAME: str = "ML-KEM-1024+ECDH-P256+SHA3-256+AES-256-GCM+Kairos-LowS"
QUANTUM256_KDF_DOMAIN: str = "kairos/quantum256/hybrid-kdf/v2"
QUANTUM256_RECIPIENT_DOMAIN: str = "kairos/quantum256/recipient-id/v2"

MERKLE_LEAF_PREFIX: bytes = b"\x00"
MERKLE_NODE_PREFIX: bytes = b"\x01"
MAX_LEAVES: int = 1_048_576
_MAX_MERKLE_HEIGHT: int = 21
_MAX_PROOF_HASHES: int = 64

_STRICT_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_STRICT_COMPRESSED_HEX_RE = re.compile(r"^0[23][0-9a-f]{64}$")
_EMPTY_TREE_HASH: bytes = hashlib.sha256(b"").digest()

BytesLike = Union[bytes, bytearray, memoryview, str]


def _to_bytes(value: BytesLike) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8")
    raise TypeError("kairos pq256: expected bytes, bytearray, memoryview, or str")


def _encode_b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _decode_strict_b64url(s: str, expected_bytes: int) -> bytes:
    if not isinstance(s, str) or not s or not _STRICT_BASE64URL_RE.fullmatch(s):
        raise ValueError("kairos pq256: invalid base64url characters or padding")
    pad = "=" * ((4 - (len(s) % 4)) % 4)
    raw = base64.urlsafe_b64decode(s + pad)
    if _encode_b64url(raw) != s:
        raise ValueError("kairos pq256: noncanonical base64url encoding (trailing bits)")
    if len(raw) != expected_bytes:
        raise ValueError(f"kairos pq256: expected {expected_bytes} bytes, got {len(raw)}")
    return raw


# ============================================================================
# Canonical NIST P-256 Key ID v2 (Compressed SEC1 Hex <-> v2PublicKeyId)
# ============================================================================


def is_on_p256_curve(x: int, y: int) -> bool:
    if not isinstance(x, int) or not isinstance(y, int) or isinstance(x, bool) or isinstance(y, bool):
        return False
    if x < 0 or x >= P256_P or y < 0 or y >= P256_P:
        return False
    lhs = (y * y) % P256_P
    rhs = (pow(x, 3, P256_P) + P256_A * x + P256_B) % P256_P
    return lhs == rhs


@dataclass(frozen=True)
class PublicIdentity:
    x: int
    y: int
    compressed33: bytes
    uncompressed65: bytes
    compressed_sec1_hex: str
    v2_public_key_id: str


def _build_public_identity(x: int, y: int) -> PublicIdentity:
    if not is_on_p256_curve(x, y):
        raise ValueError("kairos pq256: point not on NIST P-256 curve")
    x32 = x.to_bytes(32, "big")
    y32 = y.to_bytes(32, "big")
    uncompressed65 = b"\x04" + x32 + y32
    prefix = b"\x03" if (y & 1) else b"\x02"
    compressed33 = prefix + x32
    return PublicIdentity(
        x=x,
        y=y,
        compressed33=compressed33,
        uncompressed65=uncompressed65,
        compressed_sec1_hex=compressed33.hex(),
        v2_public_key_id=_encode_b64url(uncompressed65),
    )


def from_compressed_hex(value: str) -> PublicIdentity:
    if not isinstance(value, str) or not _STRICT_COMPRESSED_HEX_RE.fullmatch(value):
        raise ValueError("kairos pq256: compressed SEC1 hex must be 66 lowercase hex chars starting with 02 or 03")
    raw = bytes.fromhex(value)
    x = int.from_bytes(raw[1:33], "big")
    if x >= P256_P:
        raise ValueError("kairos pq256: x coordinate out of P-256 field range")
    rhs = (pow(x, 3, P256_P) + P256_A * x + P256_B) % P256_P
    y = pow(rhs, _P256_SQRT_EXP, P256_P)
    if (y * y) % P256_P != rhs:
        raise ValueError("kairos pq256: compressed x coordinate has no square root on NIST P-256")
    want_odd = 1 if raw[0] == 0x03 else 0
    if (y & 1) != want_odd:
        y = P256_P - y
    pub = _build_public_identity(x, y)
    if pub.compressed_sec1_hex != value:
        raise ValueError("kairos pq256: noncanonical compressed SEC1 encoding")
    return pub


def from_v2_public_key_id(value: str) -> PublicIdentity:
    if not isinstance(value, str) or len(value) != 87:
        raise ValueError("kairos pq256: v2PublicKeyId must be exactly 87 unpadded base64url chars")
    raw = _decode_strict_b64url(value, 65)
    if raw[0] != 0x04:
        raise ValueError("kairos pq256: v2PublicKeyId must start with uncompressed SEC1 prefix 0x04")
    x = int.from_bytes(raw[1:33], "big")
    y = int.from_bytes(raw[33:65], "big")
    return _build_public_identity(x, y)


def compressed_hex_to_v2(value: str) -> str:
    return from_compressed_hex(value).v2_public_key_id


def v2_to_compressed_hex(value: str) -> str:
    return from_v2_public_key_id(value).compressed_sec1_hex


# ============================================================================
# Injective uint32be Framing, Audit Buckets, and Quantum-256 KDF
# ============================================================================


def frame_transcript(*fields: BytesLike) -> bytes:
    parts: List[bytes] = []
    for field in fields:
        b = _to_bytes(field)
        if len(b) > 0xFFFFFFFF:
            raise ValueError("kairos pq256: field exceeds uint32 maximum length")
        parts.append(struct.pack(">I", len(b)))
        parts.append(b)
    return b"".join(parts)


def unframe_transcript(framed: BytesLike) -> List[bytes]:
    buf = _to_bytes(framed)
    out: List[bytes] = []
    off = 0
    total = len(buf)
    while off < total:
        if total - off < 4:
            raise ValueError("kairos pq256: truncated uint32be length prefix")
        (length,) = struct.unpack_from(">I", buf, off)
        off += 4
        if total - off < length:
            raise ValueError("kairos pq256: field length exceeds remaining bytes")
        out.append(buf[off : off + length])
        off += length
    return out


def deterministic_audit_bucket_bps(
    namespace: str,
    genesis_id: str,
    job_id: str,
    worker_id: str,
    epoch_entropy: str,
) -> Tuple[int, bytes]:
    framed = frame_transcript(
        AUDIT_BUCKET_DOMAIN,
        namespace,
        genesis_id,
        job_id,
        worker_id,
        epoch_entropy,
    )
    digest = hashlib.sha256(framed).digest()
    (sample,) = struct.unpack(">Q", digest[:8])
    return sample % AUDIT_BUCKET_BPS_DENOMINATOR, digest


def should_audit_bucket(
    namespace: str,
    genesis_id: str,
    job_id: str,
    worker_id: str,
    epoch_entropy: str,
    rate_bps: int,
) -> Tuple[bool, int, bytes]:
    bucket, digest = deterministic_audit_bucket_bps(
        namespace, genesis_id, job_id, worker_id, epoch_entropy
    )
    if rate_bps >= AUDIT_BUCKET_BPS_DENOMINATOR:
        return True, bucket, digest
    return bucket < rate_bps, bucket, digest


def compute_recipient_key_hash(mlkem_pub_bytes: BytesLike, ecdh_pub_bytes: BytesLike) -> bytes:
    framed = frame_transcript(QUANTUM256_RECIPIENT_DOMAIN, mlkem_pub_bytes, ecdh_pub_bytes)
    return hashlib.sha3_256(framed).digest()


def derive_hybrid256_key(
    pq_secret: BytesLike,
    classical_secret: BytesLike,
    mlkem_ct: BytesLike,
    eph_pub_bytes: BytesLike,
    recip_hash: BytesLike,
    sender_key_id: str,
    aad: str,
) -> bytes:
    if not isinstance(sender_key_id, str) or not isinstance(aad, str):
        raise TypeError("kairos quantum256: sender_key_id and aad must be strings")
    pq = _to_bytes(pq_secret)
    cl = _to_bytes(classical_secret)
    if len(pq) != 32 or len(cl) != 32:
        raise ValueError("kairos quantum256: shared secrets must be 32 bytes each")
    framed = bytearray(
        frame_transcript(
            QUANTUM256_KDF_DOMAIN,
            pq,
            cl,
            mlkem_ct,
            eph_pub_bytes,
            recip_hash,
            sender_key_id,
            aad,
        )
    )
    try:
        return hashlib.sha3_256(framed).digest()
    finally:
        for i in range(len(framed)):
            framed[i] = 0


# ============================================================================
# RFC 6962 / RFC 9162 Tamper-Evident Merkle Audit Log
# ============================================================================


def empty_tree_root() -> bytes:
    return _EMPTY_TREE_HASH


def hash_leaf(payload: BytesLike) -> bytes:
    return hashlib.sha256(MERKLE_LEAF_PREFIX + _to_bytes(payload)).digest()


def hash_node(left: BytesLike, right: BytesLike) -> bytes:
    l_bytes = _to_bytes(left)
    r_bytes = _to_bytes(right)
    if len(l_bytes) != 32 or len(r_bytes) != 32:
        raise ValueError("kairos merkle: child hashes must be exactly 32 bytes")
    return hashlib.sha256(MERKLE_NODE_PREFIX + l_bytes + r_bytes).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


def _trailing_zeros(n: int) -> int:
    return (n & -n).bit_length() - 1


@dataclass(frozen=True)
class InclusionProof:
    leaf_index: int
    tree_size: int
    hashes: Tuple[bytes, ...]


@dataclass(frozen=True)
class ConsistencyProof:
    old_size: int
    new_size: int
    hashes: Tuple[bytes, ...]


class MerkleAuditLog:
    def __init__(self, max_leaves: int = MAX_LEAVES) -> None:
        if not isinstance(max_leaves, int) or isinstance(max_leaves, bool) or max_leaves < 1 or max_leaves > MAX_LEAVES:
            raise ValueError(f"kairos merkle: max_leaves must be in [1, {MAX_LEAVES}]")
        self.max_leaves: int = max_leaves
        self.size: int = 0
        self._levels: List[List[bytes]] = [[] for _ in range(_MAX_MERKLE_HEIGHT)]

    def append(self, payload: BytesLike) -> Tuple[int, bytes]:
        if self.size >= self.max_leaves:
            raise ValueError("kairos merkle: audit log reached maximum leaf capacity")
        leaf_hash = hash_leaf(payload)
        idx = self.size
        self.size += 1
        self._levels[0].append(leaf_hash)

        cur = leaf_hash
        for lvl in range(_MAX_MERKLE_HEIGHT - 1):
            n = len(self._levels[lvl])
            if (n & 1) != 0:
                break
            parent = hash_node(self._levels[lvl][n - 2], cur)
            self._levels[lvl + 1].append(parent)
            cur = parent
        return idx, leaf_hash

    def root(self) -> bytes:
        if self.size == 0:
            return empty_tree_root()
        return self._subtree_hash(0, self.size)

    def root_at(self, tree_size: int) -> bytes:
        if not isinstance(tree_size, int) or isinstance(tree_size, bool) or tree_size < 0 or tree_size > self.size:
            raise ValueError("kairos merkle: invalid tree_size")
        if tree_size == 0:
            return empty_tree_root()
        return self._subtree_hash(0, tree_size)

    def generate_inclusion_proof(self, leaf_index: int, tree_size: int | None = None) -> InclusionProof:
        sz = self.size if tree_size is None else tree_size
        if not isinstance(sz, int) or isinstance(sz, bool) or sz <= 0 or sz > self.size:
            raise ValueError("kairos merkle: invalid tree_size")
        if not isinstance(leaf_index, int) or isinstance(leaf_index, bool) or leaf_index < 0 or leaf_index >= sz:
            raise ValueError("kairos merkle: leaf_index out of bounds")
        out: List[bytes] = []
        self._build_inclusion_path(leaf_index, 0, sz, out)
        return InclusionProof(leaf_index=leaf_index, tree_size=sz, hashes=tuple(out))

    def generate_consistency_proof(self, old_size: int, new_size: int | None = None) -> ConsistencyProof:
        nsz = self.size if new_size is None else new_size
        if (
            not isinstance(old_size, int)
            or isinstance(old_size, bool)
            or not isinstance(nsz, int)
            or isinstance(nsz, bool)
            or old_size < 0
            or old_size > nsz
            or nsz > self.size
        ):
            raise ValueError("kairos merkle: invalid consistency sizes")
        if old_size == 0 or old_size == nsz:
            return ConsistencyProof(old_size=old_size, new_size=nsz, hashes=())
        out: List[bytes] = []
        self._build_consistency_path(old_size, 0, nsz, True, out)
        return ConsistencyProof(old_size=old_size, new_size=nsz, hashes=tuple(out))

    def _subtree_hash(self, start: int, end: int) -> bytes:
        rem = end - start
        cur = end
        h = _trailing_zeros(rem)
        step = 1 << h
        cur -= step
        acc = self._levels[h][cur >> h]
        rem ^= step
        while rem > 0:
            h = _trailing_zeros(rem)
            step = 1 << h
            cur -= step
            left = self._levels[h][cur >> h]
            acc = hash_node(left, acc)
            rem ^= step
        return acc

    def _build_inclusion_path(self, leaf_index: int, start: int, size: int, out: List[bytes]) -> None:
        if size <= 1:
            return
        k = _largest_power_of_two_less_than(size)
        if leaf_index < k:
            self._build_inclusion_path(leaf_index, start, k, out)
            out.append(self._subtree_hash(start + k, start + size))
        else:
            self._build_inclusion_path(leaf_index - k, start + k, size - k, out)
            out.append(self._subtree_hash(start, start + k))

    def _build_consistency_path(
        self, m: int, start: int, size: int, complete: bool, out: List[bytes]
    ) -> None:
        if m == size:
            if not complete:
                out.append(self._subtree_hash(start, start + size))
            return
        k = _largest_power_of_two_less_than(size)
        if m <= k:
            self._build_consistency_path(m, start, k, complete, out)
            out.append(self._subtree_hash(start + k, start + size))
        else:
            self._build_consistency_path(m - k, start + k, size - k, False, out)
            out.append(self._subtree_hash(start, start + k))


def verify_inclusion_proof_by_hash(
    proof: InclusionProof, leaf_hash: BytesLike, expected_root: BytesLike
) -> bool:
    try:
        if proof is None or not isinstance(proof.hashes, Sequence):
            return False
        if (
            isinstance(proof.tree_size, bool)
            or isinstance(proof.leaf_index, bool)
            or proof.tree_size <= 0
            or proof.leaf_index < 0
            or proof.leaf_index >= proof.tree_size
            or len(proof.hashes) > _MAX_PROOF_HASHES
        ):
            return False
        lh = _to_bytes(leaf_hash)
        er = _to_bytes(expected_root)
        if len(lh) != 32 or len(er) != 32:
            return False

        fn = proof.leaf_index
        sn = proof.tree_size - 1
        r = lh
        for p_raw in proof.hashes:
            if sn == 0:
                return False
            p = _to_bytes(p_raw)
            if len(p) != 32:
                return False
            if (fn & 1) == 1 or fn == sn:
                r = hash_node(p, r)
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                r = hash_node(r, p)
            fn >>= 1
            sn >>= 1
        return sn == 0 and hmac.compare_digest(r, er)
    except Exception:
        return False


def verify_inclusion_proof(
    proof: InclusionProof, leaf_payload: BytesLike, expected_root: BytesLike
) -> bool:
    try:
        return verify_inclusion_proof_by_hash(proof, hash_leaf(leaf_payload), expected_root)
    except Exception:
        return False


def verify_consistency_proof(
    proof: ConsistencyProof, old_root: BytesLike, new_root: BytesLike
) -> bool:
    try:
        if proof is None or not isinstance(proof.hashes, Sequence):
            return False
        if (
            isinstance(proof.old_size, bool)
            or isinstance(proof.new_size, bool)
            or proof.old_size < 0
            or proof.old_size > proof.new_size
            or len(proof.hashes) > _MAX_PROOF_HASHES
        ):
            return False
        or_b = _to_bytes(old_root)
        nr_b = _to_bytes(new_root)
        if len(or_b) != 32 or len(nr_b) != 32:
            return False

        if proof.old_size == 0:
            if len(proof.hashes) != 0 or not hmac.compare_digest(or_b, _EMPTY_TREE_HASH):
                return False
            return proof.new_size != 0 or hmac.compare_digest(nr_b, _EMPTY_TREE_HASH)
        if proof.old_size == proof.new_size:
            return len(proof.hashes) == 0 and hmac.compare_digest(or_b, nr_b)
        if len(proof.hashes) == 0:
            return False

        first = proof.old_size
        second = proof.new_size
        if (first & (first - 1)) == 0:
            fr = or_b
            sr = or_b
            start_idx = 0
        else:
            first_node = _to_bytes(proof.hashes[0])
            if len(first_node) != 32:
                return False
            fr = first_node
            sr = first_node
            start_idx = 1

        fn = first - 1
        sn = second - 1
        while (fn & 1) == 1:
            fn >>= 1
            sn >>= 1

        for c_raw in proof.hashes[start_idx:]:
            if sn == 0:
                return False
            c = _to_bytes(c_raw)
            if len(c) != 32:
                return False
            if (fn & 1) == 1 or fn == sn:
                fr = hash_node(c, fr)
                sr = hash_node(c, sr)
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                sr = hash_node(sr, c)
            fn >>= 1
            sn >>= 1

        return (
            sn == 0
            and hmac.compare_digest(fr, or_b)
            and hmac.compare_digest(sr, nr_b)
        )
    except Exception:
        return False


def _compute_vector100_root_hex() -> str:
    log = MerkleAuditLog()
    for i in range(100):
        log.append(f"kairos-vector-leaf-{i}")
    return log.root().hex()


if __name__ == "__main__":
    print(
        json.dumps(
            {
                "runtime": "python3-zero-dep",
                "vector100_root_hex": _compute_vector100_root_hex(),
            }
        )
    )
