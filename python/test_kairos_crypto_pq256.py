# SPDX-License-Identifier: MIT
# Copyright 2026 Kairos Rails Cryptography Contributors

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import kairos_crypto_pq256 as pq256

VECTORS_PATH = Path(__file__).resolve().parent.parent / "vectors" / "crypto_test_vectors.json"


class TestKairosCryptoPQ256Vectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with VECTORS_PATH.open("r", encoding="utf-8") as fh:
            cls.vectors = json.load(fh)

    def test_sha256_fips_180_4_kats(self) -> None:
        for kat in self.vectors["sha256_fips_180_4_kats"]:
            got = hashlib.sha256(kat["input_utf8"].encode("utf-8")).hexdigest()
            self.assertEqual(got, kat["sha256_hex"], kat["name"])

    def test_p256_identity_exchange_valid_and_invalid(self) -> None:
        ex = self.vectors["p256_identity_exchange"]
        for v in ex["valid"]:
            comp = v["compressed_sec1_hex"]
            v2 = v["v2_public_key_id"]
            self.assertEqual(pq256.compressed_hex_to_v2(comp), v2)
            self.assertEqual(pq256.v2_to_compressed_hex(v2), comp)

            pub_c = pq256.from_compressed_hex(comp)
            pub_v = pq256.from_v2_public_key_id(v2)
            self.assertEqual(pub_c, pub_v)
            self.assertEqual(len(pub_c.compressed33), 33)
            self.assertEqual(len(pub_c.uncompressed65), 65)
            self.assertTrue(pq256.is_on_p256_curve(pub_c.x, pub_c.y))

        for bad in ex["invalid_compressed_sec1_hex"]:
            with self.assertRaises(ValueError, msg=f"accepted invalid compressed hex: {bad}"):
                pq256.from_compressed_hex(bad)

        for bad in ex["invalid_v2_public_key_id"]:
            with self.assertRaises(ValueError, msg=f"accepted invalid v2PublicKeyId: {bad}"):
                pq256.from_v2_public_key_id(bad)

    def test_canonical_framing_uint32be(self) -> None:
        for tc in self.vectors["canonical_framing_uint32be"]:
            framed = pq256.frame_transcript(*tc["fields_utf8"])
            self.assertEqual(framed.hex(), tc["framed_hex"], tc["name"])
            unframed = [b.decode("utf-8") for b in pq256.unframe_transcript(framed)]
            self.assertEqual(unframed, tc["fields_utf8"])

        self.assertNotEqual(
            pq256.frame_transcript("ab", "c"),
            pq256.frame_transcript("a", "bc"),
        )
        self.assertNotEqual(
            pq256.frame_transcript("a|b", "c"),
            pq256.frame_transcript("a", "b|c"),
        )
        with self.assertRaises(ValueError):
            pq256.unframe_transcript(b"\x00\x00\x00\x05a")
        with self.assertRaises(ValueError):
            pq256.unframe_transcript(b"\x00\x01")

    def test_deterministic_audit_buckets(self) -> None:
        for c in self.vectors["deterministic_audit_buckets"]["cases"]:
            bucket, digest = pq256.deterministic_audit_bucket_bps(
                c["namespace"],
                c["genesis_id"],
                c["job_id"],
                c["worker_id"],
                c["epoch_entropy"],
            )
            self.assertEqual(digest.hex(), c["sha256_hex"])
            self.assertEqual(bucket, c["bucket_bps"])

            should, b2, d2 = pq256.should_audit_bucket(
                c["namespace"],
                c["genesis_id"],
                c["job_id"],
                c["worker_id"],
                c["epoch_entropy"],
                bucket + 1,
            )
            self.assertTrue(should)
            self.assertEqual(b2, bucket)
            self.assertEqual(d2, digest)

    def test_quantum256_hybrid_kdf(self) -> None:
        vec = self.vectors["quantum256_hybrid_kdf"]
        mlkem_pub = bytes((i * 13 + 7) & 0xFF for i in range(1568))
        ecdh_pub = bytes([0x04]) + bytes((i * 17 + 3) & 0xFF for i in range(64))
        recip_hash = pq256.compute_recipient_key_hash(mlkem_pub, ecdh_pub)
        self.assertEqual(recip_hash.hex(), vec["expected_recipient_key_hash_hex"])

        pq_ss = bytes(range(32))
        cl_ss = bytes(0xFF - i for i in range(32))
        mlkem_ct = bytes((i * 29 + 11) & 0xFF for i in range(1568))
        eph_pub = bytes([0x04]) + bytes((i * 23 + 5) & 0xFF for i in range(64))
        hybrid_key = pq256.derive_hybrid256_key(
            pq_ss,
            cl_ss,
            mlkem_ct,
            eph_pub,
            recip_hash,
            vec["sender_v2_public_key_id"],
            vec["aad_utf8"],
        )
        self.assertEqual(hybrid_key.hex(), vec["expected_hybrid_aead_key_hex"])

        with self.assertRaises(ValueError):
            pq256.derive_hybrid256_key(b"\x00" * 31, cl_ss, mlkem_ct, eph_pub, recip_hash, "s", "a")
        with self.assertRaises(TypeError):
            pq256.derive_hybrid256_key(pq_ss, cl_ss, mlkem_ct, eph_pub, recip_hash, None, "a")  # type: ignore[arg-type]

    def test_rfc6962_merkle_roots_proofs_and_tamper_rejection(self) -> None:
        self.assertEqual(
            pq256.empty_tree_root().hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )

        # Second-preimage resistance
        l0 = pq256.hash_leaf("rec-0")
        l1 = pq256.hash_leaf("rec-1")
        internal = pq256.hash_node(l0, l1)
        self.assertNotEqual(pq256.hash_leaf(l0 + l1), internal)
        self.assertNotEqual(pq256.hash_leaf(b"\x01" + l0 + l1), internal)

        log = pq256.MerkleAuditLog()
        for i in range(100):
            log.append(f"kairos-vector-leaf-{i}")

        mv = self.vectors["rfc6962_merkle"]
        for sz_str, want_hex in mv["roots_by_size"].items():
            self.assertEqual(log.root_at(int(sz_str)).hex(), want_hex, f"root_at({sz_str})")

        # Inclusion proof vector + 1-bit tamper rejection
        inc_vec = mv["inclusion_proof"]
        inc_proof = log.generate_inclusion_proof(inc_vec["leaf_index"], inc_vec["tree_size"])
        self.assertEqual([h.hex() for h in inc_proof.hashes], inc_vec["hashes_hex"])
        leaf_str = f"kairos-vector-leaf-{inc_vec['leaf_index']}"
        root100 = log.root()
        self.assertTrue(pq256.verify_inclusion_proof(inc_proof, leaf_str, root100))
        self.assertFalse(pq256.verify_inclusion_proof(inc_proof, leaf_str + "!", root100))

        for i in range(len(inc_proof.hashes)):
            bad_hashes = [bytearray(h) for h in inc_proof.hashes]
            bad_hashes[i][0] ^= 0x01
            bad_proof = pq256.InclusionProof(
                leaf_index=inc_proof.leaf_index,
                tree_size=inc_proof.tree_size,
                hashes=tuple(bytes(h) for h in bad_hashes),
            )
            self.assertFalse(pq256.verify_inclusion_proof(bad_proof, leaf_str, root100))

        # Consistency proof vector + 1-bit tamper & forked history rejection
        cons_vec = mv["consistency_proof"]
        cons_proof = log.generate_consistency_proof(cons_vec["old_size"], cons_vec["new_size"])
        self.assertEqual([h.hex() for h in cons_proof.hashes], cons_vec["hashes_hex"])
        root33 = log.root_at(cons_vec["old_size"])
        self.assertTrue(pq256.verify_consistency_proof(cons_proof, root33, root100))

        for i in range(len(cons_proof.hashes)):
            bad_hashes = [bytearray(h) for h in cons_proof.hashes]
            bad_hashes[i][31] ^= 0x80
            bad_proof = pq256.ConsistencyProof(
                old_size=cons_proof.old_size,
                new_size=cons_proof.new_size,
                hashes=tuple(bytes(h) for h in bad_hashes),
            )
            self.assertFalse(pq256.verify_consistency_proof(bad_proof, root33, root100))

        forked = pq256.MerkleAuditLog(max_leaves=100)
        for i in range(100):
            forked.append("kairos-vector-leaf-5-FORKED" if i == 5 else f"kairos-vector-leaf-{i}")
        with self.assertRaises(ValueError):
            forked.append("overflow")
        forked_proof = forked.generate_consistency_proof(cons_vec["old_size"], cons_vec["new_size"])
        self.assertFalse(pq256.verify_consistency_proof(forked_proof, root33, forked.root()))

    def test_large_consistency_proof_over_2pow32(self) -> None:
        old_size = (1 << 32) + 1
        new_size = (1 << 32) + 2
        left_sub = hashlib.sha256(b"complete-subtree-2pow32").digest()
        leaf_a = pq256.hash_leaf("leaf-at-2pow32")
        leaf_b = pq256.hash_leaf("leaf-at-2pow32-plus-1")
        old_root = pq256.hash_node(left_sub, leaf_a)
        new_root = pq256.hash_node(left_sub, pq256.hash_node(leaf_a, leaf_b))
        proof = pq256.ConsistencyProof(old_size, new_size, (leaf_a, leaf_b, left_sub))
        self.assertTrue(pq256.verify_consistency_proof(proof, old_root, new_root))


if __name__ == "__main__":
    unittest.main(verbosity=2)
