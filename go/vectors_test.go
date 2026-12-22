// SPDX-License-Identifier: MIT
// Copyright 2026 Kairos Rails Cryptography Contributors

package pq256

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

type testVectorBundle struct {
	SchemaVersion string `json:"schema_version"`
	SHA256KATs    []struct {
		Name      string `json:"name"`
		InputUTF8 string `json:"input_utf8"`
		SHA256Hex string `json:"sha256_hex"`
	} `json:"sha256_fips_180_4_kats"`
	P256IdentityExchange struct {
		Domain      string `json:"domain"`
		PayloadUTF8 string `json:"payload_utf8"`
		Valid       []struct {
			Name              string `json:"name"`
			CompressedSec1Hex string `json:"compressed_sec1_hex"`
			V2PublicKeyID     string `json:"v2_public_key_id"`
			SignatureLowSB64  string `json:"signature_low_s_b64"`
		} `json:"valid"`
		InvalidCompressed []string `json:"invalid_compressed_sec1_hex"`
		InvalidV2         []string `json:"invalid_v2_public_key_id"`
	} `json:"p256_identity_exchange"`
	CanonicalFraming []struct {
		Name       string   `json:"name"`
		FieldsUTF8 []string `json:"fields_utf8"`
		FramedHex  string   `json:"framed_hex"`
	} `json:"canonical_framing_uint32be"`
	AuditBuckets struct {
		Domain string `json:"domain"`
		Cases  []struct {
			Namespace    string `json:"namespace"`
			GenesisID    string `json:"genesis_id"`
			JobID        string `json:"job_id"`
			WorkerID     string `json:"worker_id"`
			EpochEntropy string `json:"epoch_entropy"`
			SHA256Hex    string `json:"sha256_hex"`
			BucketBps    uint64 `json:"bucket_bps"`
		} `json:"cases"`
	} `json:"deterministic_audit_buckets"`
	RFC6962Merkle struct {
		RootsBySize    map[string]string `json:"roots_by_size"`
		InclusionProof struct {
			LeafIndex uint64   `json:"leaf_index"`
			TreeSize  uint64   `json:"tree_size"`
			HashesHex []string `json:"hashes_hex"`
		} `json:"inclusion_proof"`
		ConsistencyProof struct {
			OldSize   uint64   `json:"old_size"`
			NewSize   uint64   `json:"new_size"`
			HashesHex []string `json:"hashes_hex"`
		} `json:"consistency_proof"`
	} `json:"rfc6962_merkle"`
	Quantum256KDF struct {
		Suite              string `json:"suite"`
		SenderV2KeyID      string `json:"sender_v2_public_key_id"`
		AADUTF8            string `json:"aad_utf8"`
		ExpectedRecipHex   string `json:"expected_recipient_key_hash_hex"`
		ExpectedAEADKeyHex string `json:"expected_hybrid_aead_key_hex"`
	} `json:"quantum256_hybrid_kdf"`
}

func TestCanonicalJSONTestVectorsParity(t *testing.T) {
	path := filepath.Join("..", "vectors", "crypto_test_vectors.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var bundle testVectorBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatalf("unmarshal test vectors: %v", err)
	}

	// 1. SHA-256 FIPS 180-4 KATs
	for _, kat := range bundle.SHA256KATs {
		got := sha256.Sum256([]byte(kat.InputUTF8))
		if hex.EncodeToString(got[:]) != kat.SHA256Hex {
			t.Fatalf("SHA-256 KAT %s mismatch: got %x want %s", kat.Name, got, kat.SHA256Hex)
		}
	}

	// 2. P-256 bidirectional key ID exchange & Low-S verification
	ex := bundle.P256IdentityExchange
	for _, v := range ex.Valid {
		pub, err := FromCompressedHex(v.CompressedSec1Hex)
		if err != nil {
			t.Fatalf("vector %s FromCompressedHex: %v", v.Name, err)
		}
		if pub.ToV2PublicKeyID() != v.V2PublicKeyID {
			t.Fatalf("vector %s v2PublicKeyId mismatch", v.Name)
		}
		if !VerifyLowS(ex.Domain, []byte(ex.PayloadUTF8), v.V2PublicKeyID, v.SignatureLowSB64) {
			t.Fatalf("vector %s Low-S signature failed verification", v.Name)
		}
	}
	for _, bad := range ex.InvalidCompressed {
		if _, err := FromCompressedHex(bad); err == nil {
			t.Fatalf("invalid compressed hex vector unexpectedly accepted: %q", bad)
		}
	}
	for _, bad := range ex.InvalidV2 {
		if _, err := FromV2PublicKeyID(bad); err == nil {
			t.Fatalf("invalid v2PublicKeyId vector unexpectedly accepted: %q", bad)
		}
	}

	// 3. uint32be canonical transcript framing
	for _, f := range bundle.CanonicalFraming {
		fields := make([][]byte, len(f.FieldsUTF8))
		for i, s := range f.FieldsUTF8 {
			fields[i] = []byte(s)
		}
		got := hex.EncodeToString(FrameTranscript(fields...))
		if got != f.FramedHex {
			t.Fatalf("framing vector %s mismatch: got %s want %s", f.Name, got, f.FramedHex)
		}
	}

	// 4. Deterministic SHA-256 anti-Sybil audit buckets
	for i, c := range bundle.AuditBuckets.Cases {
		bucket, dig := DeterministicAuditBucketBps(c.Namespace, c.GenesisID, c.JobID, c.WorkerID, c.EpochEntropy)
		if hex.EncodeToString(dig[:]) != c.SHA256Hex || bucket != c.BucketBps {
			t.Fatalf("audit bucket[%d] mismatch: got (%d, %x) want (%d, %s)",
				i, bucket, dig, c.BucketBps, c.SHA256Hex)
		}
	}

	// 5. RFC 6962 Merkle roots, inclusion proof, and consistency proof
	log := NewMerkleAuditLog()
	for i := 0; i < 100; i++ {
		if _, _, err := log.Append([]byte(fmt.Sprintf("kairos-vector-leaf-%d", i))); err != nil {
			t.Fatalf("Append(%d): %v", i, err)
		}
	}
	for szStr, wantHex := range bundle.RFC6962Merkle.RootsBySize {
		sz, err := strconv.ParseUint(szStr, 10, 64)
		if err != nil {
			t.Fatalf("parse size %q: %v", szStr, err)
		}
		gotRoot, err := log.RootAt(sz)
		if err != nil {
			t.Fatalf("RootAt(%d): %v", sz, err)
		}
		if hex.EncodeToString(gotRoot[:]) != wantHex {
			t.Fatalf("RFC 6962 root(%d) mismatch: got %x want %s", sz, gotRoot, wantHex)
		}
	}
	t.Logf("vector100_root_hex=%x", log.Root())

	incVec := bundle.RFC6962Merkle.InclusionProof
	incProof, err := log.GenerateInclusionProof(incVec.LeafIndex, incVec.TreeSize)
	if err != nil {
		t.Fatalf("GenerateInclusionProof: %v", err)
	}
	if len(incProof.Hashes) != len(incVec.HashesHex) {
		t.Fatalf("inclusion proof len mismatch: got %d want %d", len(incProof.Hashes), len(incVec.HashesHex))
	}
	for i, h := range incProof.Hashes {
		if hex.EncodeToString(h[:]) != incVec.HashesHex[i] {
			t.Fatalf("inclusion proof hash[%d] mismatch: got %x want %s", i, h, incVec.HashesHex[i])
		}
	}
	if !VerifyInclusionProof(incProof, []byte(fmt.Sprintf("kairos-vector-leaf-%d", incVec.LeafIndex)), log.Root()) {
		t.Fatalf("vector inclusion proof failed verification")
	}

	consVec := bundle.RFC6962Merkle.ConsistencyProof
	consProof, err := log.GenerateConsistencyProof(consVec.OldSize, consVec.NewSize)
	if err != nil {
		t.Fatalf("GenerateConsistencyProof: %v", err)
	}
	if len(consProof.Hashes) != len(consVec.HashesHex) {
		t.Fatalf("consistency proof len mismatch: got %d want %d", len(consProof.Hashes), len(consVec.HashesHex))
	}
	for i, h := range consProof.Hashes {
		if hex.EncodeToString(h[:]) != consVec.HashesHex[i] {
			t.Fatalf("consistency proof hash[%d] mismatch: got %x want %s", i, h, consVec.HashesHex[i])
		}
	}
	oldRoot, _ := log.RootAt(consVec.OldSize)
	if !VerifyConsistencyProof(consProof, oldRoot, log.Root()) {
		t.Fatalf("vector consistency proof failed verification")
	}

	// 6. Quantum-256 deterministic recipient key hash & hybrid SHA3-256 KDF vector
	mlkemPub := make([]byte, 1568)
	for i := range mlkemPub {
		mlkemPub[i] = byte((i*13 + 7) & 0xff)
	}
	ecdhPub := make([]byte, 65)
	ecdhPub[0] = 0x04
	for i := 0; i < 64; i++ {
		ecdhPub[1+i] = byte((i*17 + 3) & 0xff)
	}
	recipHash := ComputeRecipientKeyHash(mlkemPub, ecdhPub)
	if hex.EncodeToString(recipHash[:]) != bundle.Quantum256KDF.ExpectedRecipHex {
		t.Fatalf("recipient key hash vector mismatch: got %x want %s", recipHash, bundle.Quantum256KDF.ExpectedRecipHex)
	}

	pqSS := make([]byte, 32)
	clSS := make([]byte, 32)
	for i := 0; i < 32; i++ {
		pqSS[i] = byte(i)
		clSS[i] = byte(0xff - i)
	}
	mlkemCT := make([]byte, 1568)
	for i := range mlkemCT {
		mlkemCT[i] = byte((i*29 + 11) & 0xff)
	}
	ephPub := make([]byte, 65)
	ephPub[0] = 0x04
	for i := 0; i < 64; i++ {
		ephPub[1+i] = byte((i*23 + 5) & 0xff)
	}
	hybridKey, err := DeriveHybrid256Key(
		pqSS, clSS, mlkemCT, ephPub, recipHash[:],
		bundle.Quantum256KDF.SenderV2KeyID,
		bundle.Quantum256KDF.AADUTF8,
	)
	if err != nil {
		t.Fatalf("DeriveHybrid256Key: %v", err)
	}
	if hex.EncodeToString(hybridKey[:]) != bundle.Quantum256KDF.ExpectedAEADKeyHex {
		t.Fatalf("hybrid KDF vector mismatch: got %x want %s", hybridKey, bundle.Quantum256KDF.ExpectedAEADKeyHex)
	}
}
