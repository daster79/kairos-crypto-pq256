// SPDX-License-Identifier: MIT
// Copyright 2026 Kairos Rails Cryptography Contributors

package pq256

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"testing"
)

func referenceMTH(leaves [][]byte) [32]byte {
	n := len(leaves)
	if n == 0 {
		return sha256.Sum256(nil)
	}
	if n == 1 {
		return HashLeaf(leaves[0])
	}
	k := int(largestPowerOfTwoLessThan(uint64(n)))
	return HashNode(referenceMTH(leaves[:k]), referenceMTH(leaves[k:]))
}

func TestMerkleDomainSeparationPreventsSecondPreimage(t *testing.T) {
	log := NewMerkleAuditLog()
	empty := log.Root()
	const wantEmptyHex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got := hex.EncodeToString(empty[:]); got != wantEmptyHex {
		t.Fatalf("empty root mismatch: got %s, want %s", got, wantEmptyHex)
	}
	if HashLeaf(nil) == empty {
		t.Fatalf("HashLeaf(nil) collided with empty tree root")
	}

	l0 := HashLeaf([]byte("metering-record-0"))
	l1 := HashLeaf([]byte("metering-record-1"))
	internal := HashNode(l0, l1)

	concat64 := append(append([]byte{}, l0[:]...), l1[:]...)
	if HashLeaf(concat64) == internal {
		t.Fatalf("second-preimage collision: HashLeaf(l0||l1) == HashNode(l0, l1)")
	}
	withPrefix := append([]byte{MerkleNodePrefix}, concat64...)
	if HashLeaf(withPrefix) == internal {
		t.Fatalf("second-preimage collision: HashLeaf(0x01||l0||l1) == HashNode(l0, l1)")
	}

	log2 := NewMerkleAuditLog()
	_, _, _ = log2.Append([]byte("metering-record-0"))
	_, _, _ = log2.Append([]byte("metering-record-1"))

	forged := NewMerkleAuditLog()
	_, _, _ = forged.Append(concat64)
	if log2.Root() == forged.Root() {
		t.Fatalf("2-leaf tree root collided with 1-leaf second-preimage forgery")
	}
}

func TestMerkleAuditEventTypesAndBoundsFailClosed(t *testing.T) {
	if MaxLeaves != 1_048_576 {
		t.Fatalf("MaxLeaves must be 1_048_576, got %d", MaxLeaves)
	}
	if _, err := NewMerkleAuditLogWithLimit(0); !errors.Is(err, ErrMerkleInvalidLimit) {
		t.Fatalf("expected ErrMerkleInvalidLimit for 0, got %v", err)
	}
	if _, err := NewMerkleAuditLogWithLimit(MaxLeaves + 1); !errors.Is(err, ErrMerkleInvalidLimit) {
		t.Fatalf("expected ErrMerkleInvalidLimit for MaxLeaves+1, got %v", err)
	}

	log, err := NewMerkleAuditLogWithLimit(3)
	if err != nil {
		t.Fatalf("NewMerkleAuditLogWithLimit: %v", err)
	}

	entries := []AuditEntry{
		{
			Type:          AuditEventMetering,
			TimestampUnix: 1766348147,
			SubjectID:     "job-mesh-001",
			Payload:       []byte(`{"compute_ms":4200,"tokens":16384}`),
		},
		{
			Type:          AuditEventGDPRErasure,
			TimestampUnix: 1766348150,
			SubjectID:     "gdpr-req-art17-991",
			Payload:       []byte(`{"erased_key_id":"dek-7731","verified":true}`),
		},
		{
			Type:          AuditEventAuditSlash,
			TimestampUnix: 1766348155,
			SubjectID:     "peer-divergent-42",
			Payload:       []byte(`{"slash_units":500,"depth":2}`),
		},
	}

	for i, e := range entries {
		idx, leafHash, err := log.AppendEvent(e)
		if err != nil {
			t.Fatalf("AppendEvent[%d]: %v", i, err)
		}
		if idx != uint64(i) {
			t.Fatalf("expected index %d, got %d", i, idx)
		}
		if leafHash != HashLeaf(e.CanonicalBytes()) {
			t.Fatalf("leaf hash mismatch at %d", i)
		}
	}

	rootBefore := log.Root()
	if _, _, err := log.Append([]byte("overflow-entry")); !errors.Is(err, ErrMerkleLogFull) {
		t.Fatalf("expected ErrMerkleLogFull on capacity overflow, got %v", err)
	}
	if log.Size() != 3 || log.Root() != rootBefore {
		t.Fatalf("log state mutated after failed capacity-exceeded append")
	}

	for i, e := range entries {
		proof, err := log.GenerateInclusionProof(uint64(i), 3)
		if err != nil {
			t.Fatalf("GenerateInclusionProof(%d, 3): %v", i, err)
		}
		if !VerifyInclusionProof(proof, e.CanonicalBytes(), rootBefore) {
			t.Fatalf("VerifyInclusionProof failed for event %d (%s)", i, e.Type)
		}
	}
}

func TestMerkleInclusionProofs1To257ExhaustiveAndTamperRejection(t *testing.T) {
	log := NewMerkleAuditLog()
	var payloads [][]byte
	roots := make([][32]byte, 258)
	roots[0] = log.Root()

	if _, err := log.GenerateInclusionProof(0, 0); !errors.Is(err, ErrMerkleInvalidSize) {
		t.Fatalf("expected ErrMerkleInvalidSize on empty tree, got %v", err)
	}

	for n := 1; n <= 257; n++ {
		payload := []byte(fmt.Sprintf("kairos-audit-leaf-%04d", n-1))
		idx, _, err := log.Append(payload)
		if err != nil || idx != uint64(n-1) {
			t.Fatalf("Append(%d): idx=%d err=%v", n-1, idx, err)
		}
		payloads = append(payloads, payload)

		gotRoot := log.Root()
		roots[n] = gotRoot

		if n <= 65 || n == 127 || n == 128 || n == 129 || n == 255 || n == 256 || n == 257 {
			wantRoot := referenceMTH(payloads)
			if gotRoot != wantRoot {
				t.Fatalf("root mismatch at n=%d: got %x, want %x", n, gotRoot, wantRoot)
			}
		}

		fullCheck := n <= 65 || n == 127 || n == 128 || n == 129 || n == 255 || n == 256 || n == 257
		for leaf := 0; leaf < n; leaf++ {
			if !fullCheck && leaf != 0 && leaf != n/2 && leaf != n-1 {
				continue
			}
			proof, err := log.GenerateInclusionProof(uint64(leaf), uint64(n))
			if err != nil {
				t.Fatalf("GenerateInclusionProof(%d, %d): %v", leaf, n, err)
			}
			if !VerifyInclusionProof(proof, payloads[leaf], gotRoot) {
				t.Fatalf("valid inclusion proof rejected for leaf=%d, n=%d", leaf, n)
			}

			if n <= 33 || n == 128 || n == 257 {
				tamperedLeaf := append([]byte(nil), payloads[leaf]...)
				tamperedLeaf[len(tamperedLeaf)-1] ^= 0x01
				if VerifyInclusionProof(proof, tamperedLeaf, gotRoot) {
					t.Fatalf("1-bit tampered leaf accepted for leaf=%d, n=%d", leaf, n)
				}

				for hIdx := range proof.Hashes {
					for bit := 0; bit < 256; bit += 37 {
						badProof := &InclusionProof{
							LeafIndex: proof.LeafIndex,
							TreeSize:  proof.TreeSize,
							Hashes:    append([][32]byte(nil), proof.Hashes...),
						}
						badProof.Hashes[hIdx][bit/8] ^= 1 << uint(bit%8)
						if VerifyInclusionProof(badProof, payloads[leaf], gotRoot) {
							t.Fatalf("1-bit tampered sibling accepted: n=%d leaf=%d hIdx=%d bit=%d", n, leaf, hIdx, bit)
						}
					}
				}

				if len(proof.Hashes) > 0 {
					trunc := &InclusionProof{
						LeafIndex: proof.LeafIndex,
						TreeSize:  proof.TreeSize,
						Hashes:    proof.Hashes[:len(proof.Hashes)-1],
					}
					if VerifyInclusionProof(trunc, payloads[leaf], gotRoot) {
						t.Fatalf("truncated inclusion proof accepted for leaf=%d, n=%d", leaf, n)
					}
				}
				extra := &InclusionProof{
					LeafIndex: proof.LeafIndex,
					TreeSize:  proof.TreeSize,
					Hashes:    append(append([][32]byte(nil), proof.Hashes...), [32]byte{0x42}),
				}
				if VerifyInclusionProof(extra, payloads[leaf], gotRoot) {
					t.Fatalf("extra-hash inclusion proof accepted for leaf=%d, n=%d", leaf, n)
				}
			}
		}

		if _, err := log.GenerateInclusionProof(uint64(n), uint64(n)); !errors.Is(err, ErrMerkleInvalidIndex) {
			t.Fatalf("expected ErrMerkleInvalidIndex for leaf=%d, n=%d, got %v", n, n, err)
		}
	}

	for n := 0; n <= 257; n++ {
		r, err := log.RootAt(uint64(n))
		if err != nil || r != roots[n] {
			t.Fatalf("RootAt(%d) mismatch: err=%v", n, err)
		}
	}
	if _, err := log.RootAt(258); !errors.Is(err, ErrMerkleInvalidSize) {
		t.Fatalf("expected ErrMerkleInvalidSize for RootAt(258), got %v", err)
	}
}

func TestMerkleConsistencyProofsExhaustiveAndTamperRejection(t *testing.T) {
	log := NewMerkleAuditLog()
	const maxN = 257
	roots := make([][32]byte, maxN+1)
	roots[0] = log.Root()

	for n := 1; n <= maxN; n++ {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(n))
		if _, _, err := log.Append(b[:]); err != nil {
			t.Fatalf("Append(%d): %v", n, err)
		}
		roots[n] = log.Root()
	}

	for newSize := uint64(0); newSize <= 65; newSize++ {
		for oldSize := uint64(0); oldSize <= newSize; oldSize++ {
			proof, err := log.GenerateConsistencyProof(oldSize, newSize)
			if err != nil {
				t.Fatalf("GenerateConsistencyProof(%d, %d): %v", oldSize, newSize, err)
			}
			if !VerifyConsistencyProof(proof, roots[oldSize], roots[newSize]) {
				t.Fatalf("valid consistency proof rejected for (%d -> %d)", oldSize, newSize)
			}

			if oldSize > 0 && oldSize < newSize {
				badOld := roots[oldSize]
				badOld[0] ^= 0x01
				if VerifyConsistencyProof(proof, badOld, roots[newSize]) {
					t.Fatalf("tampered oldRoot accepted for (%d -> %d)", oldSize, newSize)
				}
				badNew := roots[newSize]
				badNew[31] ^= 0x80
				if VerifyConsistencyProof(proof, roots[oldSize], badNew) {
					t.Fatalf("tampered newRoot accepted for (%d -> %d)", oldSize, newSize)
				}
				for i := range proof.Hashes {
					badProof := &ConsistencyProof{
						OldSize: proof.OldSize,
						NewSize: proof.NewSize,
						Hashes:  append([][32]byte(nil), proof.Hashes...),
					}
					badProof.Hashes[i][i%32] ^= 0x01
					if VerifyConsistencyProof(badProof, roots[oldSize], roots[newSize]) {
						t.Fatalf("1-bit tampered consistency proof accepted: (%d -> %d) hash[%d]", oldSize, newSize, i)
					}
				}
			}
		}
	}

	boundarySizes := []uint64{0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257}
	for _, newSize := range boundarySizes {
		for _, oldSize := range boundarySizes {
			if oldSize > newSize {
				if _, err := log.GenerateConsistencyProof(oldSize, newSize); !errors.Is(err, ErrMerkleInvalidSize) {
					t.Fatalf("expected ErrMerkleInvalidSize for (%d -> %d), got %v", oldSize, newSize, err)
				}
				continue
			}
			proof, err := log.GenerateConsistencyProof(oldSize, newSize)
			if err != nil {
				t.Fatalf("GenerateConsistencyProof(%d, %d): %v", oldSize, newSize, err)
			}
			if !VerifyConsistencyProof(proof, roots[oldSize], roots[newSize]) {
				t.Fatalf("boundary consistency proof rejected for (%d -> %d)", oldSize, newSize)
			}
		}
	}

	// Forked history attack: mutating one historical leaf MUST fail consistency proof verification.
	forked := NewMerkleAuditLog()
	for n := 1; n <= 32; n++ {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(n))
		if n == 7 {
			b[7] ^= 0xFF
		}
		_, _, _ = forked.Append(b[:])
	}
	forkedProof, err := forked.GenerateConsistencyProof(16, 32)
	if err != nil {
		t.Fatalf("forked GenerateConsistencyProof: %v", err)
	}
	if VerifyConsistencyProof(forkedProof, roots[16], forked.Root()) {
		t.Fatalf("forked history passed consistency check against original STH(16)")
	}
}

func TestMerkleSignedTreeHeadLowSAndTamperRejection(t *testing.T) {
	signer, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	other, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity(other): %v", err)
	}

	log := NewMerkleAuditLog()
	for i := 0; i < 17; i++ {
		_, _, _ = log.Append([]byte(fmt.Sprintf("event-%d", i)))
	}

	unsigned := log.TreeHead(1766348200)
	if unsigned.TreeSize != 17 || unsigned.RootHash != log.Root() || unsigned.SignatureLowSB64 != "" {
		t.Fatalf("unexpected unsigned TreeHead: %+v", unsigned)
	}
	if VerifyTreeHeadSignature(&unsigned, signer.V2PublicKeyID) {
		t.Fatalf("unsigned STH unexpectedly verified")
	}

	if _, err := log.SignTreeHead(nil, 1766348200); !errors.Is(err, ErrMerkleInvalidSigner) {
		t.Fatalf("expected ErrMerkleInvalidSigner for nil signer, got %v", err)
	}

	sth, err := log.SignTreeHead(signer, 1766348200)
	if err != nil {
		t.Fatalf("SignTreeHead: %v", err)
	}
	if !VerifyTreeHeadSignature(sth, signer.V2PublicKeyID) {
		t.Fatalf("valid STH signature rejected")
	}
	if VerifyTreeHeadSignature(sth, "") || VerifyTreeHeadSignature(sth, other.V2PublicKeyID) {
		t.Fatalf("wrong or empty pinned signer accepted")
	}

	highS, err := MakeMalleableHighS(sth.SignatureLowSB64)
	if err != nil {
		t.Fatalf("MakeMalleableHighS: %v", err)
	}
	malleableSTH := *sth
	malleableSTH.SignatureLowSB64 = highS
	if VerifyTreeHeadSignature(&malleableSTH, signer.V2PublicKeyID) {
		t.Fatalf("malleable High-S STH signature accepted")
	}

	badSize := *sth
	badSize.TreeSize++
	if VerifyTreeHeadSignature(&badSize, signer.V2PublicKeyID) {
		t.Fatalf("tampered TreeSize accepted")
	}
	badRoot := *sth
	badRoot.RootHash[0] ^= 0x01
	if VerifyTreeHeadSignature(&badRoot, signer.V2PublicKeyID) {
		t.Fatalf("tampered RootHash accepted")
	}
	badTS := *sth
	badTS.TimestampUnix++
	if VerifyTreeHeadSignature(&badTS, signer.V2PublicKeyID) {
		t.Fatalf("tampered TimestampUnix accepted")
	}

	// M2 regression: SignTreeHead derives V2PublicKeyID when empty and rejects mismatched V2PublicKeyID.
	t.Run("SignerKeyIDValidationAndDerivation", func(t *testing.T) {
		emptyIDSigner := &Identity{PrivateKey: signer.PrivateKey}
		derivedSTH, err := log.SignTreeHead(emptyIDSigner, 1766348201)
		if err != nil {
			t.Fatalf("log.SignTreeHead with empty V2PublicKeyID failed: %v", err)
		}
		if derivedSTH.SignerPublicKeyID != signer.V2PublicKeyID {
			t.Fatalf("derived STH SignerPublicKeyID mismatch: got %s want %s",
				derivedSTH.SignerPublicKeyID, signer.V2PublicKeyID)
		}
		if !VerifyTreeHeadSignature(derivedSTH, signer.V2PublicKeyID) {
			t.Fatalf("derived STH failed signature verification")
		}

		mismatchedSigner := &Identity{
			PrivateKey:    signer.PrivateKey,
			V2PublicKeyID: other.V2PublicKeyID,
		}
		if _, err := log.SignTreeHead(mismatchedSigner, 1766348202); !errors.Is(err, ErrMerkleInvalidSigner) {
			t.Fatalf("expected ErrMerkleInvalidSigner for mismatched V2PublicKeyID, got %v", err)
		}
		manualSTH := log.TreeHead(1766348203)
		if err := SignTreeHead(&manualSTH, mismatchedSigner); !errors.Is(err, ErrMerkleInvalidSigner) {
			t.Fatalf("expected ErrMerkleInvalidSigner from SignTreeHead for mismatched V2PublicKeyID, got %v", err)
		}
	})
}

func TestMerkleConcurrentRaceSafety(t *testing.T) {
	signer, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	log := NewMerkleAuditLog()

	const writers = 8
	const perWriter = 128
	var wg sync.WaitGroup

	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(wid int) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				payload := []byte(fmt.Sprintf("w%d-seq%d", wid, i))
				idx, leafHash, err := log.Append(payload)
				if err != nil {
					t.Errorf("concurrent Append failed: %v", err)
					return
				}
				sth := log.TreeHead(1766348300 + int64(i))
				if sth.TreeSize <= idx {
					t.Errorf("snapshot size %d <= appended idx %d", sth.TreeSize, idx)
					return
				}
				proof, err := log.GenerateInclusionProof(idx, sth.TreeSize)
				if err != nil {
					t.Errorf("concurrent GenerateInclusionProof(%d, %d): %v", idx, sth.TreeSize, err)
					return
				}
				if !VerifyInclusionProofByHash(proof, leafHash, sth.RootHash) {
					t.Errorf("concurrent inclusion proof failed for idx=%d size=%d", idx, sth.TreeSize)
					return
				}
			}
		}(w)
	}

	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func(rid int) {
			defer wg.Done()
			var prevSize uint64
			prevRoot := EmptyTreeRoot()
			for i := 0; i < 64; i++ {
				sth, err := log.SignTreeHead(signer, 1766348400+int64(rid*100+i))
				if err != nil {
					t.Errorf("concurrent SignTreeHead: %v", err)
					return
				}
				if !VerifyTreeHeadSignature(sth, signer.V2PublicKeyID) {
					t.Errorf("concurrent STH signature failed")
					return
				}
				if sth.TreeSize >= prevSize {
					cp, err := log.GenerateConsistencyProof(prevSize, sth.TreeSize)
					if err != nil {
						t.Errorf("concurrent GenerateConsistencyProof(%d, %d): %v", prevSize, sth.TreeSize, err)
						return
					}
					if !VerifyConsistencyProof(cp, prevRoot, sth.RootHash) {
						t.Errorf("concurrent consistency proof failed (%d -> %d)", prevSize, sth.TreeSize)
						return
					}
					prevSize = sth.TreeSize
					prevRoot = sth.RootHash
				}
			}
		}(r)
	}

	wg.Wait()
	if got := log.Size(); got != writers*perWriter {
		t.Fatalf("expected final size %d, got %d", writers*perWriter, got)
	}
}

func BenchmarkMerkleAppend(b *testing.B) {
	log := NewMerkleAuditLog()
	var payload [128]byte
	for i := range payload {
		payload[i] = byte(i*7 + 3)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if log.Size() >= MaxLeaves {
			b.StopTimer()
			log = NewMerkleAuditLog()
			b.StartTimer()
		}
		binary.BigEndian.PutUint64(payload[0:8], uint64(i))
		if _, _, err := log.Append(payload[:]); err != nil {
			b.Fatalf("Append: %v", err)
		}
	}
}

func BenchmarkMerkleInclusionProof100k(b *testing.B) {
	const treeSize = 100_000
	log := NewMerkleAuditLog()
	var payload [64]byte
	for i := 0; i < treeSize; i++ {
		binary.BigEndian.PutUint64(payload[0:8], uint64(i))
		if _, _, err := log.Append(payload[:]); err != nil {
			b.Fatalf("setup Append(%d): %v", i, err)
		}
	}
	root := log.Root()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		idx := uint64(i % treeSize)
		proof, err := log.GenerateInclusionProof(idx, treeSize)
		if err != nil {
			b.Fatalf("GenerateInclusionProof: %v", err)
		}
		if len(proof.Hashes) == 0 || (root[0] == 0xFF && len(proof.Hashes) > 64) {
			b.Fatal("unreachable")
		}
	}
}

func BenchmarkMerkleVerifyInclusionProof100k(b *testing.B) {
	const treeSize = 100_000
	log := NewMerkleAuditLog()
	var payload [64]byte
	for i := 0; i < treeSize; i++ {
		binary.BigEndian.PutUint64(payload[0:8], uint64(i))
		_, _, _ = log.Append(payload[:])
	}
	root := log.Root()
	binary.BigEndian.PutUint64(payload[0:8], 73_331)
	proof, err := log.GenerateInclusionProof(73_331, treeSize)
	if err != nil {
		b.Fatalf("GenerateInclusionProof: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !VerifyInclusionProof(proof, payload[:], root) {
			b.Fatal("VerifyInclusionProof failed")
		}
	}
}

func BenchmarkMerkleConsistencyProof100k(b *testing.B) {
	const treeSize = 100_000
	log := NewMerkleAuditLog()
	var payload [64]byte
	for i := 0; i < treeSize; i++ {
		binary.BigEndian.PutUint64(payload[0:8], uint64(i))
		_, _, _ = log.Append(payload[:])
	}
	oldRoot, _ := log.RootAt(65_537)
	newRoot := log.Root()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cp, err := log.GenerateConsistencyProof(65_537, treeSize)
		if err != nil {
			b.Fatalf("GenerateConsistencyProof: %v", err)
		}
		if !VerifyConsistencyProof(cp, oldRoot, newRoot) {
			b.Fatal("VerifyConsistencyProof failed")
		}
	}
}

func BenchmarkMerkleVerifyConsistencyProof100k(b *testing.B) {
	const treeSize = 100_000
	log := NewMerkleAuditLog()
	var payload [64]byte
	for i := 0; i < treeSize; i++ {
		binary.BigEndian.PutUint64(payload[0:8], uint64(i))
		_, _, _ = log.Append(payload[:])
	}
	oldRoot, _ := log.RootAt(65_537)
	newRoot := log.Root()
	cp, err := log.GenerateConsistencyProof(65_537, treeSize)
	if err != nil {
		b.Fatalf("GenerateConsistencyProof: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !VerifyConsistencyProof(cp, oldRoot, newRoot) {
			b.Fatal("VerifyConsistencyProof failed")
		}
	}
}
