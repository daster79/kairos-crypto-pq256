// SPDX-License-Identifier: MIT
// Copyright 2026 Kairos Rails Cryptography Contributors

package pq256

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"sync"
)

const (
	// MaxLeaves bounds the in-memory Merkle audit log to 1,048,576 entries (2^20),
	// capping peak hash storage at ~64 MiB and failing closed to prevent OOM DoS.
	MaxLeaves = 1_048_576

	// MerkleLeafPrefix is the RFC 6962 / RFC 9162 §2.1 leaf domain separation byte (0x00).
	MerkleLeafPrefix byte = 0x00
	// MerkleNodePrefix is the RFC 6962 / RFC 9162 §2.1 interior node domain separation byte (0x01).
	MerkleNodePrefix byte = 0x01

	// MerkleSTHDomain is the canonical Low-S signing domain for Signed Tree Heads (STH).
	MerkleSTHDomain = "kairos/merkle-sth/v1"
	// MerkleEntryDomain is the canonical uint32be framing domain for structured audit entries.
	MerkleEntryDomain = "kairos/merkle-entry/v1"

	maxMerkleHeight = 21 // covers heights 0..20 for up to 2^20 leaves
	maxProofHashes  = 64 // strict upper bound against malformed/DoS proofs
)

var (
	// ErrMerkleLogFull is returned fail-closed when appending would exceed the log's leaf capacity.
	ErrMerkleLogFull = errors.New("kairos merkle: audit log reached maximum leaf capacity")
	// ErrMerkleInvalidIndex indicates a leaf index outside [0, treeSize).
	ErrMerkleInvalidIndex = errors.New("kairos merkle: leaf index out of bounds")
	// ErrMerkleInvalidSize indicates a tree size outside valid log bounds or oldSize > newSize.
	ErrMerkleInvalidSize = errors.New("kairos merkle: invalid tree size")
	// ErrMerkleInvalidLimit indicates a caller-configured limit outside [1, MaxLeaves].
	ErrMerkleInvalidLimit = errors.New("kairos merkle: max leaves limit must be in [1, MaxLeaves]")
	// ErrMerkleInvalidSigner indicates a nil or malformed NIST P-256 signing identity.
	ErrMerkleInvalidSigner = errors.New("kairos merkle: nil or invalid P-256 signing identity")

	emptyTreeHash = sha256.Sum256(nil)
)

// AuditEventType classifies structured records appended to a MerkleAuditLog.
type AuditEventType string

const (
	// AuditEventMetering records verifiable compute/bandwidth metering receipts.
	AuditEventMetering AuditEventType = "metering"
	// AuditEventGDPRErasure records cryptographic GDPR Art. 17 erasure receipts.
	AuditEventGDPRErasure AuditEventType = "gdpr_art17_erasure"
	// AuditEventAuditSlash records verifiable audit divergence / slashing events.
	AuditEventAuditSlash AuditEventType = "audit_slash"
	// AuditEventGeneric records general-purpose domain audit entries.
	AuditEventGeneric AuditEventType = "generic"
)

// AuditEntry is a structured append-only audit record serialized with unambiguous uint32be
// length-prefixed canonical framing.
type AuditEntry struct {
	Type          AuditEventType `json:"type"`
	TimestampUnix int64          `json:"timestamp_unix"`
	SubjectID     string         `json:"subject_id"`
	Payload       []byte         `json:"payload"`
}

// CanonicalBytes returns the deterministic, uint32be length-prefixed canonical encoding of the entry.
func (e AuditEntry) CanonicalBytes() []byte {
	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], uint64(e.TimestampUnix))

	return FrameTranscript(
		[]byte(MerkleEntryDomain),
		[]byte(e.Type),
		tsBuf[:],
		[]byte(e.SubjectID),
		e.Payload,
	)
}

// EmptyTreeRoot returns the RFC 6962 §2.1 empty tree hash MTH({}) = SHA-256("").
func EmptyTreeRoot() [32]byte {
	return emptyTreeHash
}

// HashLeaf computes the RFC 6962 domain-separated leaf hash SHA-256(0x00 || payload),
// preventing second-preimage forgery against interior nodes.
func HashLeaf(payload []byte) [32]byte {
	if len(payload) < 512 {
		var buf [512]byte
		buf[0] = MerkleLeafPrefix
		copy(buf[1:], payload)
		return sha256.Sum256(buf[:1+len(payload)])
	}
	h := sha256.New()
	var prefix [1]byte
	prefix[0] = MerkleLeafPrefix
	h.Write(prefix[:])
	h.Write(payload)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// HashNode computes the RFC 6962 domain-separated interior node hash SHA-256(0x01 || left || right),
// preventing second-preimage forgery against leaves.
func HashNode(left, right [32]byte) [32]byte {
	var buf [65]byte
	buf[0] = MerkleNodePrefix
	copy(buf[1:33], left[:])
	copy(buf[33:65], right[:])
	return sha256.Sum256(buf[:])
}

// InclusionProof is an RFC 6962 O(log2 N) Merkle audit path proving LeafIndex is included
// in a tree of size TreeSize.
type InclusionProof struct {
	LeafIndex uint64     `json:"leaf_index"`
	TreeSize  uint64     `json:"tree_size"`
	Hashes    [][32]byte `json:"hashes"`
}

// ConsistencyProof is an RFC 6962 O(log2 N) proof that a tree of size OldSize is an immutable
// append-only prefix of a tree of size NewSize.
type ConsistencyProof struct {
	OldSize uint64     `json:"old_size"`
	NewSize uint64     `json:"new_size"`
	Hashes  [][32]byte `json:"hashes"`
}

// SignedTreeHead (STH) commits to the Merkle root hash at a given TreeSize and timestamp,
// optionally authenticated with a canonical NIST P-256 Low-S signature.
type SignedTreeHead struct {
	TreeSize          uint64   `json:"tree_size"`
	RootHash          [32]byte `json:"root_hash"`
	TimestampUnix     int64    `json:"timestamp_unix"`
	SignerPublicKeyID string   `json:"signer_public_key_id,omitempty"`
	SignatureLowSB64  string   `json:"signature_low_s_b64,omitempty"`
}

// RootHashHex returns the lowercase hexadecimal representation of RootHash.
func (s SignedTreeHead) RootHashHex() string {
	return hex.EncodeToString(s.RootHash[:])
}

// sthTranscript produces the fixed 48-byte canonical binary signing transcript:
// uint64be(TreeSize) || RootHash[32] || uint64be(TimestampUnix).
func sthTranscript(sth *SignedTreeHead) [48]byte {
	var out [48]byte
	binary.BigEndian.PutUint64(out[0:8], sth.TreeSize)
	copy(out[8:40], sth.RootHash[:])
	binary.BigEndian.PutUint64(out[40:48], uint64(sth.TimestampUnix))
	return out
}

// MerkleAuditLog is a concurrency-safe, bounded, append-only RFC 6962 / RFC 9162 transparency log.
// Complete power-of-two subtrees are cached per level on append, yielding amortized O(1) hashing
// per Append and O(log2 N) Root, InclusionProof, and ConsistencyProof generation.
type MerkleAuditLog struct {
	mu        sync.RWMutex
	maxLeaves uint64
	size      uint64
	levels    [maxMerkleHeight][][32]byte
}

// NewMerkleAuditLog creates a new bounded RFC 6962 MerkleAuditLog with capacity MaxLeaves (1,048,576).
func NewMerkleAuditLog() *MerkleAuditLog {
	return &MerkleAuditLog{
		maxLeaves: MaxLeaves,
	}
}

// NewMerkleAuditLogWithLimit creates a bounded MerkleAuditLog with a custom cap in [1, MaxLeaves].
func NewMerkleAuditLogWithLimit(maxLeaves int) (*MerkleAuditLog, error) {
	if maxLeaves < 1 || maxLeaves > MaxLeaves {
		return nil, fmt.Errorf("%w: got %d", ErrMerkleInvalidLimit, maxLeaves)
	}
	return &MerkleAuditLog{
		maxLeaves: uint64(maxLeaves),
	}, nil
}

// Size returns the current number of appended leaves.
func (l *MerkleAuditLog) Size() uint64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.size
}

// MaxCapacity returns the configured fail-closed maximum leaf count.
func (l *MerkleAuditLog) MaxCapacity() uint64 {
	return l.maxLeaves
}

// Append hashes payload with RFC 6962 leaf domain separation (0x00 || payload), appends it to the log,
// and updates all newly completed power-of-two internal subtrees. Fails closed if capacity is reached.
func (l *MerkleAuditLog) Append(payload []byte) (uint64, [32]byte, error) {
	leafHash := HashLeaf(payload)

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.size >= l.maxLeaves {
		return 0, [32]byte{}, ErrMerkleLogFull
	}

	idx := l.size
	l.size++
	l.levels[0] = append(l.levels[0], leafHash)

	cur := leafHash
	for lvl := 0; lvl+1 < maxMerkleHeight; lvl++ {
		n := len(l.levels[lvl])
		if (n & 1) != 0 {
			break
		}
		parent := HashNode(l.levels[lvl][n-2], cur)
		l.levels[lvl+1] = append(l.levels[lvl+1], parent)
		cur = parent
	}

	return idx, leafHash, nil
}

// AppendEvent canonically serializes a structured AuditEntry and appends it to the log.
func (l *MerkleAuditLog) AppendEvent(entry AuditEntry) (uint64, [32]byte, error) {
	return l.Append(entry.CanonicalBytes())
}

// Root returns the RFC 6962 Merkle Tree Head MTH(D[0:Size()]) for the current log state.
func (l *MerkleAuditLog) Root() [32]byte {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.size == 0 {
		return emptyTreeHash
	}
	return l.subTreeHashLocked(0, l.size)
}

// RootAt returns the historical RFC 6962 Merkle Tree Head MTH(D[0:treeSize]) for any 0 <= treeSize <= Size().
func (l *MerkleAuditLog) RootAt(treeSize uint64) ([32]byte, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if treeSize > l.size {
		return [32]byte{}, fmt.Errorf("%w: requested %d > current size %d", ErrMerkleInvalidSize, treeSize, l.size)
	}
	if treeSize == 0 {
		return emptyTreeHash, nil
	}
	return l.subTreeHashLocked(0, treeSize), nil
}

// TreeHead returns an unsigned SignedTreeHead snapshot of the current log state.
func (l *MerkleAuditLog) TreeHead(timestampUnix int64) SignedTreeHead {
	l.mu.RLock()
	size := l.size
	var root [32]byte
	if size == 0 {
		root = emptyTreeHash
	} else {
		root = l.subTreeHashLocked(0, size)
	}
	l.mu.RUnlock()

	return SignedTreeHead{
		TreeSize:      size,
		RootHash:      root,
		TimestampUnix: timestampUnix,
	}
}

// SignTreeHead snapshots the current Merkle tree head and signs it with the provided P-256 Low-S identity.
// Signing is performed outside the log lock so concurrent readers and writers are never blocked.
func (l *MerkleAuditLog) SignTreeHead(signer *Identity, timestampUnix int64) (*SignedTreeHead, error) {
	if _, err := resolveSignerV2PublicKeyID(signer); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMerkleInvalidSigner, err)
	}
	sth := l.TreeHead(timestampUnix)
	if err := SignTreeHead(&sth, signer); err != nil {
		return nil, err
	}
	return &sth, nil
}

// SignTreeHead signs an existing SignedTreeHead in-place using a canonical NIST P-256 Low-S key.
// If signer.V2PublicKeyID is empty, it is derived cleanly from signer.PrivateKey.PublicKey;
// if populated with a mismatched key ID, SignTreeHead fails closed with ErrMerkleInvalidSigner.
func SignTreeHead(sth *SignedTreeHead, signer *Identity) error {
	if sth == nil {
		return errors.New("kairos merkle: nil SignedTreeHead")
	}
	signerKeyID, err := resolveSignerV2PublicKeyID(signer)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrMerkleInvalidSigner, err)
	}
	transcript := sthTranscript(sth)
	sig, err := SignLowS(MerkleSTHDomain, transcript[:], signer.PrivateKey)
	if err != nil {
		return fmt.Errorf("kairos merkle: sign tree head: %w", err)
	}
	sth.SignerPublicKeyID = signerKeyID
	sth.SignatureLowSB64 = sig
	return nil
}

// VerifyTreeHeadSignature verifies a SignedTreeHead's P-256 Low-S signature against a mandatory
// pinned expectedSignerPublicKeyID (fail-closed, rejecting empty keys and malleable High-S).
func VerifyTreeHeadSignature(sth *SignedTreeHead, expectedSignerPublicKeyID string) bool {
	if sth == nil || expectedSignerPublicKeyID == "" || sth.SignerPublicKeyID == "" || sth.SignatureLowSB64 == "" {
		return false
	}
	if len(sth.SignerPublicKeyID) != len(expectedSignerPublicKeyID) ||
		subtle.ConstantTimeCompare([]byte(sth.SignerPublicKeyID), []byte(expectedSignerPublicKeyID)) != 1 {
		return false
	}
	transcript := sthTranscript(sth)
	return VerifyLowS(MerkleSTHDomain, transcript[:], expectedSignerPublicKeyID, sth.SignatureLowSB64)
}

// GenerateInclusionProof builds an O(log2 N) RFC 6962 §2.1.1 audit path proving leafIndex is part
// of the tree at treeSize (where 0 <= leafIndex < treeSize <= Size()).
func (l *MerkleAuditLog) GenerateInclusionProof(leafIndex, treeSize uint64) (*InclusionProof, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()

	if treeSize == 0 || treeSize > l.size {
		return nil, fmt.Errorf("%w: treeSize=%d, logSize=%d", ErrMerkleInvalidSize, treeSize, l.size)
	}
	if leafIndex >= treeSize {
		return nil, fmt.Errorf("%w: leafIndex=%d, treeSize=%d", ErrMerkleInvalidIndex, leafIndex, treeSize)
	}

	capHint := bits.Len64(treeSize)
	hashes := make([][32]byte, 0, capHint)
	l.buildInclusionPathLocked(leafIndex, 0, treeSize, &hashes)

	return &InclusionProof{
		LeafIndex: leafIndex,
		TreeSize:  treeSize,
		Hashes:    hashes,
	}, nil
}

// VerifyInclusionProof verifies an RFC 6962 inclusion proof for a raw leaf payload against expectedRoot.
func VerifyInclusionProof(proof *InclusionProof, leafPayload []byte, expectedRoot [32]byte) bool {
	return VerifyInclusionProofByHash(proof, HashLeaf(leafPayload), expectedRoot)
}

// VerifyInclusionProofByHash verifies an RFC 6962 / RFC 9162 §2.1.3.2 inclusion proof for a
// pre-hashed domain-separated leafHash against expectedRoot (0 heap allocations).
func VerifyInclusionProofByHash(proof *InclusionProof, leafHash, expectedRoot [32]byte) bool {
	if proof == nil || proof.TreeSize == 0 || proof.LeafIndex >= proof.TreeSize || len(proof.Hashes) > maxProofHashes {
		return false
	}

	fn := proof.LeafIndex
	sn := proof.TreeSize - 1
	r := leafHash

	for _, p := range proof.Hashes {
		if sn == 0 {
			return false
		}
		if (fn&1) == 1 || fn == sn {
			r = HashNode(p, r)
			for (fn&1) == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = HashNode(r, p)
		}
		fn >>= 1
		sn >>= 1
	}

	return sn == 0 && subtle.ConstantTimeCompare(r[:], expectedRoot[:]) == 1
}

// GenerateConsistencyProof builds an O(log2 N) RFC 6962 §2.1.2 consistency proof demonstrating that
// the tree of size oldSize is an immutable append-only prefix of the tree of size newSize.
func (l *MerkleAuditLog) GenerateConsistencyProof(oldSize, newSize uint64) (*ConsistencyProof, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()

	if oldSize > newSize || newSize > l.size {
		return nil, fmt.Errorf("%w: oldSize=%d, newSize=%d, logSize=%d", ErrMerkleInvalidSize, oldSize, newSize, l.size)
	}
	if oldSize == 0 || oldSize == newSize {
		return &ConsistencyProof{
			OldSize: oldSize,
			NewSize: newSize,
			Hashes:  nil,
		}, nil
	}

	capHint := bits.Len64(newSize) + 1
	hashes := make([][32]byte, 0, capHint)
	l.buildConsistencyPathLocked(oldSize, 0, newSize, true, &hashes)

	return &ConsistencyProof{
		OldSize: oldSize,
		NewSize: newSize,
		Hashes:  hashes,
	}, nil
}

// VerifyConsistencyProof verifies an RFC 6962 / RFC 9162 §2.1.4.2 consistency proof between
// an older tree head (OldSize, oldRoot) and a newer tree head (NewSize, newRoot) (0 heap allocations).
func VerifyConsistencyProof(proof *ConsistencyProof, oldRoot, newRoot [32]byte) bool {
	if proof == nil || proof.OldSize > proof.NewSize || len(proof.Hashes) > maxProofHashes {
		return false
	}
	if proof.OldSize == 0 {
		if len(proof.Hashes) != 0 {
			return false
		}
		if subtle.ConstantTimeCompare(oldRoot[:], emptyTreeHash[:]) != 1 {
			return false
		}
		if proof.NewSize == 0 {
			return subtle.ConstantTimeCompare(newRoot[:], emptyTreeHash[:]) == 1
		}
		return true
	}
	if proof.OldSize == proof.NewSize {
		return len(proof.Hashes) == 0 && subtle.ConstantTimeCompare(oldRoot[:], newRoot[:]) == 1
	}
	if len(proof.Hashes) == 0 {
		return false
	}

	first := proof.OldSize
	second := proof.NewSize

	var fr, sr [32]byte
	var rest [][32]byte
	if (first & (first - 1)) == 0 {
		fr = oldRoot
		sr = oldRoot
		rest = proof.Hashes
	} else {
		fr = proof.Hashes[0]
		sr = proof.Hashes[0]
		rest = proof.Hashes[1:]
	}

	fn := first - 1
	sn := second - 1
	for (fn & 1) == 1 {
		fn >>= 1
		sn >>= 1
	}

	for _, c := range rest {
		if sn == 0 {
			return false
		}
		if (fn&1) == 1 || fn == sn {
			fr = HashNode(c, fr)
			sr = HashNode(c, sr)
			for (fn&1) == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			sr = HashNode(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}

	return sn == 0 &&
		subtle.ConstantTimeCompare(fr[:], oldRoot[:]) == 1 &&
		subtle.ConstantTimeCompare(sr[:], newRoot[:]) == 1
}

// largestPowerOfTwoLessThan returns the largest k = 2^i strictly less than n (requires n >= 2).
func largestPowerOfTwoLessThan(n uint64) uint64 {
	return uint64(1) << (bits.Len64(n-1) - 1)
}

// subTreeHashLocked computes MTH(D[start:end]) in O(popcount(end-start)) using precomputed
// complete binary subtrees in l.levels.
func (l *MerkleAuditLog) subTreeHashLocked(start, end uint64) [32]byte {
	rem := end - start
	cur := end

	h := bits.TrailingZeros64(rem)
	step := uint64(1) << h
	cur -= step
	acc := l.levels[h][cur>>h]
	rem ^= step

	for rem > 0 {
		h = bits.TrailingZeros64(rem)
		step = uint64(1) << h
		cur -= step
		left := l.levels[h][cur>>h]
		acc = HashNode(left, acc)
		rem ^= step
	}
	return acc
}

func (l *MerkleAuditLog) buildInclusionPathLocked(leafIndex, start, size uint64, out *[][32]byte) {
	if size <= 1 {
		return
	}
	k := largestPowerOfTwoLessThan(size)
	if leafIndex < k {
		l.buildInclusionPathLocked(leafIndex, start, k, out)
		*out = append(*out, l.subTreeHashLocked(start+k, start+size))
	} else {
		l.buildInclusionPathLocked(leafIndex-k, start+k, size-k, out)
		*out = append(*out, l.subTreeHashLocked(start, start+k))
	}
}

func (l *MerkleAuditLog) buildConsistencyPathLocked(m, start, size uint64, complete bool, out *[][32]byte) {
	if m == size {
		if !complete {
			*out = append(*out, l.subTreeHashLocked(start, start+size))
		}
		return
	}
	k := largestPowerOfTwoLessThan(size)
	if m <= k {
		l.buildConsistencyPathLocked(m, start, k, complete, out)
		*out = append(*out, l.subTreeHashLocked(start+k, start+size))
	} else {
		l.buildConsistencyPathLocked(m-k, start+k, size-k, false, out)
		*out = append(*out, l.subTreeHashLocked(start, start+k))
	}
}
