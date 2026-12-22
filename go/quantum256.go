// SPDX-License-Identifier: MIT
// Copyright 2026 Kairos Rails Cryptography Contributors

package pq256

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const (
	// Quantum256SuiteName identifies the zero-dependency Hybrid Post-Quantum 256-bit suite:
	// NIST FIPS 203 ML-KEM-1024 (Category 5 PQ) + ECDH-P256 + length-prefixed FIPS 202
	// SHA3-256 KEM combiner (SP 800-227 / X-Wing style) + AES-256-GCM + Canonical P-256 Low-S.
	Quantum256SuiteName       = "ML-KEM-1024+ECDH-P256+SHA3-256+AES-256-GCM+Kairos-LowS"
	Quantum256KDFDomain       = "kairos/quantum256/hybrid-kdf/v2"
	Quantum256SigDomain       = "kairos/quantum256/envelope-sig/v2"
	Quantum256RecipientDomain = "kairos/quantum256/recipient-id/v2"
)

// Quantum256Identity pairs a classical NIST P-256 signing Identity with a NIST FIPS 203
// ML-KEM-1024 decapsulation keypair and a P-256 ECDH keypair for hybrid post-quantum
// 256-bit authenticated confidentiality.
type Quantum256Identity struct {
	SigningID  *Identity
	MLKEMDecap *mlkem.DecapsulationKey1024
	ECDHPriv   *ecdh.PrivateKey
}

// Quantum256Envelope is a self-verifying, recipient-bound hybrid post-quantum 256-bit sealed message.
type Quantum256Envelope struct {
	Suite             string `json:"suite"`
	SenderPublicKeyID string `json:"sender_public_key_id"`
	RecipientKeyHash  string `json:"recipient_key_hash_b64"`
	EphemeralECDHPub  string `json:"ephemeral_ecdh_pub_b64"`
	MLKEMCiphertext   string `json:"mlkem1024_ciphertext_b64"`
	Nonce12B64        string `json:"nonce12_b64"`
	CiphertextB64     string `json:"ciphertext_b64"`
	AAD               string `json:"aad"`
	SignatureLowSB64  string `json:"signature_low_s_b64"`
}

// GenerateQuantum256Identity creates a fresh zero-dependency ML-KEM-1024 + P-256 hybrid identity.
func GenerateQuantum256Identity() (*Quantum256Identity, error) {
	sigID, err := GenerateIdentity()
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, fmt.Errorf("kairos quantum256: mlkem1024 keygen: %w", err)
	}
	ecdhPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("kairos quantum256: ecdh-p256 keygen: %w", err)
	}
	return &Quantum256Identity{
		SigningID:  sigID,
		MLKEMDecap: dk,
		ECDHPriv:   ecdhPriv,
	}, nil
}

// EncapsulationKeyB64 returns the recipient's canonical unpadded base64url ML-KEM-1024 public key (1,568 bytes).
func (q *Quantum256Identity) EncapsulationKeyB64() string {
	if q == nil || q.MLKEMDecap == nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(q.MLKEMDecap.EncapsulationKey().Bytes())
}

// ECDHPublicKeyB64 returns the recipient's canonical unpadded base64url 65-byte uncompressed P-256 ECDH public key.
func (q *Quantum256Identity) ECDHPublicKeyB64() string {
	if q == nil || q.ECDHPriv == nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(q.ECDHPriv.PublicKey().Bytes())
}

// ComputeRecipientKeyHash derives the domain-separated 32-byte SHA3-256 commitment to a recipient's
// ML-KEM-1024 encapsulation key (1,568 B) and P-256 ECDH uncompressed public key (65 B).
func ComputeRecipientKeyHash(mlkemPubBytes, ecdhPubBytes []byte) [32]byte {
	buf := FrameTranscript(
		[]byte(Quantum256RecipientDomain),
		mlkemPubBytes,
		ecdhPubBytes,
	)
	return sha3.Sum256(buf)
}

// DeriveHybrid256Key implements a length-prefixed SP 800-227 / X-Wing style hybrid KEM combiner
// using FIPS 202 SHA3-256, binding:
//   - ML-KEM-1024 shared secret (32 B)
//   - ECDH-P256 shared secret (32 B)
//   - ML-KEM-1024 ciphertext (1,568 B)
//   - Ephemeral ECDH-P256 uncompressed public key (65 B)
//   - Recipient key hash (32 B)
//   - Sender canonical v2PublicKeyId
//   - Associated Authenticated Data (AAD)
func DeriveHybrid256Key(
	pqSecret, classicalSecret, mlkemCT, ephPubBytes, recipHash []byte,
	senderKeyID, aad string,
) ([32]byte, error) {
	if len(pqSecret) != mlkem.SharedKeySize || len(classicalSecret) != 32 {
		return [32]byte{}, errors.New("kairos quantum256: invalid shared secret length")
	}
	buf := FrameTranscript(
		[]byte(Quantum256KDFDomain),
		pqSecret,
		classicalSecret,
		mlkemCT,
		ephPubBytes,
		recipHash,
		[]byte(senderKeyID),
		[]byte(aad),
	)
	out := sha3.Sum256(buf)
	clear(buf)
	return out, nil
}

// envelopeTranscript serializes all authenticated envelope fields with unambiguous uint32be length prefixes.
func envelopeTranscript(env *Quantum256Envelope) []byte {
	return FrameTranscript(
		[]byte(env.Suite),
		[]byte(env.SenderPublicKeyID),
		[]byte(env.RecipientKeyHash),
		[]byte(env.EphemeralECDHPub),
		[]byte(env.MLKEMCiphertext),
		[]byte(env.Nonce12B64),
		[]byte(env.CiphertextB64),
		[]byte(env.AAD),
	)
}

func decodeStrictRawURL(s string, exactLen, minLen int) ([]byte, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, err
	}
	if base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, errors.New("kairos quantum256: noncanonical base64url encoding")
	}
	if exactLen > 0 && len(b) != exactLen {
		return nil, fmt.Errorf("kairos quantum256: expected %d bytes, got %d", exactLen, len(b))
	}
	if minLen > 0 && len(b) < minLen {
		return nil, fmt.Errorf("kairos quantum256: expected >= %d bytes, got %d", minLen, len(b))
	}
	return b, nil
}

// SealQuantum256 encrypts plaintext to a recipient's ML-KEM-1024 + ECDH-P256 public keys under
// AES-256-GCM with a hybrid SHA3-256 derived 256-bit key, and signs the canonical uint32be
// transcript with the sender's NIST P-256 Low-S identity.
func SealQuantum256(
	sender *Identity,
	recipientMLKEMPub *mlkem.EncapsulationKey1024,
	recipientECDHPub *ecdh.PublicKey,
	aad string,
	plaintext []byte,
) (*Quantum256Envelope, error) {
	if sender == nil || sender.PrivateKey == nil || recipientMLKEMPub == nil || recipientECDHPub == nil {
		return nil, errors.New("kairos quantum256: nil sender or recipient key")
	}
	senderKeyID, err := resolveSignerV2PublicKeyID(sender)
	if err != nil {
		return nil, fmt.Errorf("kairos quantum256: invalid sender identity: %w", err)
	}
	pqShared, mlkemCT := recipientMLKEMPub.Encapsulate()
	defer clear(pqShared)

	ephPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	classicalShared, err := ephPriv.ECDH(recipientECDHPub)
	if err != nil {
		return nil, err
	}
	defer clear(classicalShared)

	ephPubBytes := ephPriv.PublicKey().Bytes()
	recipHash := ComputeRecipientKeyHash(recipientMLKEMPub.Bytes(), recipientECDHPub.Bytes())

	key32, err := DeriveHybrid256Key(pqShared, classicalShared, mlkemCT, ephPubBytes, recipHash[:], senderKeyID, aad)
	if err != nil {
		return nil, err
	}
	defer clear(key32[:])

	iv12 := make([]byte, 12)
	if _, err := rand.Read(iv12); err != nil {
		return nil, err
	}
	ct, err := AesGcmEncrypt(key32[:], iv12, []byte(aad), plaintext)
	if err != nil {
		return nil, err
	}

	env := &Quantum256Envelope{
		Suite:             Quantum256SuiteName,
		SenderPublicKeyID: senderKeyID,
		RecipientKeyHash:  base64.RawURLEncoding.EncodeToString(recipHash[:]),
		EphemeralECDHPub:  base64.RawURLEncoding.EncodeToString(ephPubBytes),
		MLKEMCiphertext:   base64.RawURLEncoding.EncodeToString(mlkemCT),
		Nonce12B64:        base64.RawURLEncoding.EncodeToString(iv12),
		CiphertextB64:     base64.RawURLEncoding.EncodeToString(ct),
		AAD:               aad,
	}
	sig, err := SignLowS(Quantum256SigDomain, envelopeTranscript(env), sender.PrivateKey)
	if err != nil {
		return nil, err
	}
	env.SignatureLowSB64 = sig
	return env, nil
}

// OpenQuantum256 enforces fail-closed pinned sender verification, constant-time recipient key
// hash binding, canonical Low-S signature verification BEFORE decapsulation, strict canonical
// base64url decoding, and explicit zeroization of all session secrets.
func OpenQuantum256(
	recipient *Quantum256Identity,
	expectedSenderPublicKeyID string,
	env *Quantum256Envelope,
) ([]byte, error) {
	if recipient == nil || recipient.MLKEMDecap == nil || recipient.ECDHPriv == nil || env == nil {
		return nil, errors.New("kairos quantum256: nil recipient identity or envelope")
	}
	if strings.TrimSpace(expectedSenderPublicKeyID) == "" {
		return nil, errors.New("kairos quantum256: expectedSenderPublicKeyID is required (fail-closed pinning)")
	}
	if env.Suite != Quantum256SuiteName {
		return nil, errors.New("kairos quantum256: unexpected suite")
	}
	if len(env.SenderPublicKeyID) != len(expectedSenderPublicKeyID) ||
		subtle.ConstantTimeCompare([]byte(env.SenderPublicKeyID), []byte(expectedSenderPublicKeyID)) != 1 {
		return nil, errors.New("kairos quantum256: sender key mismatch (pinned key required)")
	}

	expectedRecipHash := ComputeRecipientKeyHash(
		recipient.MLKEMDecap.EncapsulationKey().Bytes(),
		recipient.ECDHPriv.PublicKey().Bytes(),
	)
	gotRecipHash, err := decodeStrictRawURL(env.RecipientKeyHash, 32, 0)
	if err != nil || subtle.ConstantTimeCompare(gotRecipHash, expectedRecipHash[:]) != 1 {
		return nil, errors.New("kairos quantum256: recipient key hash mismatch")
	}

	if !VerifyLowS(Quantum256SigDomain, envelopeTranscript(env), env.SenderPublicKeyID, env.SignatureLowSB64) {
		return nil, errors.New("kairos quantum256: invalid or malleable sender signature")
	}

	mlkemCT, err := decodeStrictRawURL(env.MLKEMCiphertext, mlkem.CiphertextSize1024, 0)
	if err != nil {
		return nil, err
	}
	pqShared, err := recipient.MLKEMDecap.Decapsulate(mlkemCT)
	if err != nil {
		return nil, err
	}
	defer clear(pqShared)

	ephPubBytes, err := decodeStrictRawURL(env.EphemeralECDHPub, 65, 0)
	if err != nil {
		return nil, err
	}
	ephPub, err := ecdh.P256().NewPublicKey(ephPubBytes)
	if err != nil {
		return nil, err
	}
	classicalShared, err := recipient.ECDHPriv.ECDH(ephPub)
	if err != nil {
		return nil, err
	}
	defer clear(classicalShared)

	iv12, err := decodeStrictRawURL(env.Nonce12B64, 12, 0)
	if err != nil {
		return nil, err
	}
	ct, err := decodeStrictRawURL(env.CiphertextB64, 0, 16)
	if err != nil {
		return nil, err
	}

	key32, err := DeriveHybrid256Key(pqShared, classicalShared, mlkemCT, ephPubBytes, expectedRecipHash[:], env.SenderPublicKeyID, env.AAD)
	if err != nil {
		return nil, err
	}
	defer clear(key32[:])

	return AesGcmDecrypt(key32[:], iv12, []byte(env.AAD), ct)
}
