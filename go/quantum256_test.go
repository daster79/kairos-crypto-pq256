// SPDX-License-Identifier: MIT
// Copyright 2026 Kairos Rails Cryptography Contributors

package pq256

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"sync"
	"testing"
)

func TestQuantum256RoundTripAndFailClosedInvariants(t *testing.T) {
	sender, err := GenerateQuantum256Identity()
	if err != nil {
		t.Fatalf("sender keygen: %v", err)
	}
	recipient, err := GenerateQuantum256Identity()
	if err != nil {
		t.Fatalf("recipient keygen: %v", err)
	}

	// Verify exact NIST FIPS 203 ML-KEM-1024 and SEC1 P-256 key sizes.
	if got := len(recipient.MLKEMDecap.EncapsulationKey().Bytes()); got != 1568 {
		t.Fatalf("ML-KEM-1024 EK size mismatch: got %d want 1568", got)
	}
	if got := len(recipient.ECDHPriv.PublicKey().Bytes()); got != 65 {
		t.Fatalf("ECDH P-256 pubkey size mismatch: got %d want 65", got)
	}

	secretMsg := []byte("Kairos PQ-256 authenticated hybrid envelope — ML-KEM-1024 + ECDH-P256 + AES-256-GCM")
	env, err := SealQuantum256(
		sender.SigningID,
		recipient.MLKEMDecap.EncapsulationKey(),
		recipient.ECDHPriv.PublicKey(),
		"kairos/node/peer-01",
		secretMsg,
	)
	if err != nil {
		t.Fatalf("SealQuantum256: %v", err)
	}
	rawCT, err := base64.RawURLEncoding.Strict().DecodeString(env.MLKEMCiphertext)
	if err != nil || len(rawCT) != 1568 {
		t.Fatalf("ML-KEM-1024 ciphertext size mismatch: len=%d err=%v", len(rawCT), err)
	}

	plain, err := OpenQuantum256(recipient, sender.SigningID.V2PublicKeyID, env)
	if err != nil {
		t.Fatalf("OpenQuantum256: %v", err)
	}
	if !bytes.Equal(plain, secretMsg) {
		t.Fatalf("plaintext mismatch: got %q", string(plain))
	}

	// Empty expectedSenderPublicKeyID MUST fail closed.
	if _, err := OpenQuantum256(recipient, "", env); err == nil {
		t.Fatalf("expected empty expectedSenderPublicKeyID to be rejected")
	}

	// Wrong pinned sender MUST fail closed.
	if _, err := OpenQuantum256(recipient, recipient.SigningID.V2PublicKeyID, env); err == nil {
		t.Fatalf("expected pinned sender mismatch error")
	}

	// Non-canonical base64url newline injection MUST fail closed.
	nonCanon := *env
	nonCanon.Nonce12B64 = env.Nonce12B64 + "\n"
	if _, err := OpenQuantum256(recipient, sender.SigningID.V2PublicKeyID, &nonCanon); err == nil {
		t.Fatalf("expected noncanonical base64url rejection")
	}

	// Nil fields inside recipient identity must fail closed without panicking.
	if _, err := OpenQuantum256(&Quantum256Identity{}, sender.SigningID.V2PublicKeyID, env); err == nil {
		t.Fatalf("expected nil-field identity error")
	}

	// Wrong suite name MUST fail closed.
	badSuite := *env
	badSuite.Suite = "ECDH-P256-ONLY"
	if _, err := OpenQuantum256(recipient, sender.SigningID.V2PublicKeyID, &badSuite); err == nil {
		t.Fatalf("expected suite downgrade rejection")
	}

	// Tampered AAD MUST fail signature + KDF + GCM verification.
	tampered := *env
	tampered.AAD = "kairos/node/attacker-01"
	if _, err := OpenQuantum256(recipient, sender.SigningID.V2PublicKeyID, &tampered); err == nil {
		t.Fatalf("expected tampered AAD rejection")
	}

	// M2 regression: SealQuantum256 derives V2PublicKeyID when empty and rejects mismatched V2PublicKeyID.
	t.Run("SenderKeyIDValidationAndDerivation", func(t *testing.T) {
		emptyID := &Identity{PrivateKey: sender.SigningID.PrivateKey}
		derivedEnv, err := SealQuantum256(
			emptyID,
			recipient.MLKEMDecap.EncapsulationKey(),
			recipient.ECDHPriv.PublicKey(),
			"kairos/node/derived-id",
			secretMsg,
		)
		if err != nil {
			t.Fatalf("SealQuantum256 with empty V2PublicKeyID failed: %v", err)
		}
		if derivedEnv.SenderPublicKeyID != sender.SigningID.V2PublicKeyID {
			t.Fatalf("derived SenderPublicKeyID mismatch: got %s want %s",
				derivedEnv.SenderPublicKeyID, sender.SigningID.V2PublicKeyID)
		}
		opened, err := OpenQuantum256(recipient, sender.SigningID.V2PublicKeyID, derivedEnv)
		if err != nil || !bytes.Equal(opened, secretMsg) {
			t.Fatalf("OpenQuantum256 on derived-ID envelope failed: err=%v", err)
		}

		mismatchedID := &Identity{
			PrivateKey:    sender.SigningID.PrivateKey,
			V2PublicKeyID: recipient.SigningID.V2PublicKeyID,
		}
		if _, err := SealQuantum256(
			mismatchedID,
			recipient.MLKEMDecap.EncapsulationKey(),
			recipient.ECDHPriv.PublicKey(),
			"kairos/node/mismatched-id",
			secretMsg,
		); err == nil {
			t.Fatalf("expected SealQuantum256 to reject mismatched V2PublicKeyID")
		}
	})
}

func TestQuantum256ZeroNonceReuseAcross1000Encryptions(t *testing.T) {
	sender, err := GenerateQuantum256Identity()
	if err != nil {
		t.Fatalf("sender keygen: %v", err)
	}
	recipient, err := GenerateQuantum256Identity()
	if err != nil {
		t.Fatalf("recipient keygen: %v", err)
	}

	const count = 1000
	plaintext := []byte("kairos-pq256-zero-nonce-reuse-invariant-payload")
	aad := "kairos/test/nonce-uniqueness"

	nonces := make(map[string]struct{}, count)
	mlkemCTs := make(map[string]struct{}, count)
	ephPubs := make(map[string]struct{}, count)
	ciphertexts := make(map[string]struct{}, count)

	ek := recipient.MLKEMDecap.EncapsulationKey()
	ecdhPub := recipient.ECDHPriv.PublicKey()

	for i := 0; i < count; i++ {
		env, err := SealQuantum256(sender.SigningID, ek, ecdhPub, aad, plaintext)
		if err != nil {
			t.Fatalf("SealQuantum256[%d]: %v", i, err)
		}
		if _, dup := nonces[env.Nonce12B64]; dup {
			t.Fatalf("CRITICAL: duplicate 12-byte AES-GCM nonce at iteration %d", i)
		}
		nonces[env.Nonce12B64] = struct{}{}

		if _, dup := mlkemCTs[env.MLKEMCiphertext]; dup {
			t.Fatalf("CRITICAL: duplicate ML-KEM-1024 ciphertext at iteration %d", i)
		}
		mlkemCTs[env.MLKEMCiphertext] = struct{}{}

		if _, dup := ephPubs[env.EphemeralECDHPub]; dup {
			t.Fatalf("CRITICAL: duplicate ephemeral ECDH public key at iteration %d", i)
		}
		ephPubs[env.EphemeralECDHPub] = struct{}{}

		if _, dup := ciphertexts[env.CiphertextB64]; dup {
			t.Fatalf("CRITICAL: duplicate AEAD ciphertext at iteration %d", i)
		}
		ciphertexts[env.CiphertextB64] = struct{}{}

		if i == 0 || i == count-1 || i%100 == 0 {
			plain, err := OpenQuantum256(recipient, sender.SigningID.V2PublicKeyID, env)
			if err != nil || !bytes.Equal(plain, plaintext) {
				t.Fatalf("OpenQuantum256[%d] failed: err=%v", i, err)
			}
		}
	}
}

func TestQuantum256OneBitFlipEveryByteCiphertextTagAAD(t *testing.T) {
	sender, err := GenerateQuantum256Identity()
	if err != nil {
		t.Fatalf("sender keygen: %v", err)
	}
	recipient, err := GenerateQuantum256Identity()
	if err != nil {
		t.Fatalf("recipient keygen: %v", err)
	}

	plaintext := make([]byte, 64)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	aad := "kairos/test/aead-bitflip-torture"

	env, err := SealQuantum256(
		sender.SigningID,
		recipient.MLKEMDecap.EncapsulationKey(),
		recipient.ECDHPriv.PublicKey(),
		aad,
		plaintext,
	)
	if err != nil {
		t.Fatalf("SealQuantum256: %v", err)
	}

	rawCT, err := base64.RawURLEncoding.Strict().DecodeString(env.CiphertextB64)
	if err != nil {
		t.Fatalf("decode CiphertextB64: %v", err)
	}
	if len(rawCT) != len(plaintext)+16 {
		t.Fatalf("expected %d bytes (ct+16B GCM tag), got %d", len(plaintext)+16, len(rawCT))
	}

	resign := func(e *Quantum256Envelope) {
		sig, err := SignLowS(Quantum256SigDomain, envelopeTranscript(e), sender.SigningID.PrivateKey)
		if err != nil {
			t.Fatalf("resign: %v", err)
		}
		e.SignatureLowSB64 = sig
	}

	// 1. Flip 1 bit in EVERY byte of ciphertext and the 16-byte GCM tag (both direct and re-signed).
	for i := 0; i < len(rawCT); i++ {
		mutCT := append([]byte(nil), rawCT...)
		mutCT[i] ^= 0x01 << uint(i%8)

		tampered := *env
		tampered.CiphertextB64 = base64.RawURLEncoding.EncodeToString(mutCT)
		if _, err := OpenQuantum256(recipient, sender.SigningID.V2PublicKeyID, &tampered); err == nil {
			t.Fatalf("1-bit flip in ciphertext/tag byte %d accepted", i)
		}
		resign(&tampered)
		if _, err := OpenQuantum256(recipient, sender.SigningID.V2PublicKeyID, &tampered); err == nil {
			t.Fatalf("re-signed 1-bit flip in ciphertext/tag byte %d bypassed AES-256-GCM", i)
		}
	}

	// 2. Flip 1 bit in EVERY byte of AAD (direct and re-signed).
	aadBytes := []byte(aad)
	for i := 0; i < len(aadBytes); i++ {
		mutAAD := append([]byte(nil), aadBytes...)
		mutAAD[i] ^= 0x01

		tampered := *env
		tampered.AAD = string(mutAAD)
		if _, err := OpenQuantum256(recipient, sender.SigningID.V2PublicKeyID, &tampered); err == nil {
			t.Fatalf("1-bit flip in AAD byte %d accepted", i)
		}
		resign(&tampered)
		if _, err := OpenQuantum256(recipient, sender.SigningID.V2PublicKeyID, &tampered); err == nil {
			t.Fatalf("re-signed 1-bit flip in AAD byte %d bypassed KDF/GCM AAD binding", i)
		}
	}

	// 3. Flip 1 bit in EVERY byte of 12-byte nonce (re-signed).
	rawNonce, err := base64.RawURLEncoding.Strict().DecodeString(env.Nonce12B64)
	if err != nil {
		t.Fatalf("decode Nonce12B64: %v", err)
	}
	for i := 0; i < len(rawNonce); i++ {
		mutNonce := append([]byte(nil), rawNonce...)
		mutNonce[i] ^= 0x80
		tampered := *env
		tampered.Nonce12B64 = base64.RawURLEncoding.EncodeToString(mutNonce)
		resign(&tampered)
		if _, err := OpenQuantum256(recipient, sender.SigningID.V2PublicKeyID, &tampered); err == nil {
			t.Fatalf("re-signed 1-bit flip in nonce byte %d bypassed AES-256-GCM", i)
		}
	}

	// 4. Flip 1 bit across ML-KEM-1024 ciphertext (re-signed, verifying FO implicit rejection + GCM).
	rawMLKEMCT, err := base64.RawURLEncoding.Strict().DecodeString(env.MLKEMCiphertext)
	if err != nil {
		t.Fatalf("decode MLKEMCiphertext: %v", err)
	}
	for _, pos := range []int{0, 1, 31, 512, len(rawMLKEMCT) / 2, len(rawMLKEMCT) - 1} {
		mutKEM := append([]byte(nil), rawMLKEMCT...)
		mutKEM[pos] ^= 0x04
		tampered := *env
		tampered.MLKEMCiphertext = base64.RawURLEncoding.EncodeToString(mutKEM)
		resign(&tampered)
		if _, err := OpenQuantum256(recipient, sender.SigningID.V2PublicKeyID, &tampered); err == nil {
			t.Fatalf("re-signed 1-bit flip in ML-KEM-1024 CT byte %d bypassed implicit rejection", pos)
		}
	}

	// 5. Malleable High-S envelope signature MUST be rejected.
	highS, err := MakeMalleableHighS(env.SignatureLowSB64)
	if err != nil {
		t.Fatalf("MakeMalleableHighS: %v", err)
	}
	malleable := *env
	malleable.SignatureLowSB64 = highS
	if _, err := OpenQuantum256(recipient, sender.SigningID.V2PublicKeyID, &malleable); err == nil {
		t.Fatalf("malleable High-S envelope signature accepted")
	}
}

func TestQuantum256CrossKeyAndHybridIndependence(t *testing.T) {
	sender, err := GenerateQuantum256Identity()
	if err != nil {
		t.Fatalf("sender keygen: %v", err)
	}
	recipientA, err := GenerateQuantum256Identity()
	if err != nil {
		t.Fatalf("recipientA keygen: %v", err)
	}
	recipientB, err := GenerateQuantum256Identity()
	if err != nil {
		t.Fatalf("recipientB keygen: %v", err)
	}

	plaintext := []byte("cross-key-isolation-and-hybrid-combiner-independence")
	env, err := SealQuantum256(
		sender.SigningID,
		recipientA.MLKEMDecap.EncapsulationKey(),
		recipientA.ECDHPriv.PublicKey(),
		"kairos/cross-key",
		plaintext,
	)
	if err != nil {
		t.Fatalf("SealQuantum256: %v", err)
	}

	// 1. Direct cross-recipient open fails on RecipientKeyHash binding.
	if _, err := OpenQuantum256(recipientB, sender.SigningID.V2PublicKeyID, env); err == nil {
		t.Fatalf("cross-recipient OpenQuantum256 succeeded")
	}

	// 2. Retargeted RecipientKeyHash (re-signed by sender) still fails decapsulation/AEAD.
	retarget := func(target *Quantum256Identity) *Quantum256Envelope {
		copyEnv := *env
		h := ComputeRecipientKeyHash(
			target.MLKEMDecap.EncapsulationKey().Bytes(),
			target.ECDHPriv.PublicKey().Bytes(),
		)
		copyEnv.RecipientKeyHash = base64.RawURLEncoding.EncodeToString(h[:])
		sig, err := SignLowS(Quantum256SigDomain, envelopeTranscript(&copyEnv), sender.SigningID.PrivateKey)
		if err != nil {
			t.Fatalf("SignLowS: %v", err)
		}
		copyEnv.SignatureLowSB64 = sig
		return &copyEnv
	}

	if _, err := OpenQuantum256(recipientB, sender.SigningID.V2PublicKeyID, retarget(recipientB)); err == nil {
		t.Fatalf("retargeted cross-key decapsulation succeeded")
	}

	// 3. Hybrid security: matching ECDH key + wrong ML-KEM-1024 key MUST fail.
	hybridWrongPQ := &Quantum256Identity{
		SigningID:  recipientA.SigningID,
		MLKEMDecap: recipientB.MLKEMDecap,
		ECDHPriv:   recipientA.ECDHPriv,
	}
	if _, err := OpenQuantum256(hybridWrongPQ, sender.SigningID.V2PublicKeyID, retarget(hybridWrongPQ)); err == nil {
		t.Fatalf("wrong ML-KEM-1024 key with matching ECDH succeeded")
	}

	// 4. Hybrid security: matching ML-KEM-1024 key + wrong ECDH key MUST fail.
	hybridWrongECDH := &Quantum256Identity{
		SigningID:  recipientA.SigningID,
		MLKEMDecap: recipientA.MLKEMDecap,
		ECDHPriv:   recipientB.ECDHPriv,
	}
	if _, err := OpenQuantum256(hybridWrongECDH, sender.SigningID.V2PublicKeyID, retarget(hybridWrongECDH)); err == nil {
		t.Fatalf("wrong ECDH-P256 key with matching ML-KEM-1024 succeeded")
	}
}

func TestQuantum256ConcurrentRaceSafety(t *testing.T) {
	sender, err := GenerateQuantum256Identity()
	if err != nil {
		t.Fatalf("sender keygen: %v", err)
	}
	recipient, err := GenerateQuantum256Identity()
	if err != nil {
		t.Fatalf("recipient keygen: %v", err)
	}

	ek := recipient.MLKEMDecap.EncapsulationKey()
	ecdhPub := recipient.ECDHPriv.PublicKey()

	const workers = 16
	const iters = 20
	var wg sync.WaitGroup

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(wid int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				aad := fmt.Sprintf("kairos/race/w%d/i%d", wid, i)
				msg := []byte(fmt.Sprintf("concurrent-pq256-payload-%d-%d", wid, i))
				env, err := SealQuantum256(sender.SigningID, ek, ecdhPub, aad, msg)
				if err != nil {
					t.Errorf("SealQuantum256: %v", err)
					return
				}
				plain, err := OpenQuantum256(recipient, sender.SigningID.V2PublicKeyID, env)
				if err != nil || !bytes.Equal(plain, msg) {
					t.Errorf("OpenQuantum256 mismatch w=%d i=%d err=%v", wid, i, err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
}

func BenchmarkMLKEM1024KeyGen(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		dk, err := mlkem.GenerateKey1024()
		if err != nil || dk == nil {
			b.Fatalf("GenerateKey1024: %v", err)
		}
	}
}

func BenchmarkMLKEM1024Encapsulate(b *testing.B) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		b.Fatalf("GenerateKey1024: %v", err)
	}
	ek := dk.EncapsulationKey()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ss, ct := ek.Encapsulate()
		if len(ss) != mlkem.SharedKeySize || len(ct) != mlkem.CiphertextSize1024 {
			b.Fatal("invalid ML-KEM-1024 encapsulate output")
		}
	}
}

func BenchmarkMLKEM1024Decapsulate(b *testing.B) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		b.Fatalf("GenerateKey1024: %v", err)
	}
	_, ct := dk.EncapsulationKey().Encapsulate()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ss, err := dk.Decapsulate(ct)
		if err != nil || len(ss) != mlkem.SharedKeySize {
			b.Fatalf("Decapsulate: %v", err)
		}
	}
}

func BenchmarkQuantum256HybridSeal1KiB(b *testing.B)  { benchmarkQuantum256HybridSeal(b, 1024) }
func BenchmarkQuantum256HybridOpen1KiB(b *testing.B)  { benchmarkQuantum256HybridOpen(b, 1024) }
func BenchmarkQuantum256HybridSeal64KiB(b *testing.B) { benchmarkQuantum256HybridSeal(b, 64*1024) }
func BenchmarkQuantum256HybridOpen64KiB(b *testing.B) { benchmarkQuantum256HybridOpen(b, 64*1024) }

func benchmarkQuantum256HybridSeal(b *testing.B, payloadBytes int) {
	sender, err := GenerateQuantum256Identity()
	if err != nil {
		b.Fatalf("sender keygen: %v", err)
	}
	recipient, err := GenerateQuantum256Identity()
	if err != nil {
		b.Fatalf("recipient keygen: %v", err)
	}
	ek := recipient.MLKEMDecap.EncapsulationKey()
	var ecdhPub *ecdh.PublicKey = recipient.ECDHPriv.PublicKey()
	payload := make([]byte, payloadBytes)
	_, _ = rand.Read(payload)
	aad := "kairos/bench/hybrid-seal"

	b.SetBytes(int64(payloadBytes))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		env, err := SealQuantum256(sender.SigningID, ek, ecdhPub, aad, payload)
		if err != nil || env == nil {
			b.Fatalf("SealQuantum256: %v", err)
		}
	}
}

func benchmarkQuantum256HybridOpen(b *testing.B, payloadBytes int) {
	sender, err := GenerateQuantum256Identity()
	if err != nil {
		b.Fatalf("sender keygen: %v", err)
	}
	recipient, err := GenerateQuantum256Identity()
	if err != nil {
		b.Fatalf("recipient keygen: %v", err)
	}
	payload := make([]byte, payloadBytes)
	_, _ = rand.Read(payload)
	env, err := SealQuantum256(
		sender.SigningID,
		recipient.MLKEMDecap.EncapsulationKey(),
		recipient.ECDHPriv.PublicKey(),
		"kairos/bench/hybrid-open",
		payload,
	)
	if err != nil {
		b.Fatalf("SealQuantum256: %v", err)
	}

	b.SetBytes(int64(payloadBytes))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		plain, err := OpenQuantum256(recipient, sender.SigningID.V2PublicKeyID, env)
		if err != nil || len(plain) != payloadBytes {
			b.Fatalf("OpenQuantum256: %v", err)
		}
	}
}
