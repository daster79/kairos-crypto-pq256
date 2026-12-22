// SPDX-License-Identifier: MIT
// Copyright 2026 Kairos Rails Cryptography Contributors

package pq256

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"testing"
)

// Canonical cross-language identity exchange vectors verifying byte-for-byte parity
// across Go, Rust, Java 21, TypeScript, and C/C++ implementations.
func TestCrossLanguageIdentityExchangeVectors(t *testing.T) {
	const domain = "kairos-rails/identity-exchange-test/v1"
	payload := []byte("Public P-256 fixture for identity exchange.")

	validVectors := []struct {
		name          string
		compressedHex string
		v2KeyID       string
		signature     string
	}{
		{
			name:          "even-y-with-leading-zero-coordinate",
			compressedHex: "02cc6e4197344fd7b7a1bd907e1f7225cdde8630d2da6f2fce009697948fee8fcb",
			v2KeyID:       "BMxuQZc0T9e3ob2Qfh9yJc3ehjDS2m8vzgCWl5SP7o_LABxK3btdX6BTRDGBP14V8uHkqVpQovTMlisq5hC-WuI",
			signature:     "YxZXh1h6JrsMe4pj8Ml8kHbxd4sK2EHIcnHydSFG0wZsiMkqwTQId_lWAeALwor0ycPf22HBWibkhpd96jZhGA",
		},
		{
			name:          "odd-y",
			compressedHex: "039da00d339e387b08071ffdeba8d00b9efec42a10d1de072b22d40e9a1cd7537f",
			v2KeyID:       "BJ2gDTOeOHsIBx_966jQC57-xCoQ0d4HKyLUDpoc11N_u6Zk3HbnR6lqi5na6XmBhpe-j3JensSSMK92TkOs15U",
			signature:     "CbkTVaRIO9S4oWZ88f95ftDreaP1r0RVuJYAkuv6bUc6nud_uQXBMr7_gHv3V2yWHnzWILB9gYlCGDuyVNIIFA",
		},
	}

	for _, tc := range validVectors {
		t.Run(tc.name, func(t *testing.T) {
			fromComp, err := FromCompressedHex(tc.compressedHex)
			if err != nil {
				t.Fatalf("FromCompressedHex failed: %v", err)
			}
			if fromComp.ToV2PublicKeyID() != tc.v2KeyID {
				t.Fatalf("v2 key mismatch:\n got: %s\nwant: %s", fromComp.ToV2PublicKeyID(), tc.v2KeyID)
			}
			if fromComp.ToCompressedHex() != tc.compressedHex {
				t.Fatalf("compressed hex round-trip mismatch")
			}
			if !fromComp.VerifyLowS(domain, payload, tc.signature) {
				t.Fatalf("valid cross-language low-S signature rejected via compressed hex key")
			}

			fromV2, err := FromV2PublicKeyID(tc.v2KeyID)
			if err != nil {
				t.Fatalf("FromV2PublicKeyID failed: %v", err)
			}
			if fromV2.ToCompressedHex() != tc.compressedHex {
				t.Fatalf("compressed hex mismatch:\n got: %s\nwant: %s", fromV2.ToCompressedHex(), tc.compressedHex)
			}
			if !VerifyLowS(domain, payload, tc.v2KeyID, tc.signature) {
				t.Fatalf("valid cross-language low-S signature rejected via v2 key")
			}

			// Malleable high-S twin MUST be strictly rejected.
			highS, err := MakeMalleableHighS(tc.signature)
			if err != nil {
				t.Fatalf("MakeMalleableHighS failed: %v", err)
			}
			if VerifyLowS(domain, payload, tc.v2KeyID, highS) {
				t.Fatalf("SECURITY FAILURE: malleable high-S signature was accepted")
			}

			// Domain separation MUST prevent cross-domain replay.
			if VerifyLowS("wrong-domain", payload, tc.v2KeyID, tc.signature) {
				t.Fatalf("SECURITY FAILURE: cross-domain signature accepted")
			}
		})
	}
}

func TestRejectsInvalidIdentityExchangeVectors(t *testing.T) {
	invalidCompressed := []struct {
		name  string
		value string
	}{
		{"uppercase-hex", "02CC6E4197344FD7B7A1BD907E1F7225CDDE8630D2DA6F2FCE009697948FEE8FCB"},
		{"truncated", "02cc6e4197344fd7b7a1bd907e1f7225cdde8630d2da6f2fce009697948fee8f"},
		{"trailing-whitespace", "02cc6e4197344fd7b7a1bd907e1f7225cdde8630d2da6f2fce009697948fee8fcb\n"},
		{"bad-hex", "02cc6e4197344fd7b7a1bd907e1f7225cdde8630d2da6f2fce009697948fee8fcz"},
		{"wrong-prefix", "04cc6e4197344fd7b7a1bd907e1f7225cdde8630d2da6f2fce009697948fee8fcb"},
		{"point-at-infinity", "00"},
		{"uncompressed-sec1", "04cc6e4197344fd7b7a1bd907e1f7225cdde8630d2da6f2fce009697948fee8fcb001c4addbb5d5fa0534431813f5e15f2e1e4a95a50a2f4cc962b2ae610be5ae2"},
		{"coordinate-out-of-range", "02ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
	}

	for _, tc := range invalidCompressed {
		if _, err := FromCompressedHex(tc.value); err == nil {
			t.Errorf("expected FromCompressedHex(%s) to fail, but succeeded", tc.name)
		}
	}

	invalidV2 := []struct {
		name  string
		value string
	}{
		{"padding", "BMxuQZc0T9e3ob2Qfh9yJc3ehjDS2m8vzgCWl5SP7o_LABxK3btdX6BTRDGBP14V8uHkqVpQovTMlisq5hC-WuI="},
		{"nonzero-pad-bits", "BMxuQZc0T9e3ob2Qfh9yJc3ehjDS2m8vzgCWl5SP7o_LABxK3btdX6BTRDGBP14V8uHkqVpQovTMlisq5hC-WuJ"},
		{"truncated", "BMxuQZc0T9e3ob2Qfh9yJc3ehjDS2m8vzgCWl5SP7o_LABxK3btdX6BTRDGBP14V8uHkqVpQovTMlisq5hC-Wu"},
		{"trailing-whitespace", "BMxuQZc0T9e3ob2Qfh9yJc3ehjDS2m8vzgCWl5SP7o_LABxK3btdX6BTRDGBP14V8uHkqVpQovTMlisq5hC-WuI\n"},
		{"wrong-alphabet", "BMxuQZc0T9e3ob2Qfh9yJc3ehjDS2m8vzgCWl5SP7o_LABxK3btdX6BTRDGBP14V8uHkqVpQovTMlisq5hC-Wu+"},
		{"hybrid-prefix", "BsxuQZc0T9e3ob2Qfh9yJc3ehjDS2m8vzgCWl5SP7o_LABxK3btdX6BTRDGBP14V8uHkqVpQovTMlisq5hC-WuI"},
		{"compressed-sec1", "AsxuQZc0T9e3ob2Qfh9yJc3ehjDS2m8vzgCWl5SP7o_L"},
		{"point-at-infinity", "AA"},
		{"off-curve", "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		{"coordinates-out-of-range", "BP____________________________________________________________________________________8"},
	}

	for _, tc := range invalidV2 {
		if _, err := FromV2PublicKeyID(tc.value); err == nil {
			t.Errorf("expected FromV2PublicKeyID(%s) to fail, but succeeded", tc.name)
		}
	}
}

func TestGenerateSignVerifyDomainAndAESGCM(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	if len(id.V2PublicKeyID) != 87 || len(id.CompressedSec1Hex) != 66 {
		t.Fatalf("unexpected identity lengths: v2=%d comp=%d", len(id.V2PublicKeyID), len(id.CompressedSec1Hex))
	}

	// Domain validation must reject empty and NUL-byte domains.
	if _, err := SignLowS("", []byte("x"), id.PrivateKey); !errors.Is(err, ErrInvalidDomain) {
		t.Fatalf("expected ErrInvalidDomain on empty domain, got %v", err)
	}
	if _, err := SignLowS("bad\x00domain", []byte("x"), id.PrivateKey); !errors.Is(err, ErrInvalidDomain) {
		t.Fatalf("expected ErrInvalidDomain on NUL domain, got %v", err)
	}

	payload := []byte("kairos-node-attestation-frame-2026")
	sig, err := SignLowS("kairos/attestation/v2", payload, id.PrivateKey)
	if err != nil {
		t.Fatalf("SignLowS: %v", err)
	}
	if !VerifyLowS("kairos/attestation/v2", payload, id.V2PublicKeyID, sig) {
		t.Fatalf("VerifyLowS failed on fresh signature")
	}

	highS, err := MakeMalleableHighS(sig)
	if err != nil {
		t.Fatalf("MakeMalleableHighS: %v", err)
	}
	if VerifyLowS("kairos/attestation/v2", payload, id.V2PublicKeyID, highS) {
		t.Fatalf("high-S malleable twin must be rejected")
	}

	// Bidirectional compressed SEC1 <-> v2PublicKeyId round-trip.
	rt, err := FromCompressedHex(id.CompressedSec1Hex)
	if err != nil || rt.ToV2PublicKeyID() != id.V2PublicKeyID {
		t.Fatalf("round-trip compressed->v2 failed: %v", err)
	}

	// AES-256-GCM fresh seal, decrypt, and 1-bit tamper check.
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand: %v", err)
	}
	aad := []byte("kairos:frame:aad")
	plain := []byte("authenticated telemetry frame")
	iv, ct, err := AesGcmSealFresh(key, aad, plain)
	if err != nil {
		t.Fatalf("AesGcmSealFresh: %v", err)
	}
	got, err := AesGcmDecrypt(key, iv, aad, ct)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("AesGcmDecrypt failed: err=%v", err)
	}
	ct[0] ^= 0x01
	if _, err := AesGcmDecrypt(key, iv, aad, ct); err == nil {
		t.Fatalf("expected 1-bit tampered AES-GCM ciphertext to fail")
	}
	if _, err := AesGcmEncrypt(key[:16], iv, aad, plain); !errors.Is(err, ErrInvalidAESParams) {
		t.Fatalf("expected ErrInvalidAESParams for 16-byte key, got %v", err)
	}

	t.Run("IdentityFromPrivateKey", func(t *testing.T) {
		rawPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("ecdsa.GenerateKey: %v", err)
		}
		derived, err := IdentityFromPrivateKey(rawPriv)
		if err != nil {
			t.Fatalf("IdentityFromPrivateKey: %v", err)
		}
		if len(derived.V2PublicKeyID) != 87 || len(derived.CompressedSec1Hex) != 66 {
			t.Fatalf("unexpected derived identity lengths")
		}

		// Private key with omitted PublicKey X/Y MUST still derive the exact same canonical identity.
		scalarOnly := &ecdsa.PrivateKey{
			PublicKey: ecdsa.PublicKey{Curve: elliptic.P256()},
			D:         new(big.Int).Set(rawPriv.D),
		}
		derivedFromScalar, err := IdentityFromPrivateKey(scalarOnly)
		if err != nil {
			t.Fatalf("IdentityFromPrivateKey(scalarOnly): %v", err)
		}
		if derivedFromScalar.V2PublicKeyID != derived.V2PublicKeyID {
			t.Fatalf("scalar-only derivation mismatch: got %s want %s", derivedFromScalar.V2PublicKeyID, derived.V2PublicKeyID)
		}

		// Mismatched PublicKey coordinates for scalar D MUST fail closed.
		otherPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("ecdsa.GenerateKey(other): %v", err)
		}
		forgedPub := &ecdsa.PrivateKey{
			PublicKey: otherPriv.PublicKey,
			D:         new(big.Int).Set(rawPriv.D),
		}
		if _, err := IdentityFromPrivateKey(forgedPub); err == nil {
			t.Fatalf("expected IdentityFromPrivateKey to reject mismatched PublicKey coordinates")
		}

		// Non-P-256 curve (P-384) and nil/zero scalar MUST fail closed.
		p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("ecdsa.GenerateKey(P384): %v", err)
		}
		if _, err := IdentityFromPrivateKey(p384Priv); err == nil {
			t.Fatalf("expected IdentityFromPrivateKey to reject P-384 key")
		}
		if _, err := IdentityFromPrivateKey(nil); err == nil {
			t.Fatalf("expected IdentityFromPrivateKey to reject nil key")
		}
	})
}

func TestCanonicalUint32BEFramingAntiInjection(t *testing.T) {
	// Classic boundary-shift collision: ("ab", "c") vs ("a", "bc")
	f1 := FrameTranscript([]byte("ab"), []byte("c"))
	f2 := FrameTranscript([]byte("a"), []byte("bc"))
	if bytes.Equal(f1, f2) {
		t.Fatalf("framing collision between (ab, c) and (a, bc)")
	}

	// Delimiter-injection collision: ("a|b", "c") vs ("a", "b|c")
	d1 := FrameTranscript([]byte("a|b"), []byte("c"))
	d2 := FrameTranscript([]byte("a"), []byte("b|c"))
	if bytes.Equal(d1, d2) {
		t.Fatalf("delimiter-injection collision between (a|b, c) and (a, b|c)")
	}

	// NUL-byte injection: ("a\x00b", "c") vs ("a", "b\x00c")
	n1 := FrameTranscript([]byte("a\x00b"), []byte("c"))
	n2 := FrameTranscript([]byte("a"), []byte("b\x00c"))
	if bytes.Equal(n1, n2) {
		t.Fatalf("NUL-injection collision")
	}

	// Exact round-trip injectivity including empty fields.
	orig := [][]byte{[]byte("domain"), {}, []byte("field|with|pipes"), []byte{0x00, 0xff, 0x01}}
	encoded := FrameTranscript(orig...)
	decoded, err := UnframeTranscript(encoded)
	if err != nil {
		t.Fatalf("UnframeTranscript: %v", err)
	}
	if len(decoded) != len(orig) {
		t.Fatalf("field count mismatch: got %d want %d", len(decoded), len(orig))
	}
	for i := range orig {
		if !bytes.Equal(decoded[i], orig[i]) {
			t.Fatalf("field[%d] mismatch: got %x want %x", i, decoded[i], orig[i])
		}
	}

	// Truncated header and truncated body must fail closed.
	if _, err := UnframeTranscript(encoded[:3]); !errors.Is(err, ErrInvalidTranscript) {
		t.Fatalf("expected ErrInvalidTranscript on truncated prefix, got %v", err)
	}
	if _, err := UnframeTranscript(encoded[:len(encoded)-1]); !errors.Is(err, ErrInvalidTranscript) {
		t.Fatalf("expected ErrInvalidTranscript on truncated body, got %v", err)
	}
}

func TestDeterministicAuditBucketingAntiInjectionAndUniformity(t *testing.T) {
	// Determinism check
	b1, d1 := DeterministicAuditBucketBps("ns-main", "gen-01", "job-42", "worker-A", "epoch-99")
	b2, d2 := DeterministicAuditBucketBps("ns-main", "gen-01", "job-42", "worker-A", "epoch-99")
	if b1 != b2 || d1 != d2 {
		t.Fatalf("audit bucketing is not deterministic")
	}
	if b1 >= AuditBucketBpsDenominator {
		t.Fatalf("bucket %d out of range [0, 10000)", b1)
	}

	// Anti-injection: shifting delimiter characters between adjacent fields MUST change digest.
	_, digA := DeterministicAuditBucketBps("room|1", "gen", "job", "worker", "ep")
	_, digB := DeterministicAuditBucketBps("room", "1|gen", "job", "worker", "ep")
	if digA == digB {
		t.Fatalf("delimiter injection collided two distinct audit bucket inputs")
	}

	// Statistical uniformity check over 20,000 jobs at 800 bps (8.00% target):
	// expected = 1600, sigma = sqrt(20000 * 0.08 * 0.92) ~= 38.37; accept within +/-5 sigma [1408, 1792].
	const trials = 20_000
	const rateBps uint64 = 800
	audited := 0
	for i := 0; i < trials; i++ {
		hit, _, _ := ShouldAuditBucket("kairos-open-mesh", "genesis-2026", fmt.Sprintf("job-%06d", i), "worker-01", "epoch-0001", rateBps)
		if hit {
			audited++
		}
	}
	if audited < 1408 || audited > 1792 {
		t.Fatalf("audit bucket empirical rate %d/%d outside +/-5 sigma of 8.00%%", audited, trials)
	}

	// Edge rates: 0 bps never audits, 10000 bps always audits.
	if hit, _, _ := ShouldAuditBucket("ns", "g", "j", "w", "e", 0); hit {
		t.Fatalf("0 bps rate must never trigger audit")
	}
	if hit, _, _ := ShouldAuditBucket("ns", "g", "j", "w", "e", 10_000); !hit {
		t.Fatalf("10000 bps rate must always trigger audit")
	}
	_ = hex.EncodeToString(d1[:])
}

func BenchmarkP256LowSSign(b *testing.B) {
	id, err := GenerateIdentity()
	if err != nil {
		b.Fatalf("GenerateIdentity: %v", err)
	}
	payload := make([]byte, 256)
	_, _ = rand.Read(payload)
	const domain = "kairos/bench/p256-lows"

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sig, err := SignLowS(domain, payload, id.PrivateKey)
		if err != nil || len(sig) != 86 {
			b.Fatalf("SignLowS: %v", err)
		}
	}
}

func BenchmarkP256LowSVerify(b *testing.B) {
	id, err := GenerateIdentity()
	if err != nil {
		b.Fatalf("GenerateIdentity: %v", err)
	}
	payload := make([]byte, 256)
	_, _ = rand.Read(payload)
	const domain = "kairos/bench/p256-lows"
	sig, err := SignLowS(domain, payload, id.PrivateKey)
	if err != nil {
		b.Fatalf("SignLowS: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !VerifyLowS(domain, payload, id.V2PublicKeyID, sig) {
			b.Fatal("VerifyLowS failed")
		}
	}
}
