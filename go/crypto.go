// SPDX-License-Identifier: MIT
// Copyright 2026 Kairos Rails Cryptography Contributors

package pq256

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"
)

const (
	// AuditBucketBpsDenominator is 100.00% expressed in basis points [0, 10000).
	AuditBucketBpsDenominator uint64 = 10_000
	// AuditBucketDomain is the canonical domain tag for deterministic SHA-256 anti-Sybil audit bucketing.
	AuditBucketDomain = "kairos/audit-bucket/v2"
)

// Unexported immutable NIST P-256 (secp256r1) curve constants matching SEC 1 v2.0 / FIPS 186-5.
var (
	p256P, _    = new(big.Int).SetString("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
	p256A       = new(big.Int).Sub(p256P, big.NewInt(3))
	p256B, _    = new(big.Int).SetString("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)
	p256N, _    = new(big.Int).SetString("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
	p256HalfN   = new(big.Int).Rsh(p256N, 1)
	p256SqrtExp = new(big.Int).Rsh(new(big.Int).Add(p256P, big.NewInt(1)), 2) // (p + 1) / 4 since p == 3 (mod 4)
	bigThree    = big.NewInt(3)
)

var (
	// ErrInvalidPublicKey indicates a malformed, noncanonical, or off-curve NIST P-256 public key.
	ErrInvalidPublicKey = errors.New("kairos pq256: invalid or noncanonical P-256 public key")
	// ErrInvalidSignature indicates a malformed, noncanonical, or malleable high-S ECDSA signature.
	ErrInvalidSignature = errors.New("kairos pq256: invalid or malleable P-256 signature")
	// ErrInvalidDomain indicates an empty signing domain or one containing a NUL (0x00) byte.
	ErrInvalidDomain = errors.New("kairos pq256: signing domain must be non-empty and must not contain NUL bytes")
	// ErrInvalidAESParams indicates invalid AES-256-GCM key, IV, or ciphertext/tag bounds.
	ErrInvalidAESParams = errors.New("kairos pq256: invalid AES-256-GCM parameters")
	// ErrInvalidTranscript indicates malformed uint32be length-prefixed framing bytes.
	ErrInvalidTranscript = errors.New("kairos pq256: malformed uint32be length-prefixed transcript")
)

// Identity holds a NIST P-256 signing private key together with its canonical cross-language
// public verification identifiers: 87-char unpadded base64url v2PublicKeyId (65-byte uncompressed SEC1)
// and 66-char lowercase hexadecimal compressed SEC1 (33 bytes).
type Identity struct {
	PrivateKey       *ecdsa.PrivateKey
	Public           *PublicIdentity
	V2PublicKeyID    string
	CompressedSec1Hex string
	Uncompressed65   []byte
	Compressed33     []byte
}

// PublicIdentity represents a validated on-curve NIST P-256 verification point with canonical
// bidirectional interchange between 33-byte compressed SEC1 hex (66 lowercase hex chars, 02/03 prefix)
// and 65-byte uncompressed SEC1 base64url v2PublicKeyId (87 unpadded chars, 04 prefix).
type PublicIdentity struct {
	x                 *big.Int
	y                 *big.Int
	compressed33      [33]byte
	uncompressed65    [65]byte
	compressedSec1Hex string
	v2PublicKeyID     string
}

func validateDomain(domain string) error {
	if domain == "" || strings.IndexByte(domain, 0x00) >= 0 {
		return ErrInvalidDomain
	}
	return nil
}

// IsOnP256Curve verifies that (x, y) lies in [0, p-1]^2 and satisfies y^2 == x^3 - 3x + b (mod p).
func IsOnP256Curve(x, y *big.Int) bool {
	if x == nil || y == nil {
		return false
	}
	if x.Sign() < 0 || x.Cmp(p256P) >= 0 || y.Sign() < 0 || y.Cmp(p256P) >= 0 {
		return false
	}
	lhs := new(big.Int).Mul(y, y)
	lhs.Mod(lhs, p256P)

	x3 := new(big.Int).Exp(x, bigThree, p256P)
	ax := new(big.Int).Mul(p256A, x)
	rhs := new(big.Int).Add(x3, ax)
	rhs.Add(rhs, p256B)
	rhs.Mod(rhs, p256P)

	return lhs.Cmp(rhs) == 0
}

func newPublicIdentity(x, y *big.Int) (*PublicIdentity, error) {
	if !IsOnP256Curve(x, y) {
		return nil, fmt.Errorf("%w: point not on NIST P-256", ErrInvalidPublicKey)
	}
	x32, err := toFixed32(x)
	if err != nil {
		return nil, fmt.Errorf("%w: x coordinate: %v", ErrInvalidPublicKey, err)
	}
	y32, err := toFixed32(y)
	if err != nil {
		return nil, fmt.Errorf("%w: y coordinate: %v", ErrInvalidPublicKey, err)
	}

	var unc [65]byte
	unc[0] = 0x04
	copy(unc[1:33], x32[:])
	copy(unc[33:65], y32[:])

	// Defense-in-depth cross-check via Go stdlib crypto/ecdh P-256 point validation.
	if _, err := ecdh.P256().NewPublicKey(unc[:]); err != nil {
		return nil, fmt.Errorf("%w: ecdh validation failed: %v", ErrInvalidPublicKey, err)
	}

	var comp [33]byte
	if y.Bit(0) == 1 {
		comp[0] = 0x03
	} else {
		comp[0] = 0x02
	}
	copy(comp[1:33], x32[:])

	return &PublicIdentity{
		x:                 new(big.Int).Set(x),
		y:                 new(big.Int).Set(y),
		compressed33:      comp,
		uncompressed65:    unc,
		compressedSec1Hex: hex.EncodeToString(comp[:]),
		v2PublicKeyID:     base64.RawURLEncoding.EncodeToString(unc[:]),
	}, nil
}

// IdentityFromPrivateKey constructs a canonical Identity from an existing NIST P-256
// *ecdsa.PrivateKey, validating the curve, scalar range (1 <= D < n), and consistency
// between the private scalar D and public point coordinates (deriving X, Y when omitted).
func IdentityFromPrivateKey(priv *ecdsa.PrivateKey) (*Identity, error) {
	if priv == nil || priv.Curve != elliptic.P256() || priv.D == nil || priv.D.Sign() <= 0 || priv.D.Cmp(p256N) >= 0 {
		return nil, errors.New("kairos pq256: private key must be a valid NIST P-256 key")
	}
	d32, err := toFixed32(priv.D)
	if err != nil {
		return nil, fmt.Errorf("kairos pq256: invalid P-256 private scalar: %w", err)
	}
	defer clear(d32[:])

	ecdhPriv, err := ecdh.P256().NewPrivateKey(d32[:])
	if err != nil {
		return nil, fmt.Errorf("kairos pq256: invalid P-256 private key: %w", err)
	}
	derivedUnc := ecdhPriv.PublicKey().Bytes()
	derivedX := new(big.Int).SetBytes(derivedUnc[1:33])
	derivedY := new(big.Int).SetBytes(derivedUnc[33:65])
	if priv.PublicKey.X != nil && priv.PublicKey.Y != nil {
		if priv.PublicKey.X.Cmp(derivedX) != 0 || priv.PublicKey.Y.Cmp(derivedY) != 0 {
			return nil, fmt.Errorf("%w: private key public coordinates do not match private scalar", ErrInvalidPublicKey)
		}
	}
	pub, err := newPublicIdentity(derivedX, derivedY)
	if err != nil {
		return nil, err
	}
	privCopy := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     derivedX,
			Y:     derivedY,
		},
		D: new(big.Int).Set(priv.D),
	}
	return &Identity{
		PrivateKey:        privCopy,
		Public:            pub,
		V2PublicKeyID:     pub.ToV2PublicKeyID(),
		CompressedSec1Hex: pub.ToCompressedHex(),
		Uncompressed65:    pub.UncompressedSEC1(),
		Compressed33:      pub.CompressedSEC1(),
	}, nil
}

// resolveSignerV2PublicKeyID validates sender.PrivateKey and returns the canonical v2PublicKeyId
// derived from sender.PrivateKey.PublicKey (or scalar D if PublicKey coordinates are nil).
// If sender.V2PublicKeyID (or sender.Public) is populated, it MUST match the derived canonical ID.
func resolveSignerV2PublicKeyID(id *Identity) (string, error) {
	if id == nil || id.PrivateKey == nil {
		return "", errors.New("kairos pq256: nil signing identity or private key")
	}
	priv := id.PrivateKey
	if priv.Curve != elliptic.P256() || priv.D == nil || priv.D.Sign() <= 0 || priv.D.Cmp(p256N) >= 0 {
		return "", errors.New("kairos pq256: private key must be a valid NIST P-256 key")
	}
	var canonicalID string
	if priv.PublicKey.X != nil && priv.PublicKey.Y != nil {
		pub, err := newPublicIdentity(priv.PublicKey.X, priv.PublicKey.Y)
		if err != nil {
			return "", err
		}
		canonicalID = pub.ToV2PublicKeyID()
	} else {
		derived, err := IdentityFromPrivateKey(priv)
		if err != nil {
			return "", err
		}
		canonicalID = derived.V2PublicKeyID
	}
	if id.V2PublicKeyID != "" && id.V2PublicKeyID != canonicalID {
		return "", fmt.Errorf("%w: V2PublicKeyID does not match PrivateKey.PublicKey", ErrInvalidPublicKey)
	}
	if id.Public != nil && id.Public.ToV2PublicKeyID() != canonicalID {
		return "", fmt.Errorf("%w: Public does not match PrivateKey.PublicKey", ErrInvalidPublicKey)
	}
	return canonicalID, nil
}

// GenerateIdentity creates a fresh NIST P-256 signing identity with canonical cross-language key IDs.
func GenerateIdentity() (*Identity, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("kairos pq256: generate P-256 key: %w", err)
	}
	return IdentityFromPrivateKey(priv)
}

// FromCompressedHex imports a canonical 66-character lowercase hexadecimal compressed SEC1
// NIST P-256 public key (02 or 03 parity prefix), recovers y = (x^3 - 3x + b)^((p+1)/4) mod p,
// selects the parity root, and verifies strict on-curve membership.
func FromCompressedHex(value string) (*PublicIdentity, error) {
	if len(value) != 66 {
		return nil, fmt.Errorf("%w: compressed SEC1 hex must be exactly 66 lowercase hex chars", ErrInvalidPublicKey)
	}
	if value[0] != '0' || (value[1] != '2' && value[1] != '3') {
		return nil, fmt.Errorf("%w: compressed SEC1 hex must start with 02 or 03", ErrInvalidPublicKey)
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return nil, fmt.Errorf("%w: compressed SEC1 hex must be strictly lowercase hexadecimal", ErrInvalidPublicKey)
		}
	}

	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != 33 {
		return nil, fmt.Errorf("%w: invalid compressed hex encoding", ErrInvalidPublicKey)
	}

	x := new(big.Int).SetBytes(raw[1:33])
	if x.Cmp(p256P) >= 0 {
		return nil, fmt.Errorf("%w: x coordinate out of field range", ErrInvalidPublicKey)
	}

	// Compute rhs = (x^3 + a*x + b) mod p and modular square root y = rhs^((p+1)/4) mod p (valid as p == 3 mod 4).
	x3 := new(big.Int).Exp(x, bigThree, p256P)
	ax := new(big.Int).Mul(p256A, x)
	rhs := new(big.Int).Add(x3, ax)
	rhs.Add(rhs, p256B)
	rhs.Mod(rhs, p256P)

	y := new(big.Int).Exp(rhs, p256SqrtExp, p256P)
	check := new(big.Int).Mul(y, y)
	check.Mod(check, p256P)
	if check.Cmp(rhs) != 0 {
		return nil, fmt.Errorf("%w: compressed x coordinate has no square root on NIST P-256", ErrInvalidPublicKey)
	}

	wantOdd := uint(0)
	if raw[0] == 0x03 {
		wantOdd = 1
	}
	if y.Bit(0) != wantOdd {
		y.Sub(p256P, y)
	}

	id, err := newPublicIdentity(x, y)
	if err != nil {
		return nil, err
	}
	if id.compressedSec1Hex != value {
		return nil, fmt.Errorf("%w: noncanonical compressed encoding", ErrInvalidPublicKey)
	}
	return id, nil
}

// FromV2PublicKeyID imports a canonical Kairos Key ID v2 (87 unpadded base64url chars encoding
// a 65-byte uncompressed SEC1 NIST P-256 point with 0x04 prefix).
func FromV2PublicKeyID(value string) (*PublicIdentity, error) {
	if len(value) != 87 {
		return nil, fmt.Errorf("%w: v2PublicKeyId must be exactly 87 unpadded base64url chars", ErrInvalidPublicKey)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(raw) != 65 || raw[0] != 0x04 {
		return nil, fmt.Errorf("%w: v2PublicKeyId must encode a canonical 65-byte uncompressed SEC1 point", ErrInvalidPublicKey)
	}
	if base64.RawURLEncoding.EncodeToString(raw) != value {
		return nil, fmt.Errorf("%w: noncanonical base64url encoding", ErrInvalidPublicKey)
	}
	x := new(big.Int).SetBytes(raw[1:33])
	y := new(big.Int).SetBytes(raw[33:65])
	return newPublicIdentity(x, y)
}

// ToCompressedHex exports the 33-byte compressed SEC1 key as 66 lowercase hexadecimal characters.
func (p *PublicIdentity) ToCompressedHex() string { return p.compressedSec1Hex }

// ToV2PublicKeyID exports the 65-byte uncompressed SEC1 key as 87 unpadded base64url characters.
func (p *PublicIdentity) ToV2PublicKeyID() string { return p.v2PublicKeyID }

// UncompressedSEC1 returns a defensive copy of the 65-byte uncompressed SEC1 point.
func (p *PublicIdentity) UncompressedSEC1() []byte {
	out := make([]byte, 65)
	copy(out, p.uncompressed65[:])
	return out
}

// CompressedSEC1 returns a defensive copy of the 33-byte compressed SEC1 point.
func (p *PublicIdentity) CompressedSEC1() []byte {
	out := make([]byte, 33)
	copy(out, p.compressed33[:])
	return out
}

// ECDSAPublicKey returns a stdlib *ecdsa.PublicKey for NIST P-256 signature verification.
func (p *PublicIdentity) ECDSAPublicKey() *ecdsa.PublicKey {
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).Set(p.x),
		Y:     new(big.Int).Set(p.y),
	}
}

// VerifyLowS verifies a canonical 86-char base64url low-S P-256 signature over SHA-256(domain || 0x00 || payload).
func (p *PublicIdentity) VerifyLowS(domain string, payload []byte, signatureB64 string) bool {
	return verifyLowSWithPub(domain, payload, p, signatureB64)
}

// Sha256DomainDigest computes SHA-256(domain || 0x00 || payload) for domain-separated Kairos signing.
//
// Note: Sha256DomainDigest is a low-level, non-validating hash helper — it does NOT reject empty
// domains or domains containing NUL (0x00) bytes. Callers performing authenticated signing or
// verification should use SignLowS / VerifyLowS (which enforce non-empty, NUL-free domains via
// validateDomain) or validate domain inputs before invoking this helper.
func Sha256DomainDigest(domain string, payload []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0x00})
	h.Write(payload)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// Sha256DomainHex computes lowercase hexadecimal SHA-256(domain || 0x00 || payload).
// Like Sha256DomainDigest, this is a non-validating helper and does not check domain syntax.
func Sha256DomainHex(domain string, payload []byte) string {
	d := Sha256DomainDigest(domain, payload)
	return hex.EncodeToString(d[:])
}

// SignLowS signs SHA-256(domain || 0x00 || payload) with NIST P-256 ECDSA, normalizes s into
// canonical low-S form (1 <= s <= floor(n/2)), and returns the 86-character unpadded base64url
// encoding of raw 64-byte IEEE P1363 (r || s).
func SignLowS(domain string, payload []byte, priv *ecdsa.PrivateKey) (string, error) {
	if err := validateDomain(domain); err != nil {
		return "", err
	}
	if priv == nil || priv.Curve != elliptic.P256() || priv.D == nil || priv.D.Sign() <= 0 || priv.D.Cmp(p256N) >= 0 {
		return "", errors.New("kairos pq256: private key must be a valid NIST P-256 key")
	}
	digest := Sha256DomainDigest(domain, payload)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return "", fmt.Errorf("kairos pq256: ecdsa sign: %w", err)
	}
	if s.Cmp(p256HalfN) > 0 {
		s = new(big.Int).Sub(p256N, s)
	}
	r32, err := toFixed32(r)
	if err != nil {
		return "", err
	}
	s32, err := toFixed32(s)
	if err != nil {
		return "", err
	}
	var raw [64]byte
	copy(raw[:32], r32[:])
	copy(raw[32:], s32[:])
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

// VerifyLowS validates v2PublicKeyID and verifies a canonical low-S P-256 signature over
// SHA-256(domain || 0x00 || payload). Rejects empty/NUL domains, high-S signatures (s > floor(n/2)),
// noncanonical base64url encodings, and off-curve keys.
func VerifyLowS(domain string, payload []byte, v2PublicKeyID string, signatureB64 string) bool {
	if err := validateDomain(domain); err != nil {
		return false
	}
	pub, err := FromV2PublicKeyID(v2PublicKeyID)
	if err != nil {
		return false
	}
	return verifyLowSWithPub(domain, payload, pub, signatureB64)
}

func verifyLowSWithPub(domain string, payload []byte, pub *PublicIdentity, signatureB64 string) bool {
	if err := validateDomain(domain); err != nil {
		return false
	}
	if pub == nil || len(signatureB64) != 86 {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(signatureB64)
	if err != nil || len(raw) != 64 {
		return false
	}
	if base64.RawURLEncoding.EncodeToString(raw) != signatureB64 {
		return false
	}
	r := new(big.Int).SetBytes(raw[:32])
	s := new(big.Int).SetBytes(raw[32:64])
	if r.Sign() <= 0 || r.Cmp(p256N) >= 0 || s.Sign() <= 0 || s.Cmp(p256HalfN) > 0 {
		return false
	}
	digest := Sha256DomainDigest(domain, payload)
	return ecdsa.Verify(pub.ECDSAPublicKey(), digest[:], r, s)
}

// MakeMalleableHighS converts a canonical low-S signature into its mathematically equivalent
// high-S twin (r, n - s) for adversarial security regression testing.
func MakeMalleableHighS(canonicalLowSB64 string) (string, error) {
	if len(canonicalLowSB64) != 86 {
		return "", ErrInvalidSignature
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(canonicalLowSB64)
	if err != nil || len(raw) != 64 || base64.RawURLEncoding.EncodeToString(raw) != canonicalLowSB64 {
		return "", ErrInvalidSignature
	}
	s := new(big.Int).SetBytes(raw[32:64])
	if s.Sign() <= 0 || s.Cmp(p256HalfN) > 0 {
		return "", ErrInvalidSignature
	}
	highS := new(big.Int).Sub(p256N, s)
	highS32, err := toFixed32(highS)
	if err != nil {
		return "", err
	}
	var out [64]byte
	copy(out[:32], raw[:32])
	copy(out[32:], highS32[:])
	return base64.RawURLEncoding.EncodeToString(out[:]), nil
}

// AesGcmSealFresh encrypts plaintext with AES-256-GCM using a fresh 12-byte CSPRNG nonce,
// returning iv12 and ciphertext||tag16.
func AesGcmSealFresh(key32, aad, plaintext []byte) (iv12 []byte, ciphertextAndTag []byte, err error) {
	if len(key32) != 32 {
		return nil, nil, fmt.Errorf("%w: key must be 32 bytes", ErrInvalidAESParams)
	}
	iv12 = make([]byte, 12)
	if _, err := rand.Read(iv12); err != nil {
		return nil, nil, fmt.Errorf("kairos pq256: generate AES-GCM IV: %w", err)
	}
	ct, err := AesGcmEncrypt(key32, iv12, aad, plaintext)
	if err != nil {
		return nil, nil, err
	}
	return iv12, ct, nil
}

// AesGcmEncrypt encrypts plaintext with AES-256-GCM given a 32-byte key and 12-byte nonce.
func AesGcmEncrypt(key32, iv12, aad, plaintext []byte) ([]byte, error) {
	if len(key32) != 32 {
		return nil, fmt.Errorf("%w: key must be 32 bytes", ErrInvalidAESParams)
	}
	if len(iv12) != 12 {
		return nil, fmt.Errorf("%w: IV must be 12 bytes", ErrInvalidAESParams)
	}
	block, err := aes.NewCipher(key32)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, iv12, plaintext, aad), nil
}

// AesGcmDecrypt authenticates and decrypts ciphertext||tag16 under AES-256-GCM.
func AesGcmDecrypt(key32, iv12, aad, ciphertextAndTag []byte) ([]byte, error) {
	if len(key32) != 32 {
		return nil, fmt.Errorf("%w: key must be 32 bytes", ErrInvalidAESParams)
	}
	if len(iv12) != 12 {
		return nil, fmt.Errorf("%w: IV must be 12 bytes", ErrInvalidAESParams)
	}
	if len(ciphertextAndTag) < 16 {
		return nil, fmt.Errorf("%w: ciphertext shorter than 16-byte GCM tag", ErrInvalidAESParams)
	}
	block, err := aes.NewCipher(key32)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, iv12, ciphertextAndTag, aad)
}

// AppendLenPrefixed appends uint32be(len(field)) || field to dst.
// Length-prefixed canonical framing is injective and eliminates delimiter-collision attacks.
func AppendLenPrefixed(dst []byte, field []byte) []byte {
	if uint64(len(field)) > math.MaxUint32 {
		panic("kairos pq256: framed field exceeds uint32 maximum length")
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(field)))
	dst = append(dst, lenBuf[:]...)
	return append(dst, field...)
}

// FrameTranscript encodes an ordered tuple of byte fields using unambiguous uint32be length prefixes:
// uint32be(len(f_0)) || f_0 || uint32be(len(f_1)) || f_1 || ...
func FrameTranscript(fields ...[]byte) []byte {
	total := 0
	for _, f := range fields {
		total += 4 + len(f)
	}
	buf := make([]byte, 0, total)
	for _, f := range fields {
		buf = AppendLenPrefixed(buf, f)
	}
	return buf
}

// UnframeTranscript decodes a uint32be length-prefixed transcript back into its exact field tuple,
// failing closed on truncated lengths or trailing garbage bytes.
func UnframeTranscript(framed []byte) ([][]byte, error) {
	var fields [][]byte
	off := 0
	for off < len(framed) {
		if len(framed)-off < 4 {
			return nil, fmt.Errorf("%w: truncated length prefix at offset %d", ErrInvalidTranscript, off)
		}
		n := int(binary.BigEndian.Uint32(framed[off : off+4]))
		off += 4
		if n < 0 || len(framed)-off < n {
			return nil, fmt.Errorf("%w: field length %d exceeds remaining %d bytes", ErrInvalidTranscript, n, len(framed)-off)
		}
		field := make([]byte, n)
		copy(field, framed[off:off+n])
		fields = append(fields, field)
		off += n
	}
	return fields, nil
}

// DeterministicAuditBucketBps computes a collision-resistant, delimiter-injection-proof
// deterministic anti-Sybil audit bucket in [0, 10000) via:
//
//	digest = SHA-256(FrameTranscript("kairos/audit-bucket/v2", namespace, genesisID, jobID, workerID, epochEntropy))
//	bucket = uint64be(digest[0:8]) mod 10000
//
// Modulo bias is strictly bounded by 1 / floor(2^64 / 10000) <= 5.421e-16 relative deviation.
func DeterministicAuditBucketBps(namespace, genesisID, jobID, workerID, epochEntropy string) (uint64, [32]byte) {
	framed := FrameTranscript(
		[]byte(AuditBucketDomain),
		[]byte(namespace),
		[]byte(genesisID),
		[]byte(jobID),
		[]byte(workerID),
		[]byte(epochEntropy),
	)
	digest := sha256.Sum256(framed)
	sample := binary.BigEndian.Uint64(digest[:8])
	return sample % AuditBucketBpsDenominator, digest
}

// ShouldAuditBucket returns true when the deterministic audit bucket falls below rateBps (0..10000).
func ShouldAuditBucket(namespace, genesisID, jobID, workerID, epochEntropy string, rateBps uint64) (bool, uint64, [32]byte) {
	bucket, digest := DeterministicAuditBucketBps(namespace, genesisID, jobID, workerID, epochEntropy)
	if rateBps >= AuditBucketBpsDenominator {
		return true, bucket, digest
	}
	return bucket < rateBps, bucket, digest
}

func toFixed32(v *big.Int) ([32]byte, error) {
	var out [32]byte
	if v == nil || v.Sign() < 0 {
		return out, errors.New("coordinate must be non-negative")
	}
	b := v.Bytes()
	if len(b) > 32 {
		return out, fmt.Errorf("coordinate exceeds 32 bytes (%d)", len(b))
	}
	copy(out[32-len(b):], b)
	return out, nil
}
