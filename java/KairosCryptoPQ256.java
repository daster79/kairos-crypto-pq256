// SPDX-License-Identifier: MIT
// Copyright 2026 Kairos Rails Cryptography Contributors
//
// Zero-dependency Java 21 reference implementation of Kairos Crypto PQ-256
// (java.base + jdk.crypto.ec only; zero external JARs):
//   - Canonical NIST P-256 Key ID v2 (87-char unpadded base64url <-> 66-char lowercase compressed SEC1 hex)
//   - Canonical P-256 Low-S ECDSA sign & verify (SHA256withECDSAinP1363Format, rejecting High-S twins)
//   - Injective uint32be canonical transcript framing (frameTranscript / unframeTranscript)
//   - Deterministic SHA-256 anti-Sybil audit bucketing (kairos/audit-bucket/v2)
//   - Quantum-256 SHA3-256 recipient key hash & hybrid KEM combiner KDF
//   - RFC 6962 / RFC 9162 tamper-evident MerkleAuditLog + inclusion & consistency proofs
//
// Compile & run:
//   javac --release 21 -Xlint:all -Werror -d /tmp/kairos_java java/KairosCryptoPQ256.java
//   java -cp /tmp/kairos_java KairosCryptoPQ256

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class KairosCryptoPQ256 {

    // NIST P-256 (secp256r1) curve constants (FIPS 186-5 / SEC 1 v2.0)
    public static final BigInteger P256_P =
            new BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16);
    public static final BigInteger P256_A = P256_P.subtract(BigInteger.valueOf(3));
    public static final BigInteger P256_B =
            new BigInteger("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16);
    public static final BigInteger P256_N =
            new BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16);
    public static final BigInteger P256_HALF_N = P256_N.shiftRight(1);
    private static final BigInteger P256_SQRT_EXP = P256_P.add(BigInteger.ONE).shiftRight(2);
    private static final BigInteger BIG_THREE = BigInteger.valueOf(3);

    public static final long AUDIT_BUCKET_BPS_DENOMINATOR = 10_000L;
    public static final String AUDIT_BUCKET_DOMAIN = "kairos/audit-bucket/v2";
    public static final String QUANTUM256_KDF_DOMAIN = "kairos/quantum256/hybrid-kdf/v2";
    public static final String QUANTUM256_RECIPIENT_DOMAIN = "kairos/quantum256/recipient-id/v2";

    public static final byte MERKLE_LEAF_PREFIX = 0x00;
    public static final byte MERKLE_NODE_PREFIX = 0x01;
    public static final long MAX_LEAVES = 1_048_576L;
    private static final int MAX_MERKLE_HEIGHT = 21;
    private static final int MAX_PROOF_HASHES = 64;

    private static final HexFormat LOWER_HEX = HexFormat.of();
    private static final Base64.Encoder B64URL_ENC = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64URL_DEC = Base64.getUrlDecoder();
    private static final ECParameterSpec P256_SPEC = initP256Spec();
    private static final byte[] EMPTY_TREE_HASH = sha256(new byte[0]);

    private KairosCryptoPQ256() {}

    private static ECParameterSpec initP256Spec() {
        try {
            AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
            params.init(new ECGenParameterSpec("secp256r1"));
            return params.getParameterSpec(ECParameterSpec.class);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("JDK secp256r1 curve unavailable", e);
        }
    }

    public static byte[] sha256(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static byte[] sha3_256(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA3-256").digest(input);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA3-256 unavailable", e);
        }
    }

    public static String toHex(byte[] data) {
        return LOWER_HEX.formatHex(data);
    }

    private static boolean isValidBase64UrlChars(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z')
                    || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9')
                    || c == '-' || c == '_';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    private static byte[] decodeStrictBase64Url(String s, int expectedBytes) {
        if (s == null || s.isEmpty() || !isValidBase64UrlChars(s)) {
            throw new IllegalArgumentException("kairos pq256: invalid base64url characters or padding");
        }
        byte[] raw = B64URL_DEC.decode(s);
        if (!B64URL_ENC.encodeToString(raw).equals(s)) {
            throw new IllegalArgumentException("kairos pq256: noncanonical base64url encoding");
        }
        if (raw.length != expectedBytes) {
            throw new IllegalArgumentException("kairos pq256: unexpected decoded byte length");
        }
        return raw;
    }

    private static byte[] toFixed32(BigInteger v) {
        if (v == null || v.signum() < 0) {
            throw new IllegalArgumentException("kairos pq256: coordinate must be non-negative");
        }
        byte[] raw = v.toByteArray();
        int srcPos = 0;
        int len = raw.length;
        if (len == 33 && raw[0] == 0) {
            srcPos = 1;
            len = 32;
        }
        if (len > 32) {
            throw new IllegalArgumentException("kairos pq256: coordinate exceeds 32 bytes");
        }
        byte[] out = new byte[32];
        System.arraycopy(raw, srcPos, out, 32 - len, len);
        return out;
    }

    // ========================================================================
    // Canonical NIST P-256 Key ID v2 & Low-S ECDSA
    // ========================================================================

    public static boolean isOnP256Curve(BigInteger x, BigInteger y) {
        if (x == null || y == null) {
            return false;
        }
        if (x.signum() < 0 || x.compareTo(P256_P) >= 0 || y.signum() < 0 || y.compareTo(P256_P) >= 0) {
            return false;
        }
        BigInteger lhs = y.multiply(y).mod(P256_P);
        BigInteger rhs = x.modPow(BIG_THREE, P256_P)
                .add(P256_A.multiply(x))
                .add(P256_B)
                .mod(P256_P);
        return lhs.equals(rhs);
    }

    public record PublicIdentity(
            BigInteger x,
            BigInteger y,
            String compressedSec1Hex,
            String v2PublicKeyId,
            ECPublicKey ecPublicKey
    ) {}

    public record Identity(
            ECPrivateKey privateKey,
            PublicIdentity publicIdentity
    ) {}

    private static PublicIdentity buildPublicIdentity(BigInteger x, BigInteger y) {
        if (!isOnP256Curve(x, y)) {
            throw new IllegalArgumentException("kairos pq256: point not on NIST P-256 curve");
        }
        byte[] x32 = toFixed32(x);
        byte[] y32 = toFixed32(y);

        byte[] uncompressed = new byte[65];
        uncompressed[0] = 0x04;
        System.arraycopy(x32, 0, uncompressed, 1, 32);
        System.arraycopy(y32, 0, uncompressed, 33, 32);

        byte[] compressed = new byte[33];
        compressed[0] = y.testBit(0) ? (byte) 0x03 : (byte) 0x02;
        System.arraycopy(x32, 0, compressed, 1, 32);

        try {
            ECPublicKeySpec pubSpec = new ECPublicKeySpec(new ECPoint(x, y), P256_SPEC);
            ECPublicKey pubKey = (ECPublicKey) KeyFactory.getInstance("EC").generatePublic(pubSpec);
            return new PublicIdentity(
                    x,
                    y,
                    toHex(compressed),
                    B64URL_ENC.encodeToString(uncompressed),
                    pubKey
            );
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("kairos pq256: failed to build ECPublicKey", e);
        }
    }

    public static PublicIdentity fromCompressedHex(String value) {
        if (value == null || value.length() != 66) {
            throw new IllegalArgumentException("kairos pq256: compressed SEC1 hex must be 66 chars");
        }
        if (value.charAt(0) != '0' || (value.charAt(1) != '2' && value.charAt(1) != '3')) {
            throw new IllegalArgumentException("kairos pq256: compressed SEC1 hex must start with 02 or 03");
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                throw new IllegalArgumentException("kairos pq256: compressed SEC1 hex must be strictly lowercase");
            }
        }
        byte[] raw = LOWER_HEX.parseHex(value);
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(raw, 1, 33));
        if (x.compareTo(P256_P) >= 0) {
            throw new IllegalArgumentException("kairos pq256: x coordinate out of P-256 field range");
        }
        BigInteger rhs = x.modPow(BIG_THREE, P256_P)
                .add(P256_A.multiply(x))
                .add(P256_B)
                .mod(P256_P);
        BigInteger y = rhs.modPow(P256_SQRT_EXP, P256_P);
        if (!y.multiply(y).mod(P256_P).equals(rhs)) {
            throw new IllegalArgumentException("kairos pq256: x coordinate has no square root on NIST P-256");
        }
        boolean wantOdd = (raw[0] == 0x03);
        if (y.testBit(0) != wantOdd) {
            y = P256_P.subtract(y);
        }
        PublicIdentity pub = buildPublicIdentity(x, y);
        if (!pub.compressedSec1Hex().equals(value)) {
            throw new IllegalArgumentException("kairos pq256: noncanonical compressed SEC1 encoding");
        }
        return pub;
    }

    public static PublicIdentity fromV2PublicKeyId(String value) {
        if (value == null || value.length() != 87) {
            throw new IllegalArgumentException("kairos pq256: v2PublicKeyId must be 87 unpadded base64url chars");
        }
        byte[] raw = decodeStrictBase64Url(value, 65);
        if (raw[0] != 0x04) {
            throw new IllegalArgumentException("kairos pq256: v2PublicKeyId must start with 0x04");
        }
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(raw, 1, 33));
        BigInteger y = new BigInteger(1, Arrays.copyOfRange(raw, 33, 65));
        return buildPublicIdentity(x, y);
    }

    public static Identity generateIdentity() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
            KeyPair kp = kpg.generateKeyPair();
            ECPrivateKey priv = (ECPrivateKey) kp.getPrivate();
            ECPublicKey pub = (ECPublicKey) kp.getPublic();
            ECPoint w = pub.getW();
            PublicIdentity pubId = buildPublicIdentity(w.getAffineX(), w.getAffineY());
            return new Identity(priv, pubId);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("kairos pq256: P-256 key generation failed", e);
        }
    }

    private static void validateDomain(String domain) {
        if (domain == null || domain.isEmpty() || domain.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("kairos pq256: domain must be non-empty and NUL-free");
        }
    }

    private static byte[] domainMessage(String domain, byte[] payload) {
        validateDomain(domain);
        byte[] domBytes = domain.getBytes(StandardCharsets.UTF_8);
        byte[] out = new byte[domBytes.length + 1 + payload.length];
        System.arraycopy(domBytes, 0, out, 0, domBytes.length);
        out[domBytes.length] = 0x00;
        System.arraycopy(payload, 0, out, domBytes.length + 1, payload.length);
        return out;
    }

    private static boolean isP256Params(ECParameterSpec params) {
        return params != null
                && P256_SPEC.getCurve().equals(params.getCurve())
                && P256_SPEC.getGenerator().equals(params.getGenerator())
                && P256_SPEC.getOrder().equals(params.getOrder())
                && P256_SPEC.getCofactor() == params.getCofactor();
    }

    public static String signLowS(String domain, byte[] payload, ECPrivateKey privateKey) {
        if (privateKey == null || !isP256Params(privateKey.getParams())) {
            throw new IllegalArgumentException("kairos pq256: private key must be NIST P-256");
        }
        byte[] msg = domainMessage(domain, payload);
        try {
            Signature sig = Signature.getInstance("SHA256withECDSAinP1363Format");
            sig.initSign(privateKey, new SecureRandom());
            sig.update(msg);
            byte[] raw = sig.sign();
            if (raw.length != 64) {
                throw new IllegalStateException("unexpected P-256 IEEE P1363 signature length");
            }
            BigInteger r = new BigInteger(1, Arrays.copyOfRange(raw, 0, 32));
            BigInteger s = new BigInteger(1, Arrays.copyOfRange(raw, 32, 64));
            if (s.compareTo(P256_HALF_N) > 0) {
                s = P256_N.subtract(s);
            }
            byte[] out = new byte[64];
            System.arraycopy(toFixed32(r), 0, out, 0, 32);
            System.arraycopy(toFixed32(s), 0, out, 32, 32);
            return B64URL_ENC.encodeToString(out);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("kairos pq256: ECDSA sign failed", e);
        }
    }

    public static boolean verifyLowS(String domain, byte[] payload, String v2PublicKeyId, String signatureB64) {
        try {
            validateDomain(domain);
            if (signatureB64 == null || signatureB64.length() != 86) {
                return false;
            }
            PublicIdentity pub = fromV2PublicKeyId(v2PublicKeyId);
            return verifyLowS(domain, payload, pub, signatureB64);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    public static boolean verifyLowS(String domain, byte[] payload, PublicIdentity pub, String signatureB64) {
        try {
            validateDomain(domain);
            if (pub == null || pub.ecPublicKey() == null || !isP256Params(pub.ecPublicKey().getParams())) {
                return false;
            }
            if (signatureB64 == null || signatureB64.length() != 86) {
                return false;
            }
            byte[] raw = decodeStrictBase64Url(signatureB64, 64);
            BigInteger r = new BigInteger(1, Arrays.copyOfRange(raw, 0, 32));
            BigInteger s = new BigInteger(1, Arrays.copyOfRange(raw, 32, 64));
            if (r.signum() <= 0 || r.compareTo(P256_N) >= 0 || s.signum() <= 0 || s.compareTo(P256_HALF_N) > 0) {
                return false;
            }
            byte[] msg = domainMessage(domain, payload);
            Signature sig = Signature.getInstance("SHA256withECDSAinP1363Format");
            sig.initVerify(pub.ecPublicKey());
            sig.update(msg);
            return sig.verify(raw);
        } catch (IllegalArgumentException | GeneralSecurityException e) {
            return false;
        }
    }

    public static String makeMalleableHighS(String canonicalLowSB64) {
        if (canonicalLowSB64 == null || canonicalLowSB64.length() != 86) {
            throw new IllegalArgumentException("kairos pq256: invalid canonical signature length");
        }
        byte[] raw = decodeStrictBase64Url(canonicalLowSB64, 64);
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(raw, 32, 64));
        if (s.signum() <= 0 || s.compareTo(P256_HALF_N) > 0) {
            throw new IllegalArgumentException("kairos pq256: signature is not in low-S form");
        }
        BigInteger highS = P256_N.subtract(s);
        byte[] out = new byte[64];
        System.arraycopy(raw, 0, out, 0, 32);
        System.arraycopy(toFixed32(highS), 0, out, 32, 32);
        return B64URL_ENC.encodeToString(out);
    }

    // ========================================================================
    // uint32be Canonical Framing, Deterministic Audit Buckets, Quantum-256 KDF
    // ========================================================================

    public static byte[] frameTranscript(byte[]... fields) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] f : fields) {
            int len = f.length;
            out.write((len >>> 24) & 0xff);
            out.write((len >>> 16) & 0xff);
            out.write((len >>> 8) & 0xff);
            out.write(len & 0xff);
            out.writeBytes(f);
        }
        return out.toByteArray();
    }

    public static List<byte[]> unframeTranscript(byte[] framed) {
        List<byte[]> fields = new ArrayList<>();
        int off = 0;
        while (off < framed.length) {
            if (framed.length - off < 4) {
                throw new IllegalArgumentException("kairos pq256: truncated uint32be length prefix");
            }
            long n = ((long) (framed[off] & 0xff) << 24)
                    | ((long) (framed[off + 1] & 0xff) << 16)
                    | ((long) (framed[off + 2] & 0xff) << 8)
                    | ((long) (framed[off + 3] & 0xff));
            off += 4;
            if (n > framed.length - off) {
                throw new IllegalArgumentException("kairos pq256: field length exceeds remaining bytes");
            }
            int len = (int) n;
            fields.add(Arrays.copyOfRange(framed, off, off + len));
            off += len;
        }
        return fields;
    }

    public record AuditBucketResult(long bucketBps, byte[] digest, String digestHex) {}

    public static AuditBucketResult deterministicAuditBucketBps(
            String namespace,
            String genesisId,
            String jobId,
            String workerId,
            String epochEntropy
    ) {
        byte[] framed = frameTranscript(
                AUDIT_BUCKET_DOMAIN.getBytes(StandardCharsets.UTF_8),
                namespace.getBytes(StandardCharsets.UTF_8),
                genesisId.getBytes(StandardCharsets.UTF_8),
                jobId.getBytes(StandardCharsets.UTF_8),
                workerId.getBytes(StandardCharsets.UTF_8),
                epochEntropy.getBytes(StandardCharsets.UTF_8)
        );
        byte[] digest = sha256(framed);
        long sample = 0L;
        for (int i = 0; i < 8; i++) {
            sample = (sample << 8) | (digest[i] & 0xffL);
        }
        long bucket = Long.remainderUnsigned(sample, AUDIT_BUCKET_BPS_DENOMINATOR);
        return new AuditBucketResult(bucket, digest, toHex(digest));
    }

    public static byte[] computeRecipientKeyHash(byte[] mlkemPubBytes, byte[] ecdhPubBytes) {
        byte[] framed = frameTranscript(
                QUANTUM256_RECIPIENT_DOMAIN.getBytes(StandardCharsets.UTF_8),
                mlkemPubBytes,
                ecdhPubBytes
        );
        return sha3_256(framed);
    }

    public static byte[] deriveHybrid256Key(
            byte[] pqSecret,
            byte[] classicalSecret,
            byte[] mlkemCT,
            byte[] ephPubBytes,
            byte[] recipHash,
            String senderKeyId,
            String aad
    ) {
        if (pqSecret == null || classicalSecret == null || pqSecret.length != 32 || classicalSecret.length != 32) {
            throw new IllegalArgumentException("kairos quantum256: shared secrets must be 32 bytes each");
        }
        byte[] framed = frameTranscript(
                QUANTUM256_KDF_DOMAIN.getBytes(StandardCharsets.UTF_8),
                pqSecret,
                classicalSecret,
                mlkemCT,
                ephPubBytes,
                recipHash,
                senderKeyId.getBytes(StandardCharsets.UTF_8),
                aad.getBytes(StandardCharsets.UTF_8)
        );
        try {
            return sha3_256(framed);
        } finally {
            Arrays.fill(framed, (byte) 0);
        }
    }

    // ========================================================================
    // RFC 6962 / RFC 9162 Tamper-Evident Merkle Audit Log
    // ========================================================================

    public static byte[] emptyTreeRoot() {
        return EMPTY_TREE_HASH.clone();
    }

    public static byte[] hashLeaf(byte[] payload) {
        byte[] buf = new byte[1 + payload.length];
        buf[0] = MERKLE_LEAF_PREFIX;
        System.arraycopy(payload, 0, buf, 1, payload.length);
        return sha256(buf);
    }

    public static byte[] hashNode(byte[] left, byte[] right) {
        if (left.length != 32 || right.length != 32) {
            throw new IllegalArgumentException("kairos merkle: child hashes must be 32 bytes");
        }
        byte[] buf = new byte[65];
        buf[0] = MERKLE_NODE_PREFIX;
        System.arraycopy(left, 0, buf, 1, 32);
        System.arraycopy(right, 0, buf, 33, 32);
        return sha256(buf);
    }

    private static long largestPowerOfTwoLessThan(long n) {
        return 1L << (63 - Long.numberOfLeadingZeros(n - 1L));
    }

    public record InclusionProof(long leafIndex, long treeSize, List<byte[]> hashes) {}

    public record ConsistencyProof(long oldSize, long newSize, List<byte[]> hashes) {}

    public static final class MerkleAuditLog {
        private final long maxLeaves;
        private long size;
        private final List<List<byte[]>> levels;

        public MerkleAuditLog() {
            this(MAX_LEAVES);
        }

        public MerkleAuditLog(long maxLeaves) {
            if (maxLeaves < 1 || maxLeaves > MAX_LEAVES) {
                throw new IllegalArgumentException("kairos merkle: maxLeaves must be in [1, MAX_LEAVES]");
            }
            this.maxLeaves = maxLeaves;
            this.size = 0L;
            this.levels = new ArrayList<>(MAX_MERKLE_HEIGHT);
            for (int i = 0; i < MAX_MERKLE_HEIGHT; i++) {
                this.levels.add(new ArrayList<>());
            }
        }

        public long append(byte[] payload) {
            if (size >= maxLeaves) {
                throw new IllegalStateException("kairos merkle: audit log reached maximum leaf capacity");
            }
            byte[] leafHash = hashLeaf(payload);
            long idx = size;
            size++;
            levels.get(0).add(leafHash);

            byte[] cur = leafHash;
            for (int lvl = 0; lvl + 1 < MAX_MERKLE_HEIGHT; lvl++) {
                List<byte[]> level = levels.get(lvl);
                int n = level.size();
                if ((n & 1) != 0) {
                    break;
                }
                byte[] parent = hashNode(level.get(n - 2), cur);
                levels.get(lvl + 1).add(parent);
                cur = parent;
            }
            return idx;
        }

        public byte[] root() {
            if (size == 0) {
                return emptyTreeRoot();
            }
            return subtreeHash(0L, size).clone();
        }

        public byte[] rootAt(long treeSize) {
            if (treeSize < 0 || treeSize > size) {
                throw new IllegalArgumentException("kairos merkle: invalid treeSize");
            }
            if (treeSize == 0) {
                return emptyTreeRoot();
            }
            return subtreeHash(0L, treeSize).clone();
        }

        public InclusionProof generateInclusionProof(long leafIndex, long treeSize) {
            if (treeSize <= 0 || treeSize > size || leafIndex < 0 || leafIndex >= treeSize) {
                throw new IllegalArgumentException("kairos merkle: invalid inclusion proof arguments");
            }
            List<byte[]> hashes = new ArrayList<>();
            buildInclusionPath(leafIndex, 0L, treeSize, hashes);
            return new InclusionProof(leafIndex, treeSize, Collections.unmodifiableList(hashes));
        }

        public ConsistencyProof generateConsistencyProof(long oldSize, long newSize) {
            if (oldSize < 0 || oldSize > newSize || newSize > size) {
                throw new IllegalArgumentException("kairos merkle: invalid consistency proof arguments");
            }
            if (oldSize == 0 || oldSize == newSize) {
                return new ConsistencyProof(oldSize, newSize, List.of());
            }
            List<byte[]> hashes = new ArrayList<>();
            buildConsistencyPath(oldSize, 0L, newSize, true, hashes);
            return new ConsistencyProof(oldSize, newSize, Collections.unmodifiableList(hashes));
        }

        private byte[] subtreeHash(long start, long end) {
            long rem = end - start;
            long cur = end;

            int h = Long.numberOfTrailingZeros(rem);
            long step = 1L << h;
            cur -= step;
            byte[] acc = levels.get(h).get((int) (cur >>> h));
            rem ^= step;

            while (rem > 0) {
                h = Long.numberOfTrailingZeros(rem);
                step = 1L << h;
                cur -= step;
                byte[] left = levels.get(h).get((int) (cur >>> h));
                acc = hashNode(left, acc);
                rem ^= step;
            }
            return acc;
        }

        private void buildInclusionPath(long leafIndex, long start, long subSize, List<byte[]> out) {
            if (subSize <= 1) {
                return;
            }
            long k = largestPowerOfTwoLessThan(subSize);
            if (leafIndex < k) {
                buildInclusionPath(leafIndex, start, k, out);
                out.add(subtreeHash(start + k, start + subSize).clone());
            } else {
                buildInclusionPath(leafIndex - k, start + k, subSize - k, out);
                out.add(subtreeHash(start, start + k).clone());
            }
        }

        private void buildConsistencyPath(long m, long start, long subSize, boolean complete, List<byte[]> out) {
            if (m == subSize) {
                if (!complete) {
                    out.add(subtreeHash(start, start + subSize).clone());
                }
                return;
            }
            long k = largestPowerOfTwoLessThan(subSize);
            if (m <= k) {
                buildConsistencyPath(m, start, k, complete, out);
                out.add(subtreeHash(start + k, start + subSize).clone());
            } else {
                buildConsistencyPath(m - k, start + k, subSize - k, false, out);
                out.add(subtreeHash(start, start + k).clone());
            }
        }
    }

    public static boolean verifyInclusionProofByHash(InclusionProof proof, byte[] leafHash, byte[] expectedRoot) {
        if (proof == null || proof.hashes() == null || leafHash == null || expectedRoot == null) {
            return false;
        }
        if (proof.treeSize() <= 0 || proof.leafIndex() < 0 || proof.leafIndex() >= proof.treeSize()) {
            return false;
        }
        if (proof.hashes().size() > MAX_PROOF_HASHES || leafHash.length != 32 || expectedRoot.length != 32) {
            return false;
        }
        long fn = proof.leafIndex();
        long sn = proof.treeSize() - 1L;
        byte[] r = leafHash;

        for (byte[] p : proof.hashes()) {
            if (sn == 0 || p == null || p.length != 32) {
                return false;
            }
            if ((fn & 1L) == 1L || fn == sn) {
                r = hashNode(p, r);
                while ((fn & 1L) == 0L && fn != 0L) {
                    fn >>>= 1;
                    sn >>>= 1;
                }
            } else {
                r = hashNode(r, p);
            }
            fn >>>= 1;
            sn >>>= 1;
        }
        return sn == 0L && MessageDigest.isEqual(r, expectedRoot);
    }

    public static boolean verifyInclusionProof(InclusionProof proof, byte[] leafPayload, byte[] expectedRoot) {
        if (leafPayload == null) {
            return false;
        }
        return verifyInclusionProofByHash(proof, hashLeaf(leafPayload), expectedRoot);
    }

    public static boolean verifyConsistencyProof(ConsistencyProof proof, byte[] oldRoot, byte[] newRoot) {
        if (proof == null || proof.hashes() == null || oldRoot == null || newRoot == null) {
            return false;
        }
        if (proof.oldSize() < 0 || proof.oldSize() > proof.newSize() || proof.hashes().size() > MAX_PROOF_HASHES) {
            return false;
        }
        if (oldRoot.length != 32 || newRoot.length != 32) {
            return false;
        }
        if (proof.oldSize() == 0) {
            if (!proof.hashes().isEmpty() || !MessageDigest.isEqual(oldRoot, EMPTY_TREE_HASH)) {
                return false;
            }
            return proof.newSize() != 0 || MessageDigest.isEqual(newRoot, EMPTY_TREE_HASH);
        }
        if (proof.oldSize() == proof.newSize()) {
            return proof.hashes().isEmpty() && MessageDigest.isEqual(oldRoot, newRoot);
        }
        if (proof.hashes().isEmpty()) {
            return false;
        }

        long first = proof.oldSize();
        long second = proof.newSize();
        byte[] fr;
        byte[] sr;
        int startIdx;
        if ((first & (first - 1L)) == 0L) {
            fr = oldRoot;
            sr = oldRoot;
            startIdx = 0;
        } else {
            byte[] firstHash = proof.hashes().get(0);
            if (firstHash == null || firstHash.length != 32) {
                return false;
            }
            fr = firstHash;
            sr = firstHash;
            startIdx = 1;
        }

        long fn = first - 1L;
        long sn = second - 1L;
        while ((fn & 1L) == 1L) {
            fn >>>= 1;
            sn >>>= 1;
        }

        for (int i = startIdx; i < proof.hashes().size(); i++) {
            if (sn == 0L) {
                return false;
            }
            byte[] c = proof.hashes().get(i);
            if (c == null || c.length != 32) {
                return false;
            }
            if ((fn & 1L) == 1L || fn == sn) {
                fr = hashNode(c, fr);
                sr = hashNode(c, sr);
                while ((fn & 1L) == 0L && fn != 0L) {
                    fn >>>= 1;
                    sn >>>= 1;
                }
            } else {
                sr = hashNode(sr, c);
            }
            fn >>>= 1;
            sn >>>= 1;
        }
        return sn == 0L && MessageDigest.isEqual(fr, oldRoot) && MessageDigest.isEqual(sr, newRoot);
    }

    // ========================================================================
    // Minimal Type-Safe Zero-Dep JSON Parser (Java 21 Sealed Hierarchy)
    // ========================================================================

    private sealed interface JVal permits JNull, JBool, JLong, JStr, JArr, JObj {
        default JObj asObj() {
            if (this instanceof JObj o) return o;
            throw new IllegalArgumentException("expected JSON object");
        }
        default List<JVal> asArr() {
            if (this instanceof JArr a) return a.items();
            throw new IllegalArgumentException("expected JSON array");
        }
        default String asStr() {
            if (this instanceof JStr s) return s.value();
            throw new IllegalArgumentException("expected JSON string");
        }
        default long asLong() {
            if (this instanceof JLong n) return n.value();
            throw new IllegalArgumentException("expected JSON integer");
        }
        default JVal get(String key) {
            JVal v = asObj().fields().get(key);
            if (v == null) throw new IllegalArgumentException("missing JSON key: " + key);
            return v;
        }
    }

    private record JNull() implements JVal {}
    private record JBool(boolean value) implements JVal {}
    private record JLong(long value) implements JVal {}
    private record JStr(String value) implements JVal {}
    private record JArr(List<JVal> items) implements JVal {}
    private record JObj(Map<String, JVal> fields) implements JVal {}

    private static final class JsonParser {
        private final String src;
        private int pos;

        JsonParser(String src) {
            this.src = src;
        }

        private void skipWs() {
            while (pos < src.length()) {
                char c = src.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        JVal parseValue() {
            skipWs();
            char c = src.charAt(pos);
            return switch (c) {
                case '{' -> parseObj();
                case '[' -> parseArr();
                case '"' -> new JStr(parseStr());
                case 't' -> {
                    pos += 4;
                    yield new JBool(true);
                }
                case 'f' -> {
                    pos += 5;
                    yield new JBool(false);
                }
                case 'n' -> {
                    pos += 4;
                    yield new JNull();
                }
                default -> parseLong();
            };
        }

        private JObj parseObj() {
            pos++; // '{'
            Map<String, JVal> map = new LinkedHashMap<>();
            skipWs();
            if (src.charAt(pos) == '}') {
                pos++;
                return new JObj(map);
            }
            while (true) {
                skipWs();
                String k = parseStr();
                skipWs();
                if (src.charAt(pos) != ':') throw new IllegalArgumentException("expected ':'");
                pos++;
                map.put(k, parseValue());
                skipWs();
                char sep = src.charAt(pos++);
                if (sep == '}') break;
                if (sep != ',') throw new IllegalArgumentException("expected ',' or '}'");
            }
            return new JObj(map);
        }

        private JArr parseArr() {
            pos++; // '['
            List<JVal> list = new ArrayList<>();
            skipWs();
            if (src.charAt(pos) == ']') {
                pos++;
                return new JArr(list);
            }
            while (true) {
                list.add(parseValue());
                skipWs();
                char sep = src.charAt(pos++);
                if (sep == ']') break;
                if (sep != ',') throw new IllegalArgumentException("expected ',' or ']'");
            }
            return new JArr(list);
        }

        private String parseStr() {
            if (src.charAt(pos++) != '"') throw new IllegalArgumentException("expected '\"'");
            StringBuilder sb = new StringBuilder();
            while (pos < src.length()) {
                char c = src.charAt(pos++);
                if (c == '"') return sb.toString();
                if (c == '\\') {
                    char esc = src.charAt(pos++);
                    switch (esc) {
                        case '"' -> sb.append('"');
                        case '\\' -> sb.append('\\');
                        case '/' -> sb.append('/');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        default -> throw new IllegalArgumentException("unsupported escape: \\" + esc);
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("unterminated string");
        }

        private JLong parseLong() {
            int start = pos;
            while (pos < src.length() && Character.isDigit(src.charAt(pos))) {
                pos++;
            }
            return new JLong(Long.parseLong(src.substring(start, pos)));
        }
    }

    private static void check(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("VERIFICATION FAILED: " + msg);
        }
    }

    private static Path resolveVectorsPath(String[] args) {
        if (args.length > 0) {
            return Path.of(args[0]);
        }
        Path p1 = Path.of("vectors/crypto_test_vectors.json");
        if (Files.isRegularFile(p1)) return p1;
        Path p2 = Path.of("../vectors/crypto_test_vectors.json");
        if (Files.isRegularFile(p2)) return p2;
        throw new IllegalStateException("could not locate vectors/crypto_test_vectors.json");
    }

    public static void main(String[] args) throws IOException {
        Path vectorsPath = resolveVectorsPath(args);
        JVal vecs = new JsonParser(Files.readString(vectorsPath, StandardCharsets.UTF_8)).parseValue();

        // 1. SHA-256 FIPS 180-4 KATs
        for (JVal kat : vecs.get("sha256_fips_180_4_kats").asArr()) {
            byte[] inp = kat.get("input_utf8").asStr().getBytes(StandardCharsets.UTF_8);
            String want = kat.get("sha256_hex").asStr();
            check(toHex(sha256(inp)).equals(want), "SHA-256 KAT " + kat.get("name").asStr());
        }

        // 2. Canonical P-256 Key ID v2 + Low-S ECDSA sign/verify + High-S rejection + invalid keys
        JVal p256 = vecs.get("p256_identity_exchange");
        String domain = p256.get("domain").asStr();
        byte[] payload = p256.get("payload_utf8").asStr().getBytes(StandardCharsets.UTF_8);

        for (JVal v : p256.get("valid").asArr()) {
            String compHex = v.get("compressed_sec1_hex").asStr();
            String v2Id = v.get("v2_public_key_id").asStr();
            String sigB64 = v.get("signature_low_s_b64").asStr();

            PublicIdentity fromComp = fromCompressedHex(compHex);
            check(fromComp.v2PublicKeyId().equals(v2Id), "compressed -> v2PublicKeyId mismatch");
            check(fromComp.compressedSec1Hex().equals(compHex), "compressed round-trip mismatch");
            check(verifyLowS(domain, payload, fromComp, sigB64), "valid Low-S signature rejected (fromComp)");

            PublicIdentity fromV2 = fromV2PublicKeyId(v2Id);
            check(fromV2.compressedSec1Hex().equals(compHex), "v2PublicKeyId -> compressed mismatch");
            check(verifyLowS(domain, payload, v2Id, sigB64), "valid Low-S signature rejected (v2Id)");

            String highS = makeMalleableHighS(sigB64);
            check(!verifyLowS(domain, payload, v2Id, highS), "High-S malleable twin was NOT rejected");
            check(!verifyLowS("wrong-domain", payload, v2Id, sigB64), "wrong domain was NOT rejected");
        }

        for (JVal bad : p256.get("invalid_compressed_sec1_hex").asArr()) {
            boolean rejected = false;
            try {
                fromCompressedHex(bad.asStr());
            } catch (IllegalArgumentException expected) {
                rejected = true;
            }
            check(rejected, "invalid compressed hex accepted: " + bad.asStr());
        }
        for (JVal bad : p256.get("invalid_v2_public_key_id").asArr()) {
            boolean rejected = false;
            try {
                fromV2PublicKeyId(bad.asStr());
            } catch (IllegalArgumentException expected) {
                rejected = true;
            }
            check(rejected, "invalid v2PublicKeyId accepted: " + bad.asStr());
        }

        // Fresh P-256 identity sign/verify + High-S & NUL-domain rejection
        Identity fresh = generateIdentity();
        check(fresh.publicIdentity().v2PublicKeyId().length() == 87, "fresh v2PublicKeyId length != 87");
        check(fresh.publicIdentity().compressedSec1Hex().length() == 66, "fresh compressedSec1Hex length != 66");
        PublicIdentity freshRt = fromCompressedHex(fresh.publicIdentity().compressedSec1Hex());
        check(freshRt.v2PublicKeyId().equals(fresh.publicIdentity().v2PublicKeyId()), "fresh round-trip mismatch");
        byte[] testMsg = "java21-low-s-fresh-payload".getBytes(StandardCharsets.UTF_8);
        String freshSig = signLowS("kairos/java21/test/v2", testMsg, fresh.privateKey());
        check(freshSig.length() == 86, "fresh Low-S signature length != 86");
        check(verifyLowS("kairos/java21/test/v2", testMsg, fresh.publicIdentity().v2PublicKeyId(), freshSig),
                "fresh Low-S verify failed");
        check(!verifyLowS("kairos/java21/test/v2", testMsg, fresh.publicIdentity().v2PublicKeyId(),
                makeMalleableHighS(freshSig)), "fresh High-S twin accepted");
        check(!verifyLowS("bad\0domain", testMsg, fresh.publicIdentity().v2PublicKeyId(), freshSig),
                "NUL domain accepted");

        // 3. uint32be canonical transcript framing
        for (JVal tc : vecs.get("canonical_framing_uint32be").asArr()) {
            List<JVal> fieldVals = tc.get("fields_utf8").asArr();
            byte[][] fields = new byte[fieldVals.size()][];
            for (int i = 0; i < fieldVals.size(); i++) {
                fields[i] = fieldVals.get(i).asStr().getBytes(StandardCharsets.UTF_8);
            }
            byte[] framed = frameTranscript(fields);
            check(toHex(framed).equals(tc.get("framed_hex").asStr()), "framing mismatch");
            List<byte[]> unframed = unframeTranscript(framed);
            check(unframed.size() == fields.length, "unframe count mismatch");
            for (int i = 0; i < fields.length; i++) {
                check(Arrays.equals(unframed.get(i), fields[i]), "unframe field mismatch");
            }
        }
        boolean truncRejected = false;
        try {
            unframeTranscript(new byte[]{0x00, 0x00, 0x05, 0x61});
        } catch (IllegalArgumentException expected) {
            truncRejected = true;
        }
        check(truncRejected, "truncated transcript accepted");

        // 4. Deterministic SHA-256 anti-Sybil audit buckets
        for (JVal c : vecs.get("deterministic_audit_buckets").get("cases").asArr()) {
            AuditBucketResult res = deterministicAuditBucketBps(
                    c.get("namespace").asStr(),
                    c.get("genesis_id").asStr(),
                    c.get("job_id").asStr(),
                    c.get("worker_id").asStr(),
                    c.get("epoch_entropy").asStr()
            );
            check(res.digestHex().equals(c.get("sha256_hex").asStr()), "audit bucket digest mismatch");
            check(res.bucketBps() == c.get("bucket_bps").asLong(), "audit bucket bps mismatch");
        }

        // 5. Quantum-256 SHA3-256 recipient key hash & hybrid KDF
        JVal qv = vecs.get("quantum256_hybrid_kdf");
        byte[] mlkemPub = new byte[1568];
        for (int i = 0; i < 1568; i++) mlkemPub[i] = (byte) ((i * 13 + 7) & 0xff);
        byte[] ecdhPub = new byte[65];
        ecdhPub[0] = 0x04;
        for (int i = 0; i < 64; i++) ecdhPub[1 + i] = (byte) ((i * 17 + 3) & 0xff);
        byte[] recipHash = computeRecipientKeyHash(mlkemPub, ecdhPub);
        check(toHex(recipHash).equals(qv.get("expected_recipient_key_hash_hex").asStr()),
                "recipient key hash mismatch");

        byte[] pqSS = new byte[32];
        byte[] clSS = new byte[32];
        for (int i = 0; i < 32; i++) {
            pqSS[i] = (byte) i;
            clSS[i] = (byte) (0xff - i);
        }
        byte[] mlkemCT = new byte[1568];
        for (int i = 0; i < 1568; i++) mlkemCT[i] = (byte) ((i * 29 + 11) & 0xff);
        byte[] ephPub = new byte[65];
        ephPub[0] = 0x04;
        for (int i = 0; i < 64; i++) ephPub[1 + i] = (byte) ((i * 23 + 5) & 0xff);
        byte[] hybridKey = deriveHybrid256Key(
                pqSS, clSS, mlkemCT, ephPub, recipHash,
                qv.get("sender_v2_public_key_id").asStr(),
                qv.get("aad_utf8").asStr()
        );
        check(toHex(hybridKey).equals(qv.get("expected_hybrid_aead_key_hex").asStr()),
                "Quantum-256 hybrid AEAD key mismatch");

        // 6. RFC 6962 / RFC 9162 MerkleAuditLog + proofs + 1-bit tamper rejection
        check(toHex(emptyTreeRoot()).equals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
                "empty tree root mismatch");
        byte[] l0 = hashLeaf("rec-0".getBytes(StandardCharsets.UTF_8));
        byte[] l1 = hashLeaf("rec-1".getBytes(StandardCharsets.UTF_8));
        byte[] internal = hashNode(l0, l1);
        byte[] concat64 = new byte[64];
        System.arraycopy(l0, 0, concat64, 0, 32);
        System.arraycopy(l1, 0, concat64, 32, 32);
        check(!MessageDigest.isEqual(hashLeaf(concat64), internal), "second-preimage failure");

        MerkleAuditLog log = new MerkleAuditLog();
        for (int i = 0; i < 100; i++) {
            log.append(("kairos-vector-leaf-" + i).getBytes(StandardCharsets.UTF_8));
        }

        JVal mv = vecs.get("rfc6962_merkle");
        for (Map.Entry<String, JVal> e : mv.get("roots_by_size").asObj().fields().entrySet()) {
            long sz = Long.parseLong(e.getKey());
            check(toHex(log.rootAt(sz)).equals(e.getValue().asStr()), "RFC 6962 rootAt(" + sz + ") mismatch");
        }

        byte[] root100 = log.root();
        JVal incVec = mv.get("inclusion_proof");
        long incIdx = incVec.get("leaf_index").asLong();
        long incSz = incVec.get("tree_size").asLong();
        InclusionProof incProof = log.generateInclusionProof(incIdx, incSz);
        List<JVal> wantInc = incVec.get("hashes_hex").asArr();
        check(incProof.hashes().size() == wantInc.size(), "inclusion proof len mismatch");
        for (int i = 0; i < wantInc.size(); i++) {
            check(toHex(incProof.hashes().get(i)).equals(wantInc.get(i).asStr()),
                    "inclusion proof hash[" + i + "] mismatch");
        }
        byte[] leaf37 = ("kairos-vector-leaf-" + incIdx).getBytes(StandardCharsets.UTF_8);
        check(verifyInclusionProof(incProof, leaf37, root100), "inclusion proof verify failed");
        check(!verifyInclusionProof(incProof, ("kairos-vector-leaf-" + incIdx + "!").getBytes(StandardCharsets.UTF_8), root100),
                "tampered leaf accepted");
        for (int i = 0; i < incProof.hashes().size(); i++) {
            List<byte[]> bad = new ArrayList<>();
            for (byte[] h : incProof.hashes()) bad.add(h.clone());
            bad.get(i)[0] ^= 0x01;
            check(!verifyInclusionProof(new InclusionProof(incIdx, incSz, bad), leaf37, root100),
                    "1-bit tampered inclusion hash accepted");
        }

        JVal consVec = mv.get("consistency_proof");
        long oldSz = consVec.get("old_size").asLong();
        long newSz = consVec.get("new_size").asLong();
        ConsistencyProof consProof = log.generateConsistencyProof(oldSz, newSz);
        List<JVal> wantCons = consVec.get("hashes_hex").asArr();
        check(consProof.hashes().size() == wantCons.size(), "consistency proof len mismatch");
        for (int i = 0; i < wantCons.size(); i++) {
            check(toHex(consProof.hashes().get(i)).equals(wantCons.get(i).asStr()),
                    "consistency proof hash[" + i + "] mismatch");
        }
        byte[] root33 = log.rootAt(oldSz);
        check(verifyConsistencyProof(consProof, root33, root100), "consistency proof verify failed");
        for (int i = 0; i < consProof.hashes().size(); i++) {
            List<byte[]> bad = new ArrayList<>();
            for (byte[] h : consProof.hashes()) bad.add(h.clone());
            bad.get(i)[31] ^= (byte) 0x80;
            check(!verifyConsistencyProof(new ConsistencyProof(oldSz, newSz, bad), root33, root100),
                    "1-bit tampered consistency hash accepted");
        }

        MerkleAuditLog forked = new MerkleAuditLog(100);
        for (int i = 0; i < 100; i++) {
            String s = (i == 5) ? "kairos-vector-leaf-5-FORKED" : ("kairos-vector-leaf-" + i);
            forked.append(s.getBytes(StandardCharsets.UTF_8));
        }
        ConsistencyProof forkedProof = forked.generateConsistencyProof(oldSz, newSz);
        check(!verifyConsistencyProof(forkedProof, root33, forked.root()), "forked history accepted");

        System.out.printf(
                "{\"runtime\":\"java-21-zero-dep\",\"sha256_kats_ok\":true,\"p256_key_exchange_ok\":true,"
                        + "\"p256_low_s_and_high_s_rejection_ok\":true,\"framing_ok\":true,"
                        + "\"audit_buckets_ok\":true,\"quantum256_kdf_ok\":true,"
                        + "\"rfc6962_roots_and_proofs_ok\":true,\"tamper_rejection_ok\":true,"
                        + "\"vector100_root_hex\":\"%s\"}%n",
                toHex(root100)
        );
    }
}
