package com.recoverycli.protocol;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * SRP-6a (RFC 5054 3072-bit group, generator 5) + HKDF-SHA512 + ChaCha20-
 * Poly1305. Matches src/srp.c, src/session_keys.c, src/aead.c (verified
 * against a real device), and matches the decompiled Hertz Windows binary
 * and the iSkorpion Android app's own CryptoUtils byte for byte:
 *   k = SHA512(N || g), u = SHA512(A || B)
 *   x = SHA512(salt || SHA512("Pair-Setup:" + code))
 *   S = ((B - k*g^x) mod N) ^ (a + u*x) mod N
 *   M1 = SHA512((SHA512(N) xor SHA512(g)) || SHA512("Pair-Setup") || salt || A || B || K)
 *   M2 = SHA512(A || M1 || K)
 * The client private exponent is 32 random bytes plus 3072 added as an
 * integer (the PE's "0xc00 added to a 10-word accumulator").
 */
public final class CryptoUtils {
    private static final String RFC5054_3072_PRIME_HEX =
            "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3be39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aaac42dad33170d04507a33a85521abdf1cba64ecfb850458dbef0a8aea71575d060c7db3970f85a6e1e4c7abf5ae8cdb0933d71e8c94e04a25619dcee3d2261ad2ee6bf12ffa06d98a0864d87602733ec86a64521f2b18177b200cbbe117577a615d6c770988c0bad946e208e24fa074e5ab3143db5bfce0fd108e4b82d120a93ad2caffffffffffffffff";
    private static final byte[] PRIME_N_BYTES = new byte[384];
    private static final BigInteger PRIME_N;
    private static final BigInteger GENERATOR_G = BigInteger.valueOf(5);
    private static final byte[] GENERATOR_G_BYTES = {5};
    private static final byte[] SRP_USERNAME = "Pair-Setup".getBytes(StandardCharsets.UTF_8);
    public static final byte[] HKDF_CLIENT_ENCRYPT_INFO = "ClientEncrypt-main".getBytes(StandardCharsets.UTF_8);
    public static final byte[] HKDF_SERVER_ENCRYPT_INFO = "ServerEncrypt-main".getBytes(StandardCharsets.UTF_8);

    static {
        for (int i = 0; i < 768; i += 2) {
            PRIME_N_BYTES[i / 2] = (byte) ((Character.digit(RFC5054_3072_PRIME_HEX.charAt(i), 16) << 4)
                    + Character.digit(RFC5054_3072_PRIME_HEX.charAt(i + 1), 16));
        }
        PRIME_N = new BigInteger(1, PRIME_N_BYTES);
    }

    private CryptoUtils() {
    }

    public static final class SrpSessionKeys {
        public final byte[] clientPublicA;
        public final byte[] clientProofM1;
        public final byte[] expectedServerProofM2;
        public final byte[] sharedSecretK;

        public SrpSessionKeys(byte[] clientPublicA, byte[] clientProofM1, byte[] expectedServerProofM2, byte[] sharedSecretK) {
            this.clientPublicA = clientPublicA;
            this.clientProofM1 = clientProofM1;
            this.expectedServerProofM2 = expectedServerProofM2;
            this.sharedSecretK = sharedSecretK;
        }
    }

    public static SrpSessionKeys computeSrpClientKeys(byte[] salt, byte[] serverPublicB, String sixDigitCode) {
        if (salt == null || salt.length == 0) throw new IllegalArgumentException("SRP salt is empty");
        if (serverPublicB == null || serverPublicB.length == 0 || serverPublicB.length > 384)
            throw new IllegalArgumentException("Invalid SRP server public key B length");

        BigInteger b = new BigInteger(1, serverPublicB);
        if (b.signum() <= 0 || b.compareTo(PRIME_N) >= 0)
            throw new IllegalArgumentException("SRP server public key B out of range");

        byte[] privateExponentBytes = new byte[32];
        new SecureRandom().nextBytes(privateExponentBytes);
        BigInteger a = new BigInteger(1, privateExponentBytes).add(BigInteger.valueOf(3072L));
        BigInteger publicA = GENERATOR_G.modPow(a, PRIME_N);
        if (publicA.mod(PRIME_N).signum() == 0) throw new IllegalStateException("Degenerate SRP public key A");
        byte[] aBytes = toUnsignedBytes(publicA);

        BigInteger k = new BigInteger(1, sha512(PRIME_N_BYTES, pad384(GENERATOR_G_BYTES)));
        if (k.signum() == 0) throw new IllegalStateException("SRP multiplier k == 0");
        BigInteger u = new BigInteger(1, sha512(pad384(aBytes), pad384(serverPublicB)));
        if (u.signum() == 0) throw new IllegalStateException("SRP scrambling parameter u == 0");
        BigInteger x = new BigInteger(1, sha512(salt, sha512(SRP_USERNAME, new byte[]{':'}, sixDigitCode.getBytes(StandardCharsets.UTF_8))));

        BigInteger base = b.subtract(k.multiply(GENERATOR_G.modPow(x, PRIME_N)).mod(PRIME_N)).mod(PRIME_N);
        BigInteger exponent = a.add(u.multiply(x));
        byte[] sharedSecretK = sha512(toUnsignedBytes(base.modPow(exponent, PRIME_N)));

        byte[] hn = sha512(PRIME_N_BYTES);
        byte[] hg = sha512(GENERATOR_G_BYTES);
        byte[] mixed = new byte[64];
        for (int i = 0; i < 64; i++) mixed[i] = (byte) (hn[i] ^ hg[i]);
        byte[] m1 = sha512(mixed, sha512(SRP_USERNAME), salt, aBytes, serverPublicB, sharedSecretK);
        byte[] m2 = sha512(aBytes, m1, sharedSecretK);
        return new SrpSessionKeys(aBytes, m1, m2, sharedSecretK);
    }

    public static byte[] hkdfSha512(byte[] inputKeyMaterial, byte[] salt, byte[] info) throws NoSuchAlgorithmException, InvalidKeyException {
        if (salt == null || salt.length == 0) salt = new byte[64];
        Mac extractMac = Mac.getInstance("HmacSHA512");
        extractMac.init(new SecretKeySpec(salt, "HmacSHA512"));
        byte[] pseudoRandomKey = extractMac.doFinal(inputKeyMaterial);

        Mac expandMac = Mac.getInstance("HmacSHA512");
        expandMac.init(new SecretKeySpec(pseudoRandomKey, "HmacSHA512"));
        byte[] output = new byte[32];
        byte[] previousBlock = new byte[0];
        int written = 0, counter = 1;
        while (written < 32) {
            expandMac.reset();
            if (previousBlock.length > 0) expandMac.update(previousBlock);
            if (info != null && info.length > 0) expandMac.update(info);
            expandMac.update((byte) counter);
            previousBlock = expandMac.doFinal();
            int chunk = Math.min(previousBlock.length, 32 - written);
            System.arraycopy(previousBlock, 0, output, written, chunk);
            written += chunk;
            counter++;
        }
        return output;
    }

    public static byte[] chacha20Poly1305Encrypt(byte[] key, byte[] nonce, byte[] aad, byte[] plaintext) throws GeneralSecurityException {
        Cipher cipher = getChaChaCipher();
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce));
        if (aad != null && aad.length > 0) cipher.updateAAD(aad);
        return cipher.doFinal(plaintext);
    }

    public static byte[] chacha20Poly1305Decrypt(byte[] key, byte[] nonce, byte[] aad, byte[] ciphertext) throws GeneralSecurityException {
        Cipher cipher = getChaChaCipher();
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce));
        if (aad != null && aad.length > 0) cipher.updateAAD(aad);
        return cipher.doFinal(ciphertext);
    }

    private static Cipher getChaChaCipher() throws GeneralSecurityException {
        try {
            return Cipher.getInstance("ChaCha20-Poly1305");
        } catch (GeneralSecurityException unused) {
            return Cipher.getInstance("ChaCha20/Poly1305/NoPadding");
        }
    }

    private static byte[] pad384(byte[] data) {
        if (data.length == 384) return data;
        if (data.length > 384) throw new IllegalArgumentException("Integer exceeds 384 bytes: " + data.length);
        byte[] padded = new byte[384];
        System.arraycopy(data, 0, padded, 384 - data.length, data.length);
        return padded;
    }

    private static byte[] sha512(byte[]... parts) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-512");
            for (byte[] part : parts) if (part != null && part.length > 0) digest.update(part);
            return digest.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
    }

    private static byte[] toUnsignedBytes(BigInteger value) {
        byte[] bytes = value.toByteArray();
        if (bytes.length <= 1 || bytes[0] != 0) return bytes;
        int i = 0;
        while (i < bytes.length - 1 && bytes[i] == 0) i++;
        return Arrays.copyOfRange(bytes, i, bytes.length);
    }
}
