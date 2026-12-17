package com.vivek.ztiam.crypto;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.slf4j.Logger;

/**
 * AES-256-GCM authenticated encryption for secrets stored at rest (TOTP seeds, webhook signing
 * secrets). A random 96-bit IV is generated per value and prepended to the ciphertext; the value
 * is stored base64-encoded.
 */
public final class AesGcmCipher {

    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final SecretKeySpec key;

    private AesGcmCipher(byte[] keyBytes) {
        this.key = new SecretKeySpec(keyBytes, "AES");
    }

    /**
     * Builds a cipher from an application property: a base64-encoded 32-byte key is used as-is, an
     * arbitrary passphrase is stretched with SHA-256, and an unset value falls back to a fixed demo
     * seed (logged as a warning) so a single-container demo keeps working across restarts.
     */
    public static AesGcmCipher fromConfiguredKey(String configured, String demoSeed, String envVariable,
                                                 String purpose, Logger log) {
        if (configured == null || configured.isBlank()) {
            log.warn("{} is not set; {} are encrypted with the built-in demo key. Set a base64-encoded "
                    + "32-byte key for any real deployment.", envVariable, purpose);
            return new AesGcmCipher(sha256(demoSeed));
        }
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(configured);
        } catch (IllegalArgumentException ex) {
            decoded = new byte[0];
        }
        if (decoded.length == 32) {
            return new AesGcmCipher(decoded);
        }
        log.warn("{} is not a base64-encoded 32-byte key; deriving one from it.", envVariable);
        return new AesGcmCipher(sha256(configured));
    }

    public String encrypt(String plaintext) {
        try {
            byte[] iv = new byte[IV_BYTES];
            RANDOM.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

            byte[] packed = new byte[iv.length + ciphertext.length];
            System.arraycopy(iv, 0, packed, 0, iv.length);
            System.arraycopy(ciphertext, 0, packed, iv.length, ciphertext.length);
            return Base64.getEncoder().encodeToString(packed);
        } catch (Exception ex) {
            throw new IllegalStateException("Could not encrypt a secret", ex);
        }
    }

    public String decrypt(String encoded) {
        try {
            byte[] packed = Base64.getDecoder().decode(encoded);
            byte[] iv = new byte[IV_BYTES];
            System.arraycopy(packed, 0, iv, 0, IV_BYTES);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            byte[] plaintext = cipher.doFinal(packed, IV_BYTES, packed.length - IV_BYTES);
            return new String(plaintext, StandardCharsets.UTF_8);
        } catch (Exception ex) {
            throw new IllegalStateException("Could not decrypt a secret", ex);
        }
    }

    private static byte[] sha256(String value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
        } catch (Exception ex) {
            throw new IllegalStateException("SHA-256 is unavailable", ex);
        }
    }
}
