package com.vivek.ztiam.mfa;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Encrypts TOTP secrets at rest with AES-256-GCM.
 *
 * <p>The key comes from {@code ZT_IAM_MFA_ENCRYPTION_KEY}. Without it the service derives a fixed
 * demo key and warns, so a single-container demo keeps working across restarts; real deployments
 * must set the key (and rotate enrolments if it changes).</p>
 */
@Component
public class SecretCipher {

    private static final Logger log = LoggerFactory.getLogger(SecretCipher.class);
    private static final String DEMO_KEY_SEED = "zero-touch-iam:demo-mfa-key:v1";
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final SecretKeySpec key;

    public SecretCipher(MfaProperties properties) {
        if (properties.encryptionKey() == null) {
            this.key = new SecretKeySpec(sha256(DEMO_KEY_SEED), "AES");
            log.warn("ZT_IAM_MFA_ENCRYPTION_KEY is not set; TOTP secrets are encrypted with the "
                    + "built-in demo key. Set a base64-encoded 32-byte key for any real deployment.");
        } else {
            this.key = new SecretKeySpec(deriveKey(properties.encryptionKey()), "AES");
        }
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
            throw new IllegalStateException("Could not encrypt the TOTP secret", ex);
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
            throw new IllegalStateException("Could not decrypt the TOTP secret", ex);
        }
    }

    private static byte[] deriveKey(String configured) {
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(configured);
        } catch (IllegalArgumentException ex) {
            decoded = new byte[0];
        }
        if (decoded.length == 32) {
            return decoded;
        }
        // Accept an arbitrary passphrase too, but acknowledge the weaker entropy.
        log.warn("ZT_IAM_MFA_ENCRYPTION_KEY is not a base64-encoded 32-byte key; deriving one from it.");
        return sha256(configured);
    }

    private static byte[] sha256(String value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
        } catch (Exception ex) {
            throw new IllegalStateException("SHA-256 is unavailable", ex);
        }
    }
}
