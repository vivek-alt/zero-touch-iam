package com.vivek.ztiam.mfa;

import com.vivek.ztiam.crypto.AesGcmCipher;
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

    private static final String DEMO_KEY_SEED = "zero-touch-iam:demo-mfa-key:v1";

    private final AesGcmCipher cipher;

    public SecretCipher(MfaProperties properties) {
        this.cipher = AesGcmCipher.fromConfiguredKey(properties.encryptionKey(), DEMO_KEY_SEED,
                "ZT_IAM_MFA_ENCRYPTION_KEY", "TOTP secrets", LoggerFactory.getLogger(SecretCipher.class));
    }

    public String encrypt(String plaintext) {
        return cipher.encrypt(plaintext);
    }

    public String decrypt(String encoded) {
        return cipher.decrypt(encoded);
    }
}
