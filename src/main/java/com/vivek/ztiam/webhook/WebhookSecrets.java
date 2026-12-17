package com.vivek.ztiam.webhook;

import com.vivek.ztiam.crypto.AesGcmCipher;
import java.security.SecureRandom;
import java.util.Base64;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Generates webhook signing secrets ({@code whsec_…}) and keeps them AES-256-GCM encrypted at rest.
 * The key comes from {@code ZT_IAM_WEBHOOKS_ENCRYPTION_KEY}; unset falls back to a demo seed with a
 * warning, like the TOTP cipher.
 */
@Component
public class WebhookSecrets {

    private static final String DEMO_KEY_SEED = "zero-touch-iam:demo-webhook-key:v1";
    private static final String PREFIX = "whsec_";
    private static final int SECRET_BYTES = 32;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final AesGcmCipher cipher;

    public WebhookSecrets(WebhookProperties properties) {
        this.cipher = AesGcmCipher.fromConfiguredKey(properties.encryptionKey(), DEMO_KEY_SEED,
                "ZT_IAM_WEBHOOKS_ENCRYPTION_KEY", "webhook signing secrets",
                LoggerFactory.getLogger(WebhookSecrets.class));
    }

    public String newSecret() {
        byte[] bytes = new byte[SECRET_BYTES];
        RANDOM.nextBytes(bytes);
        return PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public String encrypt(String secret) {
        return cipher.encrypt(secret);
    }

    public String decrypt(String ciphertext) {
        return cipher.decrypt(ciphertext);
    }
}
