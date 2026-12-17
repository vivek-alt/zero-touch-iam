package com.vivek.ztiam.webhook;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * HMAC-SHA256 payload signing. The signed material is {@code <timestamp>.<raw body>} where the
 * timestamp is the {@code X-ZTiam-Timestamp} header value (epoch seconds), so receivers can reject
 * replayed deliveries by checking freshness.
 */
public final class WebhookSigner {

    public static final String SIGNATURE_HEADER = "X-ZTiam-Signature";
    public static final String TIMESTAMP_HEADER = "X-ZTiam-Timestamp";
    public static final String EVENT_HEADER = "X-ZTiam-Event";
    public static final String DELIVERY_HEADER = "X-ZTiam-Delivery";

    private WebhookSigner() {
    }

    public static String sign(String secret, long timestampSeconds, String body) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] signature = mac.doFinal((timestampSeconds + "." + body).getBytes(StandardCharsets.UTF_8));
            return "sha256=" + HexFormat.of().formatHex(signature);
        } catch (Exception ex) {
            throw new IllegalStateException("Could not sign the webhook payload", ex);
        }
    }

    /** Constant-time comparison for verifying a received signature. */
    public static boolean matches(String secret, long timestampSeconds, String body, String received) {
        if (received == null) {
            return false;
        }
        byte[] expected = sign(secret, timestampSeconds, body).getBytes(StandardCharsets.UTF_8);
        byte[] actual = received.getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(expected, actual);
    }
}
