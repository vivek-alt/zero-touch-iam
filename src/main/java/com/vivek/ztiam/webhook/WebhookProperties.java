package com.vivek.ztiam.webhook;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Outbound webhook settings.
 *
 * @param encryptionKey    base64 32-byte AES key protecting signing secrets at rest; unset falls
 *                         back to a built-in demo key (logged loudly)
 * @param dispatchInterval how often the scheduler drains due deliveries
 * @param requestTimeout   HTTP timeout per delivery attempt
 * @param maxAttempts      attempts before a delivery is marked {@code FAILED}
 * @param retryBase        first backoff, doubled per subsequent failed attempt
 * @param retryCap         maximum backoff between attempts
 * @param schedulingEnabled whether the background dispatcher tick is registered (tests turn it
 *                          off and call the dispatcher directly)
 */
@ConfigurationProperties(prefix = "zt-iam.webhooks")
public record WebhookProperties(
        String encryptionKey,
        Duration dispatchInterval,
        Duration requestTimeout,
        Integer maxAttempts,
        Duration retryBase,
        Duration retryCap,
        Boolean schedulingEnabled) {

    public WebhookProperties {
        encryptionKey = encryptionKey == null || encryptionKey.isBlank() ? null : encryptionKey.trim();
        dispatchInterval = dispatchInterval == null ? Duration.ofSeconds(5) : dispatchInterval;
        requestTimeout = requestTimeout == null ? Duration.ofSeconds(5) : requestTimeout;
        maxAttempts = maxAttempts == null ? 5 : Math.max(1, maxAttempts);
        retryBase = retryBase == null ? Duration.ofSeconds(10) : retryBase;
        retryCap = retryCap == null ? Duration.ofMinutes(5) : retryCap;
        schedulingEnabled = schedulingEnabled == null || schedulingEnabled;
    }
}
