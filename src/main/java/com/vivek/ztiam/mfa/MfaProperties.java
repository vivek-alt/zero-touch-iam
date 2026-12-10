package com.vivek.ztiam.mfa;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * TOTP settings.
 *
 * @param encryptionKey base64 32-byte AES key protecting stored secrets; unset falls back to a
 *                      built-in demo key (logged loudly) so a fresh container still works
 * @param issuer        label shown in authenticator apps
 * @param digits        code length (6 is the universal default)
 * @param period        seconds per time step
 * @param window        accepted drift in steps, either side of now
 * @param maxAttempts   failed second-factor attempts before the pending login is discarded
 */
@ConfigurationProperties(prefix = "zt-iam.mfa")
public record MfaProperties(
        String encryptionKey,
        String issuer,
        Integer digits,
        Integer period,
        Integer window,
        Integer maxAttempts) {

    public MfaProperties {
        encryptionKey = encryptionKey == null || encryptionKey.isBlank() ? null : encryptionKey.trim();
        issuer = issuer == null || issuer.isBlank() ? "Zero-Touch IAM" : issuer.trim();
        digits = digits == null ? 6 : digits;
        period = period == null ? 30 : period;
        window = window == null ? 1 : window;
        maxAttempts = maxAttempts == null ? 5 : maxAttempts;
    }
}
