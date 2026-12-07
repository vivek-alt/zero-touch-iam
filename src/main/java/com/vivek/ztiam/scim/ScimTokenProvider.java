package com.vivek.ztiam.scim;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Holds the bearer token that SCIM clients must present.
 *
 * <p>When no token is configured the process generates one and logs it, mirroring how the
 * bootstrap admin password is handled, so a fresh container is usable without hard-coding a
 * secret. Any real deployment should set {@code ZT_IAM_SCIM_TOKEN}.</p>
 */
@Component
public class ScimTokenProvider {

    private static final Logger log = LoggerFactory.getLogger(ScimTokenProvider.class);
    private static final int MIN_RECOMMENDED_LENGTH = 24;

    private final byte[] token;

    public ScimTokenProvider(ScimProperties properties) {
        if (properties.token() == null) {
            byte[] generated = new byte[32];
            new SecureRandom().nextBytes(generated);
            String value = Base64.getUrlEncoder().withoutPadding().encodeToString(generated);
            this.token = value.getBytes(StandardCharsets.UTF_8);
            log.warn("ZT_IAM_SCIM_TOKEN is not set; generated SCIM bearer token for this process: {}", value);
            log.warn("Set ZT_IAM_SCIM_TOKEN to a stable secret before connecting an identity provider.");
        } else {
            this.token = properties.token().getBytes(StandardCharsets.UTF_8);
            if (this.token.length < MIN_RECOMMENDED_LENGTH) {
                log.warn("ZT_IAM_SCIM_TOKEN is shorter than {} characters; use a long random secret.",
                        MIN_RECOMMENDED_LENGTH);
            }
        }
    }

    /** Constant-time comparison; a mismatched token is indistinguishable from a missing one. */
    public boolean matches(String presented) {
        return presented != null
                && MessageDigest.isEqual(token, presented.getBytes(StandardCharsets.UTF_8));
    }
}
