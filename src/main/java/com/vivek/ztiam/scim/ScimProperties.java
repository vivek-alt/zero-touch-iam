package com.vivek.ztiam.scim;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * SCIM inbound provisioning settings.
 *
 * @param token bearer token SCIM clients must present; when absent a random token is generated at
 *              boot and logged (development convenience, not a production default)
 */
@ConfigurationProperties(prefix = "zt-iam.scim")
public record ScimProperties(String token) {

    public ScimProperties {
        token = token == null || token.isBlank() ? null : token.trim();
    }
}
