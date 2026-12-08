package com.vivek.ztiam.federation;

/**
 * Rejects a federated login that cannot be provisioned safely (missing subject/email, a disabled
 * local account, an account linked to a different issuer, …). Translated into a SCIM-style OAuth2
 * {@code access_denied} error so Spring Security sends the user back to the login page.
 */
public class FederatedLoginException extends RuntimeException {

    public FederatedLoginException(String message) {
        super(message);
    }
}
