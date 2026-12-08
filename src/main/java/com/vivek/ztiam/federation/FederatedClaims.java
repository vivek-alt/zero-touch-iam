package com.vivek.ztiam.federation;

import java.util.List;

/**
 * The subset of an upstream OIDC assertion that drives provisioning. Normalized here so the JIT
 * logic does not depend on which IdP produced the claims.
 */
record FederatedClaims(
        String issuer,
        String subject,
        String username,
        String email,
        boolean emailVerified,
        String displayName,
        String department,
        String employeeNumber,
        List<String> groups) {
}
