package com.vivek.ztiam.authz;

import static org.assertj.core.api.Assertions.assertThat;

import org.casbin.jcasbin.main.Enforcer;
import org.junit.jupiter.api.Test;

/**
 * The shipped policy file, evaluated directly: role, path and method must all line up.
 */
class PolicyLoaderTest {

    private final Enforcer enforcer = PolicyLoader.load(
            "classpath:policy/model.conf", "classpath:policy/policy.csv");

    @Test
    void adminMayCallAdminAndAuditEndpoints() {
        assertThat(enforcer.enforce("ADMIN", "/api/admin/users", "GET")).isTrue();
        assertThat(enforcer.enforce("ADMIN", "/api/admin/users/abc/roles", "PUT")).isTrue();
        assertThat(enforcer.enforce("ADMIN", "/api/admin/users/abc/mfa/reset", "POST")).isTrue();
        assertThat(enforcer.enforce("ADMIN", "/api/audit/verify", "GET")).isTrue();
    }

    @Test
    void ordinaryRolesCannotReachAdminSurfaces() {
        assertThat(enforcer.enforce("USER", "/api/admin/users", "GET")).isFalse();
        assertThat(enforcer.enforce("ENGINEERING", "/api/audit/verify", "GET")).isFalse();
        assertThat(enforcer.enforce("USER", "/api/me", "GET")).isFalse();
    }

    @Test
    void authenticatedSelfServiceIsRoleIndependent() {
        assertThat(enforcer.enforce("AUTHENTICATED", "/api/me", "GET")).isTrue();
        assertThat(enforcer.enforce("AUTHENTICATED", "/api/me/mfa", "GET")).isTrue();
        assertThat(enforcer.enforce("AUTHENTICATED", "/api/me/mfa/totp/confirm", "POST")).isTrue();
        assertThat(enforcer.enforce("AUTHENTICATED", "/api/me/mfa/totp", "DELETE")).isTrue();
    }

    @Test
    void selfServicePathsAllowEveryMethodWhileOtherPathsStayDenied() {
        assertThat(enforcer.enforce("AUTHENTICATED", "/api/me/profile", "PATCH")).isTrue();
        assertThat(enforcer.enforce("AUTHENTICATED", "/api/me/password", "POST")).isTrue();
        assertThat(enforcer.enforce("AUTHENTICATED", "/api/me/activity", "GET")).isTrue();
        assertThat(enforcer.enforce("AUTHENTICATED", "/api/admin/users", "GET")).isFalse();
        assertThat(enforcer.enforce("AUTHENTICATED", "/api/audit", "GET")).isFalse();
    }

    @Test
    void unrelatedPathsAreDeniedByDefault() {
        assertThat(enforcer.enforce("ADMIN", "/api/unknown", "GET")).isFalse();
        assertThat(enforcer.enforce("ADMIN", "/actuator/env", "GET")).isFalse();
        assertThat(enforcer.enforce("AUTHENTICATED", "/api/admin", "GET")).isFalse();
    }
}
