package com.vivek.ztiam.federation;

import java.util.Map;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Settings for inbound OIDC federation + JIT provisioning.
 *
 * @param enabled              when false, upstream logins are passed through without a local account
 * @param requireVerifiedEmail reject assertions whose email is unverified before linking/creating
 * @param defaultRole          role every federated account receives (must already exist)
 * @param groupsClaim          claim carrying the IdP's group/role list
 * @param departmentClaim      claim mapped onto the directory department (drives birthright access)
 * @param employeeNumberClaim  claim mapped onto {@code employeeNumber}
 * @param syncRolesOnLogin     recompute JIT-managed roles on every login (see below)
 * @param groupRoleMappings    IdP group value → directory role name
 */
@ConfigurationProperties(prefix = "zt-iam.federation")
public record FederationProperties(
        Boolean enabled,
        Boolean requireVerifiedEmail,
        String defaultRole,
        String groupsClaim,
        String departmentClaim,
        String employeeNumberClaim,
        Boolean syncRolesOnLogin,
        Map<String, String> groupRoleMappings) {

    public FederationProperties {
        enabled = enabled == null || enabled;
        requireVerifiedEmail = requireVerifiedEmail == null || requireVerifiedEmail;
        defaultRole = blank(defaultRole) ? "USER" : defaultRole.trim();
        groupsClaim = blank(groupsClaim) ? "groups" : groupsClaim.trim();
        departmentClaim = blank(departmentClaim) ? "department" : departmentClaim.trim();
        employeeNumberClaim = blank(employeeNumberClaim) ? "employeeNumber" : employeeNumberClaim.trim();
        syncRolesOnLogin = syncRolesOnLogin == null || syncRolesOnLogin;
        groupRoleMappings = groupRoleMappings == null ? Map.of() : Map.copyOf(groupRoleMappings);
    }

    private static boolean blank(String value) {
        return value == null || value.isBlank();
    }
}
