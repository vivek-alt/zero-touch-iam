package com.vivek.ztiam.federation;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Service;

/**
 * Wraps the standard {@link OidcUserService} with just-in-time provisioning: after the IdP
 * assertion validates, the local directory account is created or updated and the resulting
 * authorities are the <em>local</em> roles, so deprovisioning in the directory wins over a still
 * valid upstream session.
 */
@Service
public class FederatedUserService implements OAuth2UserService<OidcUserRequest, OidcUser> {

    private static final Logger log = LoggerFactory.getLogger(FederatedUserService.class);

    private final OidcUserService delegate = new OidcUserService();
    private final JitProvisioningService jit;
    private final FederationProperties properties;

    public FederatedUserService(JitProvisioningService jit, FederationProperties properties) {
        this.jit = jit;
        this.properties = properties;
    }

    @Override
    public OidcUser loadUser(OidcUserRequest userRequest) throws OAuth2AuthenticationException {
        OidcUser oidcUser = delegate.loadUser(userRequest);
        String registrationId = userRequest.getClientRegistration().getRegistrationId();
        try {
            JitProvisioningService.Outcome outcome =
                    jit.provision(registrationId, claimsOf(userRequest, oidcUser));
            return new FederatedPrincipal(oidcUser, outcome.username(), outcome.authorities());
        } catch (FederatedLoginException ex) {
            log.warn("Rejected federated login via '{}': {}", registrationId, ex.getMessage());
            throw new OAuth2AuthenticationException(
                    new OAuth2Error("access_denied", ex.getMessage(), null));
        }
    }

    private FederatedClaims claimsOf(OidcUserRequest request, OidcUser user) {
        Map<String, Object> claims = new LinkedHashMap<>(user.getClaims());
        if (user.getUserInfo() != null) {
            user.getUserInfo().getClaims().forEach(claims::putIfAbsent);
        }
        var issuerClaim = user.getIdToken().getIssuer();
        String issuer = issuerClaim == null ? null : issuerClaim.toString();
        if (issuer == null) {
            var issuerUri = request.getClientRegistration().getProviderDetails().getIssuerUri();
            issuer = issuerUri == null ? null : issuerUri.toString();
        }
        if (issuer == null) {
            issuer = "registration:" + request.getClientRegistration().getRegistrationId();
        }
        return new FederatedClaims(
                issuer,
                user.getSubject(),
                text(claims.get("preferred_username")),
                text(claims.get("email")),
                booleanClaim(claims.get("email_verified")),
                text(claims.get("name")),
                text(claims.get(properties.departmentClaim())),
                text(claims.get(properties.employeeNumberClaim())),
                groups(claims.get(properties.groupsClaim())));
    }

    private static String text(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private static boolean booleanClaim(Object value) {
        if (value instanceof Boolean bool) {
            return bool;
        }
        return value != null && "true".equalsIgnoreCase(String.valueOf(value));
    }

    private static List<String> groups(Object value) {
        List<String> groups = new ArrayList<>();
        if (value instanceof Collection<?> collection) {
            collection.forEach(item -> {
                if (item != null && !String.valueOf(item).isBlank()) {
                    groups.add(String.valueOf(item).trim());
                }
            });
        } else if (value instanceof String string) {
            for (String part : string.split(",")) {
                if (!part.isBlank()) {
                    groups.add(part.trim());
                }
            }
        }
        return groups;
    }
}
