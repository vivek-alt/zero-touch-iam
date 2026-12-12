package com.vivek.ztiam.authz;

import java.util.LinkedHashSet;
import java.util.Set;
import java.util.function.Supplier;
import org.casbin.jcasbin.main.Enforcer;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

/**
 * Authorizes API requests with the Casbin policy instead of hard-coded role matchers.
 *
 * <p>The request subject is every directory role the principal holds plus the implicit
 * {@code AUTHENTICATED} subject, checked against the request path and method. Deny is the default:
 * a new endpoint is unreachable until a policy grants it.</p>
 */
public final class CasbinAuthorizationManager implements AuthorizationManager<RequestAuthorizationContext> {

    static final String AUTHENTICATED = "AUTHENTICATED";
    private static final String ROLE_PREFIX = "ROLE_";

    private final Enforcer enforcer;

    public CasbinAuthorizationManager(Enforcer enforcer) {
        this.enforcer = enforcer;
    }

    @Override
    public AuthorizationDecision authorize(Supplier<? extends Authentication> authenticationSupplier,
                                          RequestAuthorizationContext context) {
        Authentication authentication = authenticationSupplier.get();
        if (authentication == null
                || !authentication.isAuthenticated()
                || authentication instanceof AnonymousAuthenticationToken) {
            return new AuthorizationDecision(false);
        }
        String path = context.getRequest().getRequestURI();
        String method = context.getRequest().getMethod();
        for (String subject : subjects(authentication)) {
            if (enforcer.enforce(subject, path, method)) {
                return new AuthorizationDecision(true);
            }
        }
        return new AuthorizationDecision(false);
    }

    private static Set<String> subjects(Authentication authentication) {
        Set<String> subjects = new LinkedHashSet<>();
        for (GrantedAuthority authority : authentication.getAuthorities()) {
            String value = authority.getAuthority();
            if (value.startsWith(ROLE_PREFIX)) {
                subjects.add(value.substring(ROLE_PREFIX.length()));
            }
        }
        subjects.add(AUTHENTICATED);
        return subjects;
    }
}
