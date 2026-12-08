package com.vivek.ztiam.federation;

import java.util.Collection;
import java.util.Map;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;

/**
 * The authenticated federated principal, named after the <em>directory</em> account rather than the
 * IdP subject. Downstream code ({@code /api/me}, audit, policy) therefore always sees the local
 * username, and the local authority set decides what the session can do.
 */
final class FederatedPrincipal implements OidcUser {

    private final OidcUser delegate;
    private final String username;
    private final Collection<? extends GrantedAuthority> authorities;

    FederatedPrincipal(OidcUser delegate, String username,
                       Collection<? extends GrantedAuthority> authorities) {
        this.delegate = delegate;
        this.username = username;
        this.authorities = authorities;
    }

    @Override
    public Map<String, Object> getClaims() {
        return delegate.getClaims();
    }

    @Override
    public OidcIdToken getIdToken() {
        return delegate.getIdToken();
    }

    @Override
    public OidcUserInfo getUserInfo() {
        return delegate.getUserInfo();
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return authorities;
    }

    @Override
    public Map<String, Object> getAttributes() {
        return delegate.getAttributes();
    }

    @Override
    public String getName() {
        return username;
    }
}
