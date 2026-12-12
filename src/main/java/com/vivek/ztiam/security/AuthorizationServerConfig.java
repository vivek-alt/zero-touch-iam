package com.vivek.ztiam.security;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;

/**
 * Serves OIDC/OAuth2 to downstream applications: discovery, authorization, token, JWKS and userinfo.
 *
 * <p>Clients are seeded from {@code spring.security.oauth2.authorizationserver.client.*} (the default
 * is the console client, a public client that requires PKCE). Login reuses the same form + TOTP flow,
 * so an app that redirects here gets MFA for free.</p>
 */
@Configuration
public class AuthorizationServerConfig {

    /**
     * The authorization-server endpoints need their own chain: an unauthenticated browser is sent to
     * the login page, while the machine endpoints authenticate the client themselves.
     */
    @Bean
    @Order(1)
    SecurityFilterChain authorizationServerSecurityFilterChain(HttpSecurity http) throws Exception {
        OAuth2AuthorizationServerConfigurer authorizationServer = new OAuth2AuthorizationServerConfigurer();
        http
                .securityMatcher(authorizationServer.getEndpointsMatcher())
                .with(authorizationServer, server -> server.oidc(oidc -> oidc
                        .userInfoEndpoint(endpoint -> endpoint.userInfoMapper(context -> {
                            // The default mapper drops custom claims; surface the same identity the
                            // ID token carries so relying parties can read roles without parsing it.
                            Map<String, Object> tokenClaims =
                                    context.getAuthorization().getAccessToken().getClaims();
                            Map<String, Object> claims = new LinkedHashMap<>();
                            claims.put("sub", tokenClaims.get("sub"));
                            for (String claim : List.of("preferred_username", "roles")) {
                                if (tokenClaims.containsKey(claim)) {
                                    claims.put(claim, tokenClaims.get(claim));
                                }
                            }
                            return new OidcUserInfo(claims);
                        }))))
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                // Token/revoke/introspect are POSTs from the client, not browser form posts.
                .csrf(csrf -> csrf.ignoringRequestMatchers(authorizationServer.getEndpointsMatcher()))
                .exceptionHandling(ex -> ex.defaultAuthenticationEntryPointFor(
                        new LoginUrlAuthenticationEntryPoint("/login"),
                        new MediaTypeRequestMatcher(MediaType.TEXT_HTML)));
        return http.build();
    }

    /**
     * Adds the directory roles and the username to tokens so relying parties can authorise on them
     * without a second lookup.
     */
    @Bean
    OAuth2TokenCustomizer<JwtEncodingContext> tokenCustomizer() {
        return context -> {
            Authentication principal = context.getPrincipal();
            if (principal == null) {
                return;
            }
            List<String> roles = principal.getAuthorities().stream()
                    .map(GrantedAuthority::getAuthority)
                    .filter(authority -> authority.startsWith("ROLE_"))
                    .map(authority -> authority.substring("ROLE_".length()))
                    .sorted()
                    .toList();
            context.getClaims().claim("roles", roles);
            context.getClaims().claim("preferred_username", principal.getName());
        };
    }
}
