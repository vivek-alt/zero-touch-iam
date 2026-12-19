package com.vivek.ztiam.security;

import com.vivek.ztiam.authz.CasbinAuthorizationManager;
import com.vivek.ztiam.federation.FederatedUserService;
import com.vivek.ztiam.federation.FederationProperties;
import com.vivek.ztiam.mfa.MfaAuthenticationSuccessHandler;
import com.vivek.ztiam.mfa.MfaBasicAuthGuardFilter;
import com.vivek.ztiam.mfa.MfaService;
import com.vivek.ztiam.scim.ScimBearerTokenFilter;
import com.vivek.ztiam.scim.ScimConstants;
import com.vivek.ztiam.scim.ScimTokenProvider;
import java.util.HashMap;
import java.util.Map;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    private static final String[] PUBLIC_PATHS = {
            "/", "/login", "/login/mfa", "/error",
            "/oauth2/**", "/login/oauth2/**",
            "/actuator/health", "/actuator/health/**",
            "/h2-console/**",
            "/v3/api-docs/**", "/swagger-ui/**", "/swagger-ui.html"
    };

    /**
     * SCIM inbound provisioning is machine-to-machine: it accepts only the configured bearer
     * token, never an interactive session. Ordered first so {@code /scim/**} never falls through
     * to the console's authentication chain.
     */
    @Bean
    @Order(2)
    SecurityFilterChain scimFilterChain(HttpSecurity http, ScimTokenProvider tokens) throws Exception {
        http
                .securityMatcher(ScimConstants.BASE_PATH + "/**")
                .authorizeHttpRequests(auth -> auth.anyRequest().hasAuthority("SCOPE_scim"))
                .httpBasic(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .requestCache(AbstractHttpConfigurer::disable)
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .exceptionHandling(ex -> ex.authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)))
                .addFilterBefore(new ScimBearerTokenFilter(tokens), UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }

    @Bean
    @Order(3)
    SecurityFilterChain filterChain(HttpSecurity http,
                                    ObjectProvider<ClientRegistrationRepository> clientRegistrations,
                                    FederatedUserService federatedUsers,
                                    FederationProperties federation,
                                    MfaAuthenticationSuccessHandler mfaSuccessHandler,
                                    MfaService mfaService,
                                    SecurityContextRepository securityContextRepository,
                                    CasbinAuthorizationManager casbinAuthorizationManager) throws Exception {
        http
                .securityContext(context -> context.securityContextRepository(securityContextRepository))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(PUBLIC_PATHS).permitAll()
                        // Every API request is a policy question (jCasbin), not a role matcher.
                        .requestMatchers("/api/**").access(casbinAuthorizationManager)
                        .anyRequest().authenticated())
                // Password success either completes the login or parks it for the TOTP step. The
                // custom login page replaces the generated one so /login?logout, /login?error and
                // /login?mfa=locked render (the generated page only matches its exact URL).
                .formLogin(form -> form.loginPage("/login").successHandler(mfaSuccessHandler))
                .httpBasic(Customizer.withDefaults())
                // API clients authenticate with Basic / OIDC bearer tokens rather than session
                // cookies, so CSRF tokens would only break them. Browser flows keep CSRF protection.
                .csrf(csrf -> csrf.ignoringRequestMatchers("/h2-console/**", "/api/**"))
                .headers(headers -> headers.frameOptions(frame -> frame.sameOrigin()))
                // Unauthenticated API calls get 401; browsers get the login form.
                .exceptionHandling(ex -> ex
                        .defaultAuthenticationEntryPointFor(
                                new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED),
                                PathPatternRequestMatcher.pathPattern("/api/**"))
                        .defaultAuthenticationEntryPointFor(
                                new LoginUrlAuthenticationEntryPoint("/login"),
                                new MediaTypeRequestMatcher(MediaType.TEXT_HTML)))
                // The console's "Sign out" is a plain link; allowing GET /logout keeps it a link.
                .logout(logout -> logout
                        .logoutRequestMatcher(PathPatternRequestMatcher.pathPattern("/logout"))
                        .logoutSuccessHandler((request, response, authentication) ->
                                response.sendRedirect("/login?logout")))
                // Basic auth carries only the password, so it must not bypass an enrolled factor.
                .addFilterAfter(new MfaBasicAuthGuardFilter(mfaService), BasicAuthenticationFilter.class);

        // Federated login is only wired when an IdP registration exists and federation is enabled,
        // so a plain single-container demo does not depend on an external IdP.
        if (federation.enabled() && clientRegistrations.getIfAvailable() != null) {
            http.oauth2Login(oauth2 -> oauth2.userInfoEndpoint(
                    endpoint -> endpoint.oidcUserService(federatedUsers)));
        }
        return http.build();
    }

    /**
     * Delegating encoder with Argon2id as the default and BCrypt as a fallback,
     * so hashes are prefixed ({argon2}..., {bcrypt}...) and algorithms can be
     * migrated later without resetting credentials.
     */
    @Bean
    PasswordEncoder passwordEncoder() {
        Map<String, PasswordEncoder> encoders = new HashMap<>();
        encoders.put("argon2", new Argon2PasswordEncoder(16, 32, 1, 65536, 4));
        encoders.put("bcrypt", new BCryptPasswordEncoder());
        return new DelegatingPasswordEncoder("argon2", encoders);
    }
}
