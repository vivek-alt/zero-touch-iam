package com.vivek.ztiam.oidc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasItem;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.vivek.ztiam.directory.CreateUserRequest;
import com.vivek.ztiam.directory.DirectoryService;
import com.vivek.ztiam.mfa.MfaService;
import com.vivek.ztiam.mfa.Totp;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.util.MultiValueMap;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * The OIDC provider side end to end: discovery, JWKS and a real authorization-code + PKCE exchange
 * against the directory, including the TOTP gate and the claims a relying party receives.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class OidcProviderTest {

    private static final String PASSWORD = "Str0ngPassword123!";
    private static final String CLIENT_ID = "ztiam-console";
    private static final String REDIRECT_URI = "http://localhost/authorized";

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:ztiam-oidc;DB_CLOSE_DELAY=-1");
        registry.add("spring.security.oauth2.authorizationserver.issuer", () -> "http://localhost");
        registry.add("spring.security.oauth2.authorizationserver.client.ztiam-console.registration.redirect-uris",
                () -> REDIRECT_URI);
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private DirectoryService directory;

    @Autowired
    private MfaService mfa;

    // ------------------------------------------------------------------ tests

    @Test
    void discoveryAdvertisesTheEndpointsAndPkce() throws Exception {
        mockMvc.perform(get("/.well-known/openid-configuration"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.issuer").value("http://localhost"))
                .andExpect(jsonPath("$.authorization_endpoint").value("http://localhost/oauth2/authorize"))
                .andExpect(jsonPath("$.token_endpoint").value("http://localhost/oauth2/token"))
                .andExpect(jsonPath("$.jwks_uri").value("http://localhost/oauth2/jwks"))
                .andExpect(jsonPath("$.userinfo_endpoint").value("http://localhost/userinfo"))
                .andExpect(jsonPath("$.response_types_supported", hasItem("code")))
                .andExpect(jsonPath("$.code_challenge_methods_supported", hasItem("S256")));
    }

    @Test
    void jwksPublishesTheSigningKey() throws Exception {
        mockMvc.perform(get("/oauth2/jwks"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keys[0].kty").value("RSA"))
                .andExpect(jsonPath("$.keys[0].kid").isNotEmpty());
    }

    @Test
    void authorizationCodeFlowIssuesATokenWithDirectoryRoles() throws Exception {
        createUser("oidc.user", "oidc.user@example.com");
        MockHttpSession session = passwordLogin("oidc.user");

        String verifier = pkceVerifier();
        MvcResult authorize = mockMvc.perform(get("/oauth2/authorize")
                        .session(session)
                        .queryParam("response_type", "code")
                        .queryParam("client_id", CLIENT_ID)
                        .queryParam("redirect_uri", REDIRECT_URI)
                        .queryParam("scope", "openid profile email")
                        .queryParam("state", "state-123")
                        .queryParam("code_challenge", pkceChallenge(verifier))
                        .queryParam("code_challenge_method", "S256"))
                .andExpect(status().is3xxRedirection())
                .andReturn();

        MultiValueMap<String, String> params = queryOf(authorize.getResponse().getRedirectedUrl());
        String code = params.getFirst("code");
        assertThat(code).as("authorization code").isNotBlank();
        assertThat(params.getFirst("state")).isEqualTo("state-123");

        String form = formBody(Map.of(
                "grant_type", "authorization_code",
                "code", code,
                "redirect_uri", REDIRECT_URI,
                "client_id", CLIENT_ID,
                "code_verifier", verifier));
        MvcResult token = mockMvc.perform(post("/oauth2/token")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .content(form))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token_type").value("Bearer"))
                .andExpect(jsonPath("$.access_token").isNotEmpty())
                .andExpect(jsonPath("$.id_token").isNotEmpty())
                .andReturn();

        String body = token.getResponse().getContentAsString();
        String idToken = JsonPath.read(body, "$.id_token");
        String accessToken = JsonPath.read(body, "$.access_token");

        JWTClaimsSet claims = verifiedClaims(idToken);
        assertThat(claims.getIssuer()).isEqualTo("http://localhost");
        assertThat(claims.getSubject()).isEqualTo("oidc.user");
        assertThat(claims.getAudience()).contains(CLIENT_ID);
        assertThat(claims.getStringClaim("preferred_username")).isEqualTo("oidc.user");
        assertThat(claims.getStringListClaim("roles")).contains("USER");

        mockMvc.perform(get("/userinfo").header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sub").value("oidc.user"))
                .andExpect(jsonPath("$.roles", hasItem("USER")));
    }

    @Test
    void authorizeWithoutASessionSendsTheBrowserToLogin() throws Exception {
        mockMvc.perform(get("/oauth2/authorize")
                        .queryParam("response_type", "code")
                        .queryParam("client_id", CLIENT_ID)
                        .queryParam("redirect_uri", REDIRECT_URI)
                        .queryParam("scope", "openid")
                        .queryParam("state", "state-abc")
                        .queryParam("code_challenge", pkceChallenge(pkceVerifier()))
                        .queryParam("code_challenge_method", "S256"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login"));
    }

    @Test
    void secondFactorIsRequiredBeforeAnAuthorizationCodeIsIssued() throws Exception {
        createUser("oidc.mfa", "oidc.mfa@example.com");
        String secret = mfa.beginEnrolment("oidc.mfa").secret();
        mfa.confirm("oidc.mfa", Totp.code(secret, Totp.step(Instant.now(), 30), 6));

        // Unauthenticated: the authorize request is parked and the browser goes to the login page.
        MvcResult authorize = mockMvc.perform(get("/oauth2/authorize")
                        .queryParam("response_type", "code")
                        .queryParam("client_id", CLIENT_ID)
                        .queryParam("redirect_uri", REDIRECT_URI)
                        .queryParam("scope", "openid")
                        .queryParam("state", "state-mfa")
                        .queryParam("code_challenge", pkceChallenge(pkceVerifier()))
                        .queryParam("code_challenge_method", "S256"))
                .andExpect(status().is3xxRedirection())
                .andReturn();

        MockHttpSession authorizeSession = (MockHttpSession) authorize.getRequest().getSession(false);
        assertThat(authorizeSession).as("session holding the saved authorize request").isNotNull();
        MvcResult login = mockMvc.perform(post("/login")
                        .session(authorizeSession)
                        .param("username", "oidc.mfa")
                        .param("password", PASSWORD)
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login/mfa"))
                .andReturn();
        MockHttpSession session = (MockHttpSession) login.getRequest().getSession(false);

        String nextStep = Totp.code(secret, Totp.step(Instant.now(), 30) + 1, 6);
        MvcResult verified = mockMvc.perform(post("/login/mfa")
                        .param("code", nextStep)
                        .session(session)
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andReturn();

        // The password + TOTP login returns to the parked authorize request, not to "/".
        assertThat(verified.getResponse().getRedirectedUrl())
                .as("saved authorize request restored after MFA")
                .startsWith("http://localhost/oauth2/authorize");
        assertThat(authorize.getResponse().getRedirectedUrl()).contains("/login");
    }

    // ---------------------------------------------------------------- helpers

    private void createUser(String username, String email) {
        directory.createUser(new CreateUserRequest(username, email, "OIDC User", null, null, PASSWORD, null));
    }

    private MockHttpSession passwordLogin(String username) throws Exception {
        MvcResult result = mockMvc.perform(formLogin().user(username).password(PASSWORD))
                .andExpect(status().is3xxRedirection())
                .andReturn();
        return (MockHttpSession) result.getRequest().getSession(false);
    }

    /** Verifies the ID token against the published JWKS and returns its claims. */
    private JWTClaimsSet verifiedClaims(String idToken) throws Exception {
        String jwks = mockMvc.perform(get("/oauth2/jwks"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        RSAKey key = JWKSet.parse(jwks).getKeys().stream()
                .filter(jwk -> "RSA".equals(jwk.getKeyType().getValue()))
                .map(jwk -> {
                    try {
                        return jwk.toRSAKey();
                    } catch (Exception ex) {
                        throw new IllegalStateException(ex);
                    }
                })
                .findFirst()
                .orElseThrow();

        SignedJWT jwt = SignedJWT.parse(idToken);
        assertThat(jwt.verify(new RSASSAVerifier(key))).as("ID token signature").isTrue();
        return jwt.getJWTClaimsSet();
    }

    private static String pkceVerifier() {
        byte[] bytes = new byte[32];
        new java.security.SecureRandom().nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String pkceChallenge(String verifier) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    private static String formBody(Map<String, String> params) {
        return params.entrySet().stream()
                .map(entry -> java.net.URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8)
                        + "=" + java.net.URLEncoder.encode(entry.getValue(), StandardCharsets.UTF_8))
                .collect(java.util.stream.Collectors.joining("&"));
    }

    private static MultiValueMap<String, String> queryOf(String location) {
        MultiValueMap<String, String> raw =
                UriComponentsBuilder.fromUriString(location).build().getQueryParams();
        MultiValueMap<String, String> decoded = new org.springframework.util.LinkedMultiValueMap<>();
        raw.forEach((key, values) -> values.forEach(value ->
                decoded.add(key, URLDecoder.decode(value, StandardCharsets.UTF_8))));
        return decoded;
    }
}
