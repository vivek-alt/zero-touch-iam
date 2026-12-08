package com.vivek.ztiam.federation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import com.vivek.ztiam.directory.CreateUserRequest;
import com.vivek.ztiam.directory.DirectoryService;
import com.vivek.ztiam.directory.UserView;
import com.vivek.ztiam.user.UserRepository;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.util.MultiValueMap;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * End-to-end OIDC federation: drives the authorization-code flow against an in-process mock IdP and
 * asserts that JIT provisioning creates, links, reconciles and refuses accounts correctly.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class FederationJitTest {

    private static final String CLIENT_ID = "ztiam-console";
    private static final String ADMIN_PASSWORD = "admin123";
    private static final MockOidcProvider IDP = new MockOidcProvider(CLIENT_ID);

    @DynamicPropertySource
    static void oidcProperties(DynamicPropertyRegistry registry) {
        // Its own in-memory database: this context also runs the SCIM tests' context in the same JVM.
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:ztiam-federation;DB_CLOSE_DELAY=-1");
        registry.add("spring.security.oauth2.client.registration.mock.provider", () -> "mock");
        registry.add("spring.security.oauth2.client.registration.mock.client-id", () -> CLIENT_ID);
        registry.add("spring.security.oauth2.client.registration.mock.client-secret", () -> "mock-secret");
        registry.add("spring.security.oauth2.client.registration.mock.authorization-grant-type",
                () -> "authorization_code");
        registry.add("spring.security.oauth2.client.registration.mock.redirect-uri",
                () -> "{baseUrl}/login/oauth2/code/{registrationId}");
        registry.add("spring.security.oauth2.client.registration.mock.scope",
                () -> "openid,email,profile");
        registry.add("spring.security.oauth2.client.registration.mock.client-name", () -> "Mock IdP");
        registry.add("spring.security.oauth2.client.provider.mock.authorization-uri",
                () -> IDP.issuer() + "/authorize");
        registry.add("spring.security.oauth2.client.provider.mock.token-uri",
                () -> IDP.issuer() + "/token");
        registry.add("spring.security.oauth2.client.provider.mock.jwk-set-uri",
                () -> IDP.issuer() + "/jwks");
        registry.add("spring.security.oauth2.client.provider.mock.user-info-uri",
                () -> IDP.issuer() + "/userinfo");
        registry.add("spring.security.oauth2.client.provider.mock.user-name-attribute", () -> "sub");
        registry.add("zt-iam.federation.group-role-mappings.contractor-platform", () -> "PLATFORM");
    }

    @AfterAll
    static void stopProvider() {
        IDP.close();
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository users;

    @Autowired
    private DirectoryService directory;

    @Autowired
    private FederatedIdentityRepository links;

    // ------------------------------------------------------------------ tests

    @Test
    void loginPageAdvertisesTheConfiguredIdentityProvider() throws Exception {
        mockMvc.perform(get("/login"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("/oauth2/authorization/mock")))
                .andExpect(content().string(containsString("Mock IdP")));
    }

    @Test
    void firstLoginProvisionsAccountFromClaims() throws Exception {
        LoginResult login = login(claims("sub-ada", "ada@example.com", "ada.lovelace",
                "Engineering", List.of("contractor-platform"), true));
        assertThat(login.redirectUrl()).doesNotContain("error");

        UserView user = directory.getUser(
                users.findByEmailIgnoreCase("ada@example.com").orElseThrow().getId());
        assertThat(user.username()).isEqualTo("ada.lovelace");
        assertThat(user.department()).isEqualTo("Engineering");
        assertThat(user.enabled()).isTrue();
        assertThat(user.roles()).extracting(UserView.RoleView::name)
                .containsExactly("ENGINEERING", "PLATFORM", "USER");
        assertThat(links.findByIssuerAndSubject(IDP.issuer(), "sub-ada")).isPresent();

        mockMvc.perform(get("/api/me").session(login.session()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("ada.lovelace"))
                .andExpect(jsonPath("$.authorities", hasItem("ROLE_ENGINEERING")));

        mockMvc.perform(get("/api/audit").param("action", "SSO_JIT_PROVISION")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[*].targetId", hasItem("ada.lovelace")))
                .andExpect(jsonPath("$.content[?(@.targetId == 'ada.lovelace')].actor",
                        hasItem("sso:mock")));
    }

    @Test
    void laterLoginReconcilesDepartmentAndManagedRoles() throws Exception {
        LoginResult first = login(claims("sub-mover", "mover@example.com", "mover.person",
                "Engineering", List.of("contractor-platform"), true));
        assertThat(first.redirectUrl()).doesNotContain("error");

        LoginResult second = login(claims("sub-mover", "mover@example.com", "mover.person",
                "Finance", List.of(), true));
        assertThat(second.redirectUrl()).doesNotContain("error");

        UserView user = directory.getUser(
                users.findByEmailIgnoreCase("mover@example.com").orElseThrow().getId());
        assertThat(user.department()).isEqualTo("Finance");
        assertThat(user.roles()).extracting(UserView.RoleView::name)
                .containsExactly("FINANCE", "USER");

        mockMvc.perform(get("/api/me").session(second.session()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authorities", hasItem("ROLE_FINANCE")))
                .andExpect(jsonPath("$.authorities", not(hasItem("ROLE_ENGINEERING"))));
    }

    @Test
    void manuallyGrantedRolesSurviveRoleSync() throws Exception {
        login(claims("sub-manual", "manual@example.com", "manual.person",
                "Engineering", List.of(), true));
        UserView provisioned = directory.getUser(
                users.findByEmailIgnoreCase("manual@example.com").orElseThrow().getId());

        // An administrator grants ADMIN by hand.
        directory.setUserRoles(provisioned.id(),
                new com.vivek.ztiam.directory.SetRolesRequest(List.of("ADMIN", "ENGINEERING", "USER")));

        login(claims("sub-manual", "manual@example.com", "manual.person",
                "Finance", List.of(), true));

        UserView after = directory.getUser(provisioned.id());
        assertThat(after.roles()).extracting(UserView.RoleView::name)
                .contains("ADMIN", "FINANCE", "USER")
                .doesNotContain("ENGINEERING");
    }

    @Test
    void disabledAccountCannotLogInEvenWhenTheIdpAuthenticates() throws Exception {
        login(claims("sub-leaver", "leaver@example.com", "leaver.person", "Finance", List.of(), true));
        UserView user = directory.getUser(
                users.findByEmailIgnoreCase("leaver@example.com").orElseThrow().getId());
        directory.updateUser(user.id(),
                new com.vivek.ztiam.directory.UpdateUserRequest(null, null, null, null, false, null));

        LoginResult attempt = login(claims("sub-leaver", "leaver@example.com", "leaver.person",
                "Finance", List.of(), true));
        assertThat(attempt.redirectUrl()).contains("error");
        mockMvc.perform(get("/api/me").session(attempt.session()))
                .andExpect(status().isUnauthorized());

        assertThat(directory.getUser(user.id()).enabled()).isFalse();
    }

    @Test
    void unverifiedEmailIsRefusedAndNothingIsCreated() throws Exception {
        LoginResult attempt = login(claims("sub-sneaky", "sneaky@example.com", "sneaky.person",
                "Finance", List.of(), false));
        assertThat(attempt.redirectUrl()).contains("error");
        assertThat(users.findByEmailIgnoreCase("sneaky@example.com")).isEmpty();
    }

    @Test
    void existingAccountIsLinkedByVerifiedEmailNotDuplicated() throws Exception {
        UserView existing = directory.createUser(new CreateUserRequest(
                "linked.user", "linked@example.com", "Linked User", null, null,
                "Str0ngPassword123!", null));

        LoginResult login = login(claims("sub-linked", "linked@example.com", "ignored.username",
                "Engineering", List.of(), true));
        assertThat(login.redirectUrl()).doesNotContain("error");

        assertThat(users.findByEmailIgnoreCase("linked@example.com")).hasValueSatisfying(
                found -> assertThat(found.getId()).isEqualTo(existing.id()));
        assertThat(links.findByUserId(existing.id())).isPresent();

        mockMvc.perform(get("/api/me").session(login.session()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("linked.user"));

        mockMvc.perform(get("/api/audit").param("action", "SSO_LINK")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[*].targetId", hasItem("linked.user")));
    }

    // ---------------------------------------------------------------- helpers

    private record LoginResult(MockHttpSession session, String redirectUrl) {
    }

    private LoginResult login(Map<String, Object> claims) throws Exception {
        MvcResult authorize = mockMvc.perform(get("/oauth2/authorization/mock"))
                .andExpect(status().is3xxRedirection())
                .andReturn();
        String location = authorize.getResponse().getRedirectedUrl();
        assertThat(location).as("authorization redirect").contains("/authorize");

        MultiValueMap<String, String> params =
                UriComponentsBuilder.fromUriString(location).build().getQueryParams();
        String state = URLDecoder.decode(params.getFirst("state"), StandardCharsets.UTF_8);
        String nonce = URLDecoder.decode(params.getFirst("nonce"), StandardCharsets.UTF_8);
        IDP.prepare(claims, nonce);

        MockHttpSession session = (MockHttpSession) authorize.getRequest().getSession(false);
        assertThat(session).as("OAuth2 authorization request session").isNotNull();

        MvcResult callback = mockMvc.perform(get("/login/oauth2/code/mock")
                        .param("code", "mock-code")
                        .param("state", state)
                        .session(session))
                .andReturn();
        return new LoginResult(session, callback.getResponse().getRedirectedUrl());
    }

    private static Map<String, Object> claims(String subject, String email, String preferredUsername,
                                              String department, List<String> groups, boolean verified) {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("sub", subject);
        claims.put("email", email);
        claims.put("email_verified", verified);
        claims.put("name", "Test Person");
        if (preferredUsername != null) {
            claims.put("preferred_username", preferredUsername);
        }
        if (department != null) {
            claims.put("department", department);
        }
        if (groups != null && !groups.isEmpty()) {
            claims.put("groups", groups);
        }
        return claims;
    }
}
