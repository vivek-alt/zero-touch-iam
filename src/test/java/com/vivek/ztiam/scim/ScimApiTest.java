package com.vivek.ztiam.scim;

import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.startsWith;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * SCIM 2.0 inbound provisioning: discovery, CRUD, filtering, PATCH, ETag concurrency, groups and
 * bearer-only authentication.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ScimApiTest {

    private static final String BEARER = "Bearer test-scim-token";
    private static final MediaType SCIM = MediaType.valueOf(ScimConstants.MEDIA_TYPE);
    private static final String ADMIN_PASSWORD = "admin123";

    @Autowired
    private MockMvc mockMvc;

    // ------------------------------------------------------------- discovery

    @Test
    void discoveryEndpointsAdvertisePatchFilteringAndEtag() throws Exception {
        mockMvc.perform(withBearer(get("/scim/v2/ServiceProviderConfig")))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(SCIM))
                .andExpect(jsonPath("$.patch.supported").value(true))
                .andExpect(jsonPath("$.filter.supported").value(true))
                .andExpect(jsonPath("$.etag.supported").value(true))
                .andExpect(jsonPath("$.authenticationSchemes[0].type").value("oauthbearertoken"));

        mockMvc.perform(withBearer(get("/scim/v2/Schemas")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalResults").value(3))
                .andExpect(jsonPath("$.Resources[*].id", hasItem(ScimConstants.USER_SCHEMA)))
                .andExpect(jsonPath("$.Resources[*].id", hasItem(ScimConstants.ENTERPRISE_USER_SCHEMA)));

        mockMvc.perform(withBearer(get("/scim/v2/Schemas/{id}", ScimConstants.USER_SCHEMA)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("User"))
                .andExpect(jsonPath("$.attributes[*].name", hasItem("userName")));

        mockMvc.perform(withBearer(get("/scim/v2/ResourceTypes")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.Resources[*].name", containsInAnyOrder("User", "Group")));
    }

    // ------------------------------------------------------------------ users

    @Test
    void createUserProvisionsDirectoryAccountAndAuditsIt() throws Exception {
        MvcResult result = mockMvc.perform(withBearer(post("/scim/v2/Users"))
                        .contentType(SCIM)
                        .content(userPayload("scim.alice", "alice.scim@example.com", "Alice Adams",
                                "SCIM-1001", "Engineering", "Str0ngPassword123!")))
                .andExpect(status().isCreated())
                .andExpect(content().contentTypeCompatibleWith(SCIM))
                .andExpect(header().string(HttpHeaders.LOCATION, matchesPattern(".*/scim/v2/Users/.+")))
                .andExpect(header().string(HttpHeaders.ETAG, notNullValue()))
                .andExpect(jsonPath("$.userName").value("scim.alice"))
                .andExpect(jsonPath("$.displayName").value("Alice Adams"))
                .andExpect(jsonPath("$.active").value(true))
                .andExpect(jsonPath("$.externalId").value("SCIM-1001"))
                .andExpect(jsonPath("$.emails[0].value").value("alice.scim@example.com"))
                .andExpect(jsonPath("$.roles[*].value", hasItem("USER")))
                .andExpect(jsonPath("$['" + ScimConstants.ENTERPRISE_USER_SCHEMA + "'].department")
                        .value("Engineering"))
                .andReturn();

        String id = JsonPath.read(result.getResponse().getContentAsString(), "$.id");

        mockMvc.perform(get("/scim/v2/Users/{id}", id).header(HttpHeaders.AUTHORIZATION, BEARER))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(id))
                .andExpect(jsonPath("$.meta.location", startsWith("http")));

        // The write is attributed to the SCIM client, not to an interactive admin.
        mockMvc.perform(get("/api/audit").param("action", "USER_CREATE")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[*].targetId", hasItem("scim.alice")))
                .andExpect(jsonPath("$.content[?(@.targetId == 'scim.alice')].actor", hasItem("scim")));
    }

    @Test
    void listSupportsScimFilterPaginationAndCount() throws Exception {
        createUser("scim.filter.one", "one@example.com");
        createUser("scim.filter.two", "two@example.com");
        createUser("scim.filter.three", "three@example.com");

        mockMvc.perform(withBearer(get("/scim/v2/Users")).param("filter",
                        "userName sw \"scim.filter.\" and active eq true"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.schemas[0]").value(ScimConstants.LIST_RESPONSE))
                .andExpect(jsonPath("$.totalResults").value(3))
                .andExpect(jsonPath("$.itemsPerPage").value(3));

        mockMvc.perform(withBearer(get("/scim/v2/Users")).param("filter",
                        "emails.value eq \"two@example.com\""))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalResults").value(1))
                .andExpect(jsonPath("$.Resources[0].userName").value("scim.filter.two"));

        mockMvc.perform(withBearer(get("/scim/v2/Users"))
                        .param("filter", "userName sw \"scim.filter.\"")
                        .param("startIndex", "2")
                        .param("count", "1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.startIndex").value(2))
                .andExpect(jsonPath("$.itemsPerPage").value(1))
                .andExpect(jsonPath("$.Resources[0].userName").value("scim.filter.three"));
    }

    @Test
    void unsupportedFilterIsRejectedWithInvalidFilter() throws Exception {
        mockMvc.perform(withBearer(get("/scim/v2/Users")).param("filter", "userName ?? \"x\""))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.schemas[0]").value(ScimConstants.ERROR))
                .andExpect(jsonPath("$.scimType").value("invalidFilter"))
                .andExpect(jsonPath("$.status").value("400"));
    }

    @Test
    void patchActiveFalseRevokesAuthenticationImmediately() throws Exception {
        String id = createUserWithPassword("scim.leaver", "leaver@example.com", "Str0ngPassword123!");

        mockMvc.perform(get("/api/me").with(httpBasic("scim.leaver", "Str0ngPassword123!")))
                .andExpect(status().isOk());

        mockMvc.perform(withBearer(patch("/scim/v2/Users/{id}", id))
                        .contentType(SCIM)
                        .content("""
                                {"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                                 "Operations":[{"op":"replace","path":"active","value":false}]}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(false));

        mockMvc.perform(get("/api/me").with(httpBasic("scim.leaver", "Str0ngPassword123!")))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/audit").param("action", "USER_DISABLE")
                        .with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[*].targetId", hasItem("scim.leaver")));
    }

    @Test
    void putReplacesAttributesAndHonorsIfMatch() throws Exception {
        String id = createUser("scim.mover", "mover@example.com");
        String etag = etagOf(id);

        mockMvc.perform(withBearer(put("/scim/v2/Users/{id}", id))
                        .header(HttpHeaders.IF_MATCH, etag)
                        .contentType(SCIM)
                        .content("""
                                {"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],
                                 "userName":"scim.mover",
                                 "displayName":"Moved Person",
                                 "emails":[{"value":"moved@example.com","primary":true}],
                                 "active":true}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.displayName").value("Moved Person"))
                .andExpect(jsonPath("$.emails[0].value").value("moved@example.com"));

        mockMvc.perform(withBearer(put("/scim/v2/Users/{id}", id))
                        .header(HttpHeaders.IF_MATCH, etag)
                        .contentType(SCIM)
                        .content("""
                                {"userName":"scim.mover","displayName":"Stale Write"}
                                """))
                .andExpect(status().isPreconditionFailed())
                .andExpect(jsonPath("$.schemas[0]").value(ScimConstants.ERROR))
                .andExpect(jsonPath("$.status").value("412"));
    }

    @Test
    void patchWithoutPathUsesTheValueObject() throws Exception {
        String id = createUser("scim.patcher", "patcher@example.com");

        mockMvc.perform(withBearer(patch("/scim/v2/Users/{id}", id))
                        .contentType(SCIM)
                        .content("""
                                {"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                                 "Operations":[{"op":"replace","value":{
                                     "displayName":"Patched Person",
                                     "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{
                                         "department":"Finance"}}}]}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.displayName").value("Patched Person"))
                .andExpect(jsonPath("$['" + ScimConstants.ENTERPRISE_USER_SCHEMA + "'].department")
                        .value("Finance"));
    }

    @Test
    void filterSupportsTheEnterpriseExtensionPath() throws Exception {
        mockMvc.perform(withBearer(post("/scim/v2/Users"))
                        .contentType(SCIM)
                        .content(userPayload("scim.extfilter", "extfilter@example.com", "Ext Filter",
                                "SCIM-9001", "Platform", null)))
                .andExpect(status().isCreated());

        mockMvc.perform(withBearer(get("/scim/v2/Users")).param("filter",
                        ScimConstants.ENTERPRISE_USER_SCHEMA + ":department eq \"Platform\""))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalResults").value(1))
                .andExpect(jsonPath("$.Resources[0].userName").value("scim.extfilter"));
    }

    @Test
    void duplicateUserNameIsAUniquenessConflict() throws Exception {
        createUser("scim.dupe", "dupe1@example.com");

        mockMvc.perform(withBearer(post("/scim/v2/Users"))
                        .contentType(SCIM)
                        .content(userPayload("scim.dupe", "dupe2@example.com", "Dupe", null, null, null)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.schemas[0]").value(ScimConstants.ERROR))
                .andExpect(jsonPath("$.scimType").value("uniqueness"));
    }

    @Test
    void deleteRemovesTheAccount() throws Exception {
        String id = createUser("scim.deleted", "deleted@example.com");

        mockMvc.perform(withBearer(delete("/scim/v2/Users/{id}", id)))
                .andExpect(status().isNoContent());

        mockMvc.perform(withBearer(get("/scim/v2/Users/{id}", id)))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.schemas[0]").value(ScimConstants.ERROR));
    }

    // ----------------------------------------------------------------- groups

    @Test
    void groupsSupportMembershipThroughPatch() throws Exception {
        String first = createUser("scim.group.one", "group.one@example.com");
        String second = createUser("scim.group.two", "group.two@example.com");

        MvcResult created = mockMvc.perform(withBearer(post("/scim/v2/Groups"))
                        .contentType(SCIM)
                        .content("""
                                {"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],
                                 "displayName":"scim-engineering"}
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.displayName").value("scim-engineering"))
                .andReturn();
        String groupId = JsonPath.read(created.getResponse().getContentAsString(), "$.id");

        mockMvc.perform(withBearer(patch("/scim/v2/Groups/{id}", groupId))
                        .contentType(SCIM)
                        .content("""
                                {"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                                 "Operations":[{"op":"add","path":"members","value":[
                                     {"value":"%s"},{"value":"%s"}]}]}
                                """.formatted(first, second)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.members.length()").value(2));

        mockMvc.perform(withBearer(get("/scim/v2/Groups")).param("filter",
                        "displayName eq \"scim-engineering\""))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalResults").value(1));

        mockMvc.perform(withBearer(patch("/scim/v2/Groups/{id}", groupId))
                        .contentType(SCIM)
                        .content("""
                                {"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                                 "Operations":[{"op":"remove","path":"members[value eq \\"%s\\"]"}]}
                                """.formatted(first)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.members.length()").value(1))
                .andExpect(jsonPath("$.members[0].value").value(second));
    }

    @Test
    void multipleGroupOperationsInOneRequestApplySequentially() throws Exception {
        String first = createUser("scim.seq.one", "seq.one@example.com");
        String second = createUser("scim.seq.two", "seq.two@example.com");
        String third = createUser("scim.seq.three", "seq.three@example.com");

        MvcResult created = mockMvc.perform(withBearer(post("/scim/v2/Groups"))
                        .contentType(SCIM)
                        .content("""
                                {"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],
                                 "displayName":"scim-sequential",
                                 "members":[{"value":"%s"},{"value":"%s"}]}
                                """.formatted(first, second)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.members.length()").value(2))
                .andReturn();
        String groupId = JsonPath.read(created.getResponse().getContentAsString(), "$.id");

        // "replace" drops the second member; the following "add" must not resurrect it.
        mockMvc.perform(withBearer(patch("/scim/v2/Groups/{id}", groupId))
                        .contentType(SCIM)
                        .content("""
                                {"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                                 "Operations":[
                                   {"op":"replace","path":"members","value":[{"value":"%s"}]},
                                   {"op":"add","path":"members","value":[{"value":"%s"}]}]}
                                """.formatted(first, third)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.members.length()").value(2))
                .andExpect(jsonPath("$.members[*].value", containsInAnyOrder(first, third)));
    }

    // ------------------------------------------------------------------- auth

    @Test
    void scimRejectsAnonymousAndConsoleCredentials() throws Exception {
        mockMvc.perform(get("/scim/v2/Users"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/scim/v2/Users").header(HttpHeaders.AUTHORIZATION, "Bearer wrong-token"))
                .andExpect(status().isUnauthorized());

        // A valid admin password must not open the machine-to-machine endpoint.
        mockMvc.perform(get("/scim/v2/Users").with(httpBasic("admin", ADMIN_PASSWORD)))
                .andExpect(status().isUnauthorized());
    }

    // ---------------------------------------------------------------- helpers

    private static MockHttpServletRequestBuilder withBearer(MockHttpServletRequestBuilder builder) {
        return builder.header(HttpHeaders.AUTHORIZATION, BEARER);
    }

    private String createUser(String username, String email) throws Exception {
        return createUserWithPassword(username, email, null);
    }

    private String createUserWithPassword(String username, String email, String password) throws Exception {
        MvcResult result = mockMvc.perform(withBearer(post("/scim/v2/Users"))
                        .contentType(SCIM)
                        .content(userPayload(username, email, username, null, null, password)))
                .andExpect(status().isCreated())
                .andReturn();
        return JsonPath.read(result.getResponse().getContentAsString(), "$.id");
    }

    private String etagOf(String id) throws Exception {
        MvcResult result = mockMvc.perform(withBearer(get("/scim/v2/Users/{id}", id)))
                .andExpect(status().isOk())
                .andReturn();
        return result.getResponse().getHeader(HttpHeaders.ETAG);
    }

    private static String userPayload(String username, String email, String displayName,
                                      String employeeNumber, String department, String password) {
        StringBuilder json = new StringBuilder("""
                {"schemas":["urn:ietf:params:scim:schemas:core:2.0:User",
                            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
                 "userName":"%s",
                 "displayName":"%s",
                 "emails":[{"value":"%s","type":"work","primary":true}]
                """.formatted(username, displayName, email));
        if (employeeNumber != null) {
            json.append(",\"externalId\":\"").append(employeeNumber).append('"');
        }
        if (department != null) {
            json.append(",\"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User\":{\"department\":\"")
                    .append(department)
                    .append("\"}");
        }
        if (password != null) {
            json.append(",\"password\":\"").append(password).append('"');
        }
        return json.append('}').toString();
    }
}
