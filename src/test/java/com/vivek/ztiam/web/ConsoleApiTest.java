package com.vivek.ztiam.web;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.vivek.ztiam.directory.CreateUserRequest;
import com.vivek.ztiam.directory.DirectoryService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/**
 * The admin console shell: root redirect, login gate, static assets and sign-out.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ConsoleApiTest {

    private static final String PASSWORD = "Str0ngPassword123!";

    @DynamicPropertySource
    static void datasource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:ztiam-console;DB_CLOSE_DELAY=-1");
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private DirectoryService directory;

    @Test
    void rootLandsOnTheConsole() throws Exception {
        mockMvc.perform(get("/"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/console"));
    }

    @Test
    void anonymousVisitorIsSentToLogin() throws Exception {
        mockMvc.perform(get("/console"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login"));
    }

    @Test
    void signedInAdminGetsTheConsoleAndItsAssets() throws Exception {
        MockHttpSession session = login("admin", "admin123");

        mockMvc.perform(get("/console").session(session))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Zero-Touch IAM")))
                .andExpect(content().string(containsString("/console/app.js")));
        mockMvc.perform(get("/console/app.js").session(session))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("runDemo")));
        mockMvc.perform(get("/console/styles.css").session(session))
                .andExpect(status().isOk());
    }

    @Test
    void signOutIsAPlainLink() throws Exception {
        MockHttpSession session = login("admin", "admin123");
        mockMvc.perform(get("/console").session(session)).andExpect(status().isOk());

        mockMvc.perform(get("/logout").session(session))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login?logout"));

        mockMvc.perform(get("/console").session(session))
                .andExpect(status().is3xxRedirection());
    }

    @Test
    void nonAdminCanLoadTheShellButTheApiStaysForbidden() throws Exception {
        directory.createUser(new CreateUserRequest("console.member", "console.member@example.com",
                "Console Member", null, null, PASSWORD, null));
        MockHttpSession session = login("console.member", PASSWORD);

        mockMvc.perform(get("/console").session(session)).andExpect(status().isOk());
        mockMvc.perform(get("/api/admin/users").session(session)).andExpect(status().isForbidden());
        mockMvc.perform(get("/api/me").session(session)).andExpect(status().isOk());
    }

    private MockHttpSession login(String username, String password) throws Exception {
        MvcResult result = mockMvc.perform(formLogin().user(username).password(password))
                .andExpect(status().is3xxRedirection())
                .andReturn();
        return (MockHttpSession) result.getRequest().getSession(false);
    }
}
