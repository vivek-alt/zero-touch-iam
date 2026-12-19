package com.vivek.ztiam.web;

import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * The sign-in page. Replaces the framework-generated login page so every state renders: plain
 * sign-in, signed-out notice, bad-credentials error, and the MFA lockout notice. Spring Security 7
 * matches its generated page on the exact URL (query string included), so {@code /login?logout}
 * and friends would otherwise fall through to a 404.
 *
 * <p>Federated providers configured through Spring Security (OIDC client registrations) are listed
 * as links to their authorization endpoints, matching what the generated page offered.
 */
@Controller
public class LoginController {

    private final ObjectProvider<ClientRegistrationRepository> registrations;

    public LoginController(ObjectProvider<ClientRegistrationRepository> registrations) {
        this.registrations = registrations;
    }

    @GetMapping("/login")
    public ResponseEntity<String> login(HttpServletRequest request, CsrfToken csrfToken) {
        Map<String, String[]> params = request.getParameterMap();
        String message;
        if (params.containsKey("logout")) {
            message = "<p class=\"notice\">You have been signed out.</p>";
        } else if ("locked".equals(request.getParameter("mfa"))) {
            message = "<p class=\"error\">Too many invalid authentication codes. Please sign in again.</p>";
        } else if (params.containsKey("error")) {
            message = "<p class=\"error\">Incorrect username or password.</p>";
        } else {
            message = "";
        }

        StringBuilder providers = new StringBuilder();
        ClientRegistrationRepository repository = registrations.getIfAvailable();
        if (repository instanceof Iterable<?> iterable) {
            for (Object item : iterable) {
                if (!(item instanceof ClientRegistration registration)) {
                    continue;
                }
                providers.append("<a class=\"provider\" href=\"/oauth2/authorization/")
                        .append(escape(registration.getRegistrationId()))
                        .append("\">Continue with ")
                        .append(escape(displayName(registration)))
                        .append("</a>");
            }
        }
        String providerBlock = providers.isEmpty() ? ""
                : "<div class=\"providers\"><span class=\"divider\">or</span>" + providers + "</div>";

        String html = """
                <!DOCTYPE html>
                <html lang="en">
                <head>
                  <meta charset="utf-8">
                  <meta name="viewport" content="width=device-width, initial-scale=1">
                  <title>Sign in · Zero-Touch IAM</title>
                  <style>
                    :root { color-scheme: light dark; }
                    body { font-family: system-ui, sans-serif; margin: 0; display: grid;
                           place-items: center; min-height: 100vh; background: #f6f7f9; color: #17181c; }
                    main { width: min(24rem, 92vw); background: #fff; padding: 2rem;
                           border-radius: .75rem; box-shadow: 0 1px 3px rgba(0,0,0,.12); }
                    h1 { font-size: 1.25rem; margin: 0 0 .25rem; }
                    .brand { font-weight: 700; letter-spacing: .01em; }
                    .brand span { color: #4f5bd5; }
                    .sub { margin: 0 0 1.25rem; color: #5d6270; font-size: .9rem; }
                    label { display: block; font-size: .875rem; margin-bottom: .25rem; }
                    input { width: 100%; box-sizing: border-box; padding: .625rem .75rem; font-size: 1rem;
                            border: 1px solid #c9ccd4; border-radius: .5rem; margin-bottom: .9rem; }
                    button { width: 100%; padding: .65rem; font-size: 1rem; border: 0;
                             border-radius: .5rem; background: #17181c; color: #fff; cursor: pointer; }
                    .error { color: #b3261e; margin: 0 0 1rem; line-height: 1.45; }
                    .notice { color: #1f6f3f; margin: 0 0 1rem; line-height: 1.45; }
                    .providers { margin-top: 1.25rem; display: grid; gap: .5rem; }
                    .divider { text-align: center; font-size: .8rem; color: #5d6270; text-transform: uppercase;
                               letter-spacing: .06em; }
                    .provider { display: block; text-align: center; padding: .6rem; border-radius: .5rem;
                                border: 1px solid #c9ccd4; color: inherit; text-decoration: none; font-size: .95rem; }
                    @media (prefers-color-scheme: dark) {
                      body { background: #101114; color: #eceef3; }
                      main { background: #17181c; }
                      .sub, .divider { color: #a3a8b4; }
                      input { background: #101114; color: inherit; border-color: #3a3d45; }
                      button { background: #eceef3; color: #101114; }
                      .provider { border-color: #3a3d45; }
                    }
                  </style>
                </head>
                <body>
                  <main>
                    <h1 class="brand">Zero-Touch <span>IAM</span></h1>
                    <p class="sub">Sign in to your account</p>
                    {{message}}
                    <form method="post" action="/login">
                      <input type="hidden" name="{{csrfName}}" value="{{csrfToken}}">
                      <label for="username">Username</label>
                      <input id="username" name="username" autocomplete="username" autofocus required>
                      <label for="password">Password</label>
                      <input id="password" name="password" type="password" autocomplete="current-password" required>
                      <button type="submit">Sign in</button>
                    </form>
                    {{providers}}
                  </main>
                </body>
                </html>
                """;
        return ResponseEntity.ok()
                .contentType(new MediaType(MediaType.TEXT_HTML, StandardCharsets.UTF_8))
                .body(html.replace("{{message}}", message)
                        .replace("{{providers}}", providerBlock)
                        .replace("{{csrfName}}", escape(csrfToken.getParameterName()))
                        .replace("{{csrfToken}}", escape(csrfToken.getToken())));
    }

    private static String displayName(ClientRegistration registration) {
        String name = registration.getClientName();
        return name == null || name.isBlank() ? registration.getRegistrationId() : name;
    }

    private static String escape(String value) {
        if (value == null) {
            return "";
        }
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;");
    }
}
