package com.vivek.ztiam.mfa;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * The second-factor step of the browser login. GET renders a minimal form (CSRF-protected), POST
 * completes authentication only when the parked token and a valid code agree.
 */
@Controller
public class MfaLoginController {

    private final MfaService mfa;
    private final MfaProperties properties;
    private final SecurityContextRepository securityContextRepository;
    private final RequestCache requestCache = new HttpSessionRequestCache();

    public MfaLoginController(MfaService mfa, MfaProperties properties,
                              SecurityContextRepository securityContextRepository) {
        this.mfa = mfa;
        this.properties = properties;
        this.securityContextRepository = securityContextRepository;
    }

    @GetMapping("/login/mfa")
    public ResponseEntity<String> page(HttpSession session, CsrfToken csrfToken,
                                       @RequestParam(required = false) String error) {
        Authentication pending = pending(session);
        if (pending == null) {
            return ResponseEntity.status(HttpServletResponse.SC_FOUND)
                    .location(URI.create("/login"))
                    .build();
        }
        String message = error == null ? ""
                : "<p class=\"error\">That code was not valid. Try again.</p>";
        String html = """
                <!DOCTYPE html>
                <html lang="en">
                <head>
                  <meta charset="utf-8">
                  <meta name="viewport" content="width=device-width, initial-scale=1">
                  <title>Two-factor authentication</title>
                  <style>
                    :root { color-scheme: light dark; }
                    body { font-family: system-ui, sans-serif; margin: 0; display: grid;
                           place-items: center; min-height: 100vh; background: #f6f7f9; color: #17181c; }
                    main { width: min(22rem, 92vw); background: #fff; padding: 2rem;
                           border-radius: .75rem; box-shadow: 0 1px 3px rgba(0,0,0,.12); }
                    h1 { font-size: 1.25rem; margin: 0 0 .75rem; }
                    p { margin: 0 0 1rem; line-height: 1.5; }
                    label { display: block; font-size: .875rem; margin-bottom: .25rem; }
                    input { width: 100%; box-sizing: border-box; padding: .625rem .75rem; font-size: 1.125rem;
                            letter-spacing: .25em; border: 1px solid #c9ccd4; border-radius: .5rem; }
                    button { width: 100%; margin-top: 1rem; padding: .625rem; font-size: 1rem;
                             border: 0; border-radius: .5rem; background: #17181c; color: #fff; }
                    .error { color: #b3261e; }
                    @media (prefers-color-scheme: dark) {
                      body { background: #101114; color: #eceef3; }
                      main { background: #17181c; }
                      input { background: #101114; color: inherit; border-color: #3a3d45; }
                      button { background: #eceef3; color: #101114; }
                    }
                  </style>
                </head>
                <body>
                  <main>
                    <h1>Two-factor authentication</h1>
                    <p>Enter the code from your authenticator app for <strong>{{username}}</strong>.</p>
                    {{error}}
                    <form method="post" action="/login/mfa">
                      <input type="hidden" name="_csrf" value="{{csrf}}">
                      <label for="code">Authentication code</label>
                      <input id="code" name="code" inputmode="numeric" autocomplete="one-time-code"
                             pattern="[0-9]{6,8}" maxlength="8" required autofocus>
                      <button type="submit">Verify</button>
                    </form>
                  </main>
                </body>
                </html>
                """;
        return ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body(html
                .replace("{{username}}", escape(pending.getName()))
                .replace("{{error}}", message)
                .replace("{{csrf}}", csrfToken.getToken()));
    }

    @PostMapping("/login/mfa")
    public void verify(@RequestParam String code, HttpServletRequest request,
                       HttpServletResponse response, HttpSession session) throws java.io.IOException {
        Authentication pending = pending(session);
        if (pending == null) {
            response.sendRedirect("/login");
            return;
        }
        int attempts = session.getAttribute(MfaAuthenticationSuccessHandler.FAILED_ATTEMPTS) instanceof Integer value
                ? value : 0;
        if (!mfa.verify(pending.getName(), code)) {
            attempts++;
            session.setAttribute(MfaAuthenticationSuccessHandler.FAILED_ATTEMPTS, attempts);
            if (attempts >= properties.maxAttempts()) {
                session.removeAttribute(MfaAuthenticationSuccessHandler.PENDING_AUTHENTICATION);
                session.removeAttribute(MfaAuthenticationSuccessHandler.FAILED_ATTEMPTS);
                response.sendRedirect("/login?mfa=locked");
            } else {
                response.sendRedirect("/login/mfa?error");
            }
            return;
        }

        session.removeAttribute(MfaAuthenticationSuccessHandler.PENDING_AUTHENTICATION);
        session.removeAttribute(MfaAuthenticationSuccessHandler.FAILED_ATTEMPTS);

        List<GrantedAuthority> authorities = new ArrayList<>(pending.getAuthorities());
        authorities.add(FactorGrantedAuthority.fromAuthority("FACTOR_TOTP"));
        Authentication completed = UsernamePasswordAuthenticationToken.authenticated(
                pending.getPrincipal(), pending.getCredentials(), authorities);

        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(completed);
        SecurityContextHolder.setContext(context);
        securityContextRepository.saveContext(context, request, response);

        SavedRequest saved = requestCache.getRequest(request, response);
        String target = saved != null ? saved.getRedirectUrl() : "/";
        if (saved != null) {
            requestCache.removeRequest(request, response);
        }
        response.sendRedirect(target);
    }

    private static Authentication pending(HttpSession session) {
        return session.getAttribute(MfaAuthenticationSuccessHandler.PENDING_AUTHENTICATION)
                instanceof Authentication authentication ? authentication : null;
    }

    private static String escape(String value) {
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;");
    }
}
