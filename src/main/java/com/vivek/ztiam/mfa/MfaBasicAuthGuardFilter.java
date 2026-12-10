package com.vivek.ztiam.mfa;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Closes the obvious MFA bypass: HTTP Basic authenticates with the password alone, so an account
 * with a confirmed TOTP enrolment must not be usable that way. Such requests are rejected with
 * {@code 401}; the browser flow (password + code) is the way in until API tokens exist.
 */
public class MfaBasicAuthGuardFilter extends OncePerRequestFilter {

    private final MfaService mfa;

    public MfaBasicAuthGuardFilter(MfaService mfa) {
        this.mfa = mfa;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        if (isBasicRequest(request)) {
            Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
            if (authentication != null
                    && authentication.isAuthenticated()
                    && !(authentication instanceof AnonymousAuthenticationToken)
                    && mfa.isConfirmed(authentication.getName())) {
                SecurityContextHolder.clearContext();
                response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Basic realm=\"zero-touch-iam\"");
                response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
                response.getWriter().write("""
                        {"type":"about:blank","title":"Second factor required","status":401,\
                        "detail":"This account requires a second factor; sign in through the browser flow."}\
                        """);
                return;
            }
        }
        chain.doFilter(request, response);
    }

    private static boolean isBasicRequest(HttpServletRequest request) {
        String header = request.getHeader(HttpHeaders.AUTHORIZATION);
        return header != null && header.regionMatches(true, 0, "Basic ", 0, 6);
    }
}
