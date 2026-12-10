package com.vivek.ztiam.mfa;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.stereotype.Component;

/**
 * Bridges the password step to the second factor.
 *
 * <p>When the account has a confirmed TOTP enrolment the authenticated-but-unproven token is parked
 * in the session and the security context is cleared, so nothing is authorised until
 * {@code POST /login/mfa} succeeds. Users without TOTP land on their destination immediately, with a
 * {@code FACTOR_PASSWORD} authority recording which factor got them there.</p>
 */
@Component
public class MfaAuthenticationSuccessHandler implements AuthenticationSuccessHandler {

    static final String PENDING_AUTHENTICATION = "ZT_IAM_MFA_PENDING_AUTHENTICATION";
    static final String FAILED_ATTEMPTS = "ZT_IAM_MFA_FAILED_ATTEMPTS";

    private final MfaService mfa;
    private final SecurityContextRepository securityContextRepository;
    private final AuthenticationSuccessHandler delegate = new SavedRequestAwareAuthenticationSuccessHandler();

    public MfaAuthenticationSuccessHandler(MfaService mfa, SecurityContextRepository securityContextRepository) {
        this.mfa = mfa;
        this.securityContextRepository = securityContextRepository;
    }

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                        Authentication authentication) throws IOException, ServletException {
        if (mfa.isConfirmed(authentication.getName())) {
            HttpSession session = request.getSession(true);
            session.setAttribute(PENDING_AUTHENTICATION, authentication);
            session.setAttribute(FAILED_ATTEMPTS, 0);

            SecurityContext empty = SecurityContextHolder.createEmptyContext();
            SecurityContextHolder.setContext(empty);
            securityContextRepository.saveContext(empty, request, response);

            response.sendRedirect("/login/mfa");
            return;
        }
        // Spring Security already attaches FACTOR_PASSWORD to a password authentication, so the
        // successful login can be handed straight to the redirect logic.
        delegate.onAuthenticationSuccess(request, response, authentication);
    }
}
