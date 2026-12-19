package com.vivek.ztiam.web;

import com.vivek.ztiam.audit.AuditService;
import com.vivek.ztiam.audit.AuditService.AuditEventView;
import com.vivek.ztiam.directory.ChangePasswordRequest;
import com.vivek.ztiam.directory.DirectoryService;
import com.vivek.ztiam.directory.SelfProfileRequest;
import com.vivek.ztiam.directory.UserView;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Self-service API for any signed-in principal (governed by the {@code AUTHENTICATED} policy
 * subject). Every operation resolves the subject from the security context, never from the
 * request, so a caller can only read or change their own account.
 */
@RestController
@RequestMapping("/api")
public class MeController {

    private final DirectoryService directory;
    private final AuditService audit;

    public MeController(DirectoryService directory, AuditService audit) {
        this.directory = directory;
        this.audit = audit;
    }

    @GetMapping("/me")
    public Map<String, Object> me(Authentication authentication) {
        List<String> authorities = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();
        return Map.of(
                "username", authentication.getName(),
                "authenticated", authentication.isAuthenticated(),
                "authorities", authorities);
    }

    @GetMapping("/me/profile")
    public UserView profile(Authentication authentication) {
        return directory.getUserByUsername(authentication.getName());
    }

    @PatchMapping("/me/profile")
    public UserView updateProfile(Authentication authentication,
                                  @Valid @RequestBody SelfProfileRequest request) {
        return directory.updateOwnProfile(authentication.getName(), request);
    }

    @PostMapping("/me/password")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void changePassword(Authentication authentication,
                               @Valid @RequestBody ChangePasswordRequest request) {
        directory.changeOwnPassword(authentication.getName(), request);
    }

    /**
     * Recent audit events involving the caller: what they did and what was done to their account
     * (role changes, resets, lifecycle steps). Never other users' events.
     */
    @GetMapping("/me/activity")
    public List<AuditEventView> activity(Authentication authentication,
                                         @RequestParam(defaultValue = "20") int limit) {
        return audit.ownActivity(authentication.getName(), limit);
    }

    /**
     * Details of the current browser session. Sessions are still server-local HTTP sessions (no
     * shared store yet), so this reports the session making the request; listing or revoking
     * other sessions arrives with the session registry.
     */
    @GetMapping("/me/session")
    public SessionView session(Authentication authentication, HttpServletRequest request) {
        List<String> authorities = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();
        HttpSession session = request.getSession(false);
        if (session == null || session.getId() == null || session.getId().isBlank()) {
            return new SessionView(authentication.getName(), null, null, null, authorities);
        }
        return new SessionView(authentication.getName(), fingerprint(session.getId()),
                Instant.ofEpochMilli(session.getCreationTime()),
                Instant.ofEpochMilli(session.getLastAccessedTime()), authorities);
    }

    public record SessionView(String username, String sessionId, Instant createdAt,
                              Instant lastAccessedAt, List<String> authorities) {
    }

    private static String fingerprint(String sessionId) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(sessionId.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest).substring(0, 12);
        } catch (Exception ex) {
            throw new IllegalStateException("SHA-256 is unavailable", ex);
        }
    }
}
