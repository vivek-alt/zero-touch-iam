package com.vivek.ztiam.mfa;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Self-service TOTP management for the signed-in user.
 */
@RestController
@RequestMapping("/api/me/mfa")
public class MfaController {

    private final MfaService mfa;

    public MfaController(MfaService mfa) {
        this.mfa = mfa;
    }

    public record CodeRequest(@NotBlank @Pattern(regexp = "\\d{6,8}") String code) {
    }

    @GetMapping
    public Map<String, Object> status(Authentication authentication) {
        MfaService.Status status = mfa.status(authentication.getName());
        return Map.of("totp", Map.of(
                "enrolled", status.enrolled(),
                "confirmed", status.confirmed()));
    }

    /** Starts (or restarts) enrolment: returns the secret and an otpauth:// URI for the app. */
    @PostMapping("/totp")
    public ResponseEntity<MfaService.Enrolment> enrol(Authentication authentication) {
        return ResponseEntity.ok(mfa.beginEnrolment(authentication.getName()));
    }

    @PostMapping("/totp/confirm")
    public Map<String, Object> confirm(Authentication authentication, @RequestBody CodeRequest request) {
        MfaService.Status status = mfa.confirm(authentication.getName(), request.code());
        return Map.of("totp", Map.of("enrolled", status.enrolled(), "confirmed", status.confirmed()));
    }

    @DeleteMapping("/totp")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void remove(Authentication authentication, @RequestBody CodeRequest request) {
        mfa.remove(authentication.getName(), request.code());
    }
}
