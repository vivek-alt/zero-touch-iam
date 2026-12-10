package com.vivek.ztiam.mfa;

import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Administrative reset for a lost authenticator: clears the enrolment so the user can sign in with
 * the password and enrol again. Every reset is audited.
 */
@RestController
@RequestMapping("/api/admin/users/{userId}/mfa")
public class AdminMfaController {

    private final MfaService mfa;

    public AdminMfaController(MfaService mfa) {
        this.mfa = mfa;
    }

    @PostMapping("/reset")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void reset(@PathVariable UUID userId) {
        mfa.reset(userId);
    }
}
