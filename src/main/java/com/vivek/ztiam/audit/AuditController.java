package com.vivek.ztiam.audit;

import com.vivek.ztiam.audit.AuditService.AuditEventView;
import com.vivek.ztiam.audit.AuditService.ChainVerification;
import com.vivek.ztiam.web.PagedResponse;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Read-only access to the audit trail (ADMIN only, enforced in SecurityConfig).
 */
@RestController
@RequestMapping("/api/audit")
public class AuditController {

    private static final int MAX_PAGE_SIZE = 200;

    private final AuditService audit;

    public AuditController(AuditService audit) {
        this.audit = audit;
    }

    @GetMapping
    public PagedResponse<AuditEventView> list(@RequestParam(defaultValue = "0") int page,
                                              @RequestParam(defaultValue = "50") int size,
                                              @RequestParam(required = false) String action) {
        int boundedSize = Math.clamp(size, 1, MAX_PAGE_SIZE);
        Pageable pageable = PageRequest.of(Math.max(page, 0), boundedSize);
        return PagedResponse.from(audit.recent(action, pageable), view -> view);
    }

    @GetMapping("/verify")
    public ChainVerification verify() {
        return audit.verify();
    }
}
