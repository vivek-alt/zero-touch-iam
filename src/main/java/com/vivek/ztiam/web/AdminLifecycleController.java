package com.vivek.ztiam.web;

import com.vivek.ztiam.lifecycle.LifecycleRunSummary;
import com.vivek.ztiam.lifecycle.LifecycleService;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Drives the HRIS synchronization (ADMIN only). The scheduled trigger arrives with the
 * reconciliation job in Phase 3; the same service also applies SCIM and JIT events.
 */
@RestController
@RequestMapping("/api/admin/lifecycle")
public class AdminLifecycleController {

    private final LifecycleService lifecycle;

    public AdminLifecycleController(LifecycleService lifecycle) {
        this.lifecycle = lifecycle;
    }

    @PostMapping("/sync")
    public LifecycleRunSummary sync() {
        return lifecycle.sync();
    }
}
