package com.vivek.ztiam.lifecycle;

import com.vivek.ztiam.audit.AuditService;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/**
 * Writes lifecycle changes to the audit trail. Synchronous on purpose: the audit row lands in the
 * same transaction as the lifecycle change, so the trail can never miss applied events.
 */
@Component
class LifecycleAuditListener {

    private final AuditService audit;

    LifecycleAuditListener(AuditService audit) {
        this.audit = audit;
    }

    @EventListener
    void onUserLifecycleEvent(UserLifecycleEvent event) {
        audit.appendAs(event.actor(), event.action(), "user", event.username(), event.details());
    }
}
