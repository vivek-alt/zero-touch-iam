package com.vivek.ztiam.webhook;

import com.vivek.ztiam.lifecycle.UserLifecycleEvent;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.stereotype.Component;

/**
 * The transactional outbox seam. Runs after the lifecycle change commits, in a transaction of its
 * own, and turns the event into PENDING webhook deliveries. Because this is a transactional event
 * listener, Spring Modulith records an {@code event_publication} row in the publisher's transaction
 * and marks it complete once this fan-out commits — a crash between commit and fan-out leaves an
 * outstanding publication to resubmit rather than silently dropping the event.
 */
@Component
class WebhookOutboxListener {

    private final WebhookService webhooks;

    WebhookOutboxListener(WebhookService webhooks) {
        this.webhooks = webhooks;
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    void onUserLifecycleEvent(UserLifecycleEvent event) {
        webhooks.enqueueLifecycle(event);
    }
}
