package com.vivek.ztiam.webhook;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Background tick that drains due webhook deliveries. Registered only when
 * {@code zt-iam.webhooks.scheduling-enabled} is true (default), so tests can drive
 * {@link WebhookDispatcher#dispatchDue()} deterministically.
 */
@Component
@ConditionalOnProperty(prefix = "zt-iam.webhooks", name = "scheduling-enabled",
        havingValue = "true", matchIfMissing = true)
class WebhookScheduler {

    private final WebhookDispatcher dispatcher;

    WebhookScheduler(WebhookDispatcher dispatcher) {
        this.dispatcher = dispatcher;
    }

    @Scheduled(fixedDelayString = "${zt-iam.webhooks.dispatch-interval:5s}")
    void dispatchDueDeliveries() {
        dispatcher.dispatchDue();
    }
}
