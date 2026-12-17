package com.vivek.ztiam.webhook;

import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.context.annotation.Configuration;

/** Enables the webhook delivery tick. */
@Configuration
@EnableScheduling
class WebhookSchedulingConfig {
}
