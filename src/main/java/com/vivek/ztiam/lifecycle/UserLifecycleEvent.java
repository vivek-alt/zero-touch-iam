package com.vivek.ztiam.lifecycle;

/**
 * Published after a lifecycle change is applied so listeners (audit today; webhooks, outbound
 * provisioning and reconciliation later) can react without coupling to the service.
 */
public record UserLifecycleEvent(String actor, String action, String username, java.util.Map<String, ?> details) {
}
