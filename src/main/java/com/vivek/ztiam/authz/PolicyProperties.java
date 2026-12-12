package com.vivek.ztiam.authz;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Where the policy-as-code files live.
 *
 * @param model  Casbin model, {@code classpath:} or a file path
 * @param policy Casbin policy CSV, {@code classpath:} or a file path (mount a reviewed file in prod)
 */
@ConfigurationProperties(prefix = "zt-iam.policy")
public record PolicyProperties(String model, String policy) {

    public PolicyProperties {
        model = model == null || model.isBlank() ? "classpath:policy/model.conf" : model.trim();
        policy = policy == null || policy.isBlank() ? "classpath:policy/policy.csv" : policy.trim();
    }
}
