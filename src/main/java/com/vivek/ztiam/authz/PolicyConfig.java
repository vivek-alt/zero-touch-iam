package com.vivek.ztiam.authz;

import org.casbin.jcasbin.main.Enforcer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Publishes the policy enforcer and the Spring Security adapter that consults it.
 */
@Configuration
public class PolicyConfig {

    @Bean
    Enforcer policyEnforcer(PolicyProperties properties) {
        return PolicyLoader.load(properties.model(), properties.policy());
    }

    @Bean
    CasbinAuthorizationManager casbinAuthorizationManager(Enforcer policyEnforcer) {
        return new CasbinAuthorizationManager(policyEnforcer);
    }
}
