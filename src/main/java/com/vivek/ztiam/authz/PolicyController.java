package com.vivek.ztiam.authz;

import java.util.List;
import java.util.Map;
import org.casbin.jcasbin.main.Enforcer;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Read-only view of the loaded policy, so an operator can see exactly what the running instance
 * enforces without reading the jar. Policy changes still go through code review.
 */
@RestController
@RequestMapping("/api/admin/policies")
public class PolicyController {

    private final Enforcer enforcer;
    private final PolicyProperties properties;

    public PolicyController(Enforcer enforcer, PolicyProperties properties) {
        this.enforcer = enforcer;
        this.properties = properties;
    }

    @GetMapping
    public Map<String, Object> policies() {
        List<Map<String, String>> rules = enforcer.getPolicy().stream()
                .map(rule -> Map.of(
                        "subject", rule.get(0),
                        "path", rule.get(1),
                        "method", rule.get(2)))
                .toList();
        return Map.of(
                "policies", rules,
                "model", PolicyLoader.read(properties.model()));
    }
}
