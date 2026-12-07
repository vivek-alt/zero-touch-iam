package com.vivek.ztiam.config;

import java.util.List;
import java.util.Map;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "zt-iam")
public record ZtIamProperties(Admin admin, Map<String, List<String>> birthright) {

    public record Admin(String username, String password, String email) {
    }
}
