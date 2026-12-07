package com.vivek.ztiam.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "zt-iam")
public record ZtIamProperties(Admin admin) {

    public record Admin(String username, String password, String email) {
    }
}
