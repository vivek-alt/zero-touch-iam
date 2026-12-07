package com.vivek.ztiam;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class ZeroTouchIamApplication {

	public static void main(String[] args) {
		SpringApplication.run(ZeroTouchIamApplication.class, args);
	}

}
