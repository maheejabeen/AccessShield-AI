package com.accessshield;

import com.accessshield.config.LocalSecretsBootstrap;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class AccessShieldApplication {

    public static void main(String[] args) {
        // Creates config/local-secrets.properties with random keys on first run
        // (only when JWT_SECRET / APP_ENCRYPTION_KEY env vars are not set).
        // This keeps secrets out of the source code.
        LocalSecretsBootstrap.ensureSecrets();
        SpringApplication.run(AccessShieldApplication.class, args);
    }
}
