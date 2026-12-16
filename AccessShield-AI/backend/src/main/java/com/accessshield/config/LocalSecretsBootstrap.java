package com.accessshield.config;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Generates development secrets once and stores them in
 * ./config/local-secrets.properties (git-ignored).
 * In production, set JWT_SECRET and APP_ENCRYPTION_KEY as environment variables instead.
 */
public final class LocalSecretsBootstrap {

    public static final Path SECRETS_FILE = Path.of("config", "local-secrets.properties");

    private LocalSecretsBootstrap() {
    }

    public static void ensureSecrets() {
        boolean envProvided = notBlank(System.getenv("JWT_SECRET")) && notBlank(System.getenv("APP_ENCRYPTION_KEY"));
        if (envProvided || Files.exists(SECRETS_FILE)) {
            return;
        }
        try {
            Files.createDirectories(SECRETS_FILE.getParent());
            String content = "# Auto-generated development secrets. DO NOT COMMIT THIS FILE.\n"
                    + "# For production, use environment variables JWT_SECRET and APP_ENCRYPTION_KEY.\n"
                    + "app.security.jwt.secret=" + randomKey(64) + "\n"
                    + "app.security.encryption-key=" + randomKey(32) + "\n";
            Files.writeString(SECRETS_FILE, content, StandardCharsets.UTF_8);
            System.out.println("[AccessShield] Generated development secrets at " + SECRETS_FILE.toAbsolutePath());
        } catch (IOException e) {
            System.err.println("[AccessShield] Could not write " + SECRETS_FILE + ": " + e.getMessage()
                    + " - random in-memory keys will be used (tokens/MFA reset on restart).");
        }
    }

    private static String randomKey(int bytes) {
        byte[] b = new byte[bytes];
        new SecureRandom().nextBytes(b);
        return Base64.getEncoder().encodeToString(b);
    }

    private static boolean notBlank(String s) {
        return s != null && !s.isBlank();
    }
}
