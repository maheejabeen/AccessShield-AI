package com.accessshield.security;

import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Password strength rules used at registration, password change and admin reset. */
@Component
public class PasswordPolicy {

    public static final int MIN_LENGTH = 10;

    private static final Set<String> COMMON = Set.of(
            "password", "password1", "password123", "123456789", "1234567890", "qwerty123", "qwertyuiop",
            "iloveyou", "admin123", "welcome1", "welcome123", "letmein", "football", "monkey123",
            "abc123456", "passw0rd", "p@ssw0rd", "p@ssword1", "changeme", "accessshield");

    public List<String> validate(String password, String email, String fullName) {
        List<String> problems = new ArrayList<>();
        if (password == null) {
            problems.add("Password is required.");
            return problems;
        }
        if (password.length() < MIN_LENGTH) problems.add("Use at least " + MIN_LENGTH + " characters.");
        if (password.length() > 128) problems.add("Use at most 128 characters.");
        if (!password.matches(".*[A-Z].*")) problems.add("Add an uppercase letter.");
        if (!password.matches(".*[a-z].*")) problems.add("Add a lowercase letter.");
        if (!password.matches(".*\\d.*")) problems.add("Add a number.");
        if (!password.matches(".*[^A-Za-z0-9].*")) problems.add("Add a special character (e.g. ! @ # $).");

        String lower = password.toLowerCase(Locale.ROOT);
        String stripped = lower.replaceAll("[^a-z0-9@]", "");
        if (COMMON.contains(lower) || COMMON.contains(stripped)) problems.add("This password is too common.");
        if (email != null && email.contains("@")) {
            String local = email.substring(0, email.indexOf('@')).toLowerCase(Locale.ROOT);
            if (local.length() >= 4 && lower.contains(local)) problems.add("Do not include your email name in the password.");
        }
        if (fullName != null) {
            for (String part : fullName.toLowerCase(Locale.ROOT).split("\\s+")) {
                if (part.length() >= 4 && lower.contains(part)) {
                    problems.add("Do not include your name in the password.");
                    break;
                }
            }
        }
        if (password.matches(".*(.)\\1\\1\\1.*")) problems.add("Avoid repeating the same character 4+ times.");
        return problems;
    }

    /** 0-4 score for UI display. */
    public int score(String password) {
        if (password == null || password.isEmpty()) return 0;
        int s = 0;
        if (password.length() >= MIN_LENGTH) s++;
        if (password.length() >= 14) s++;
        if (password.matches(".*[A-Z].*") && password.matches(".*[a-z].*")) s++;
        if (password.matches(".*\\d.*") && password.matches(".*[^A-Za-z0-9].*")) s++;
        return s;
    }
}
