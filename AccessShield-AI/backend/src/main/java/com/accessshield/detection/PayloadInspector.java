package com.accessshield.detection;

import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Signature-based detection of common SQL injection and XSS payloads.
 * This is a defence-in-depth layer: the application already uses parameterized
 * JPA queries (stops SQL injection) and React output escaping (stops XSS).
 */
@Component
public class PayloadInspector {

    public enum AttackType { SQL_INJECTION, XSS }

    public record Finding(AttackType type, String signature) {
    }

    private record Sig(AttackType type, String name, Pattern pattern) {
    }

    private static final List<Sig> SIGNATURES = List.of(
            sql("UNION SELECT", "\\bunion\\b\\s+(all\\s+)?\\bselect\\b"),
            sql("Tautology (' OR 1=1)", "['\"]\\s*\\)?\\s*(or|and)\\s+['\"]?\\w+['\"]?\\s*(=|<|>|like)\\s*['\"]?\\w+"),
            sql("Numeric tautology", "\\b(or|and)\\s+\\d+\\s*=\\s*\\d+"),
            sql("Stacked query", ";\\s*(drop|delete|truncate|alter|insert|update|create|exec)\\b"),
            sql("Comment terminator", "['\"]\\s*(--|#|/\\*)"),
            sql("Time-based blind", "\\b(sleep|benchmark|pg_sleep)\\s*\\(|\\bwaitfor\\s+delay\\b"),
            sql("Schema enumeration", "\\binformation_schema\\b|\\bsys\\.tables\\b|\\bxp_cmdshell\\b"),
            xss("Script tag", "<\\s*/?\\s*script\\b"),
            xss("JavaScript URL", "javascript\\s*:"),
            xss("Inline event handler", "\\bon(error|load|click|mouseover|mouseenter|focus|blur|submit|change|input|keydown|keyup|toggle|animationstart)\\s*="),
            xss("Dangerous tag", "<\\s*(iframe|object|embed|meta|base|svg|math)\\b"),
            xss("DOM access", "document\\s*\\.\\s*(cookie|location|write|domain)|\\beval\\s*\\(|\\balert\\s*\\("),
            xss("Data URL HTML", "data\\s*:\\s*text/html")
    );

    private static Sig sql(String name, String regex) {
        return new Sig(AttackType.SQL_INJECTION, name, Pattern.compile(regex, Pattern.CASE_INSENSITIVE));
    }

    private static Sig xss(String name, String regex) {
        return new Sig(AttackType.XSS, name, Pattern.compile(regex, Pattern.CASE_INSENSITIVE));
    }

    public Optional<Finding> inspect(String value) {
        if (value == null || value.length() < 4) {
            return Optional.empty();
        }
        String v = value.length() > 4000 ? value.substring(0, 4000) : value;
        v = v.replace("\u0000", "");
        for (Sig s : SIGNATURES) {
            if (s.pattern().matcher(v).find()) {
                return Optional.of(new Finding(s.type(), s.name()));
            }
        }
        return Optional.empty();
    }
}
