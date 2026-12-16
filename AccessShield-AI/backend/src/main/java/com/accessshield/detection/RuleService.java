package com.accessshield.detection;

import com.accessshield.model.DetectionRule;
import com.accessshield.model.Severity;
import com.accessshield.repository.DetectionRuleRepository;
import com.accessshield.exception.ApiException;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Loads detection rules from the database and keeps them cached in memory. */
@Service
public class RuleService {

    public static final String ACCOUNT_LOCKOUT = "ACCOUNT_LOCKOUT";
    public static final String BRUTE_FORCE = "BRUTE_FORCE";
    public static final String CREDENTIAL_STUFFING = "CREDENTIAL_STUFFING";
    public static final String NEW_DEVICE = "NEW_DEVICE";
    public static final String UNUSUAL_TIME = "UNUSUAL_TIME";
    public static final String ACCOUNT_COMPROMISE = "ACCOUNT_COMPROMISE";
    public static final String TOKEN_ABUSE = "TOKEN_ABUSE";
    public static final String PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION";
    public static final String REQUEST_FLOOD = "REQUEST_FLOOD";
    public static final String INJECTION = "INJECTION";
    public static final String PHISHING = "PHISHING";
    public static final String CREDENTIAL_EXPOSURE = "CREDENTIAL_EXPOSURE";

    private final DetectionRuleRepository repository;
    private final Map<String, DetectionRule> cache = new ConcurrentHashMap<>();

    public RuleService(DetectionRuleRepository repository) {
        this.repository = repository;
    }

    public static List<DetectionRule> defaults() {
        List<DetectionRule> r = new ArrayList<>();
        r.add(new DetectionRule(ACCOUNT_LOCKOUT, "Account lockout",
                "Lock an account after this many failed logins in a row. Window = lock duration in minutes.",
                5, 15, Severity.HIGH, "Failed attempts before lock"));
        r.add(new DetectionRule(BRUTE_FORCE, "Brute-force login detection",
                "Alert when one account has this many failed logins within the time window.",
                5, 10, Severity.HIGH, "Failed logins per account"));
        r.add(new DetectionRule(CREDENTIAL_STUFFING, "Credential stuffing / password spraying",
                "Alert when one IP address fails logins on this many different accounts within the window.",
                3, 10, Severity.CRITICAL, "Different accounts per IP"));
        r.add(new DetectionRule(NEW_DEVICE, "New device login",
                "Alert when a user signs in from a browser/device never seen before (users with at least one known device).",
                1, 0, Severity.MEDIUM, "Not used"));
        r.add(new DetectionRule(UNUSUAL_TIME, "Unusual login time",
                "Flag logins between 00:00 and the threshold hour (local business time zone).",
                5, 0, Severity.LOW, "Quiet hours end (hour, 0-23)"));
        r.add(new DetectionRule(ACCOUNT_COMPROMISE, "Possible account compromise",
                "Alert when a login succeeds after at least this many recent failures (password may have been guessed).",
                3, 30, Severity.CRITICAL, "Failures before a success"));
        r.add(new DetectionRule(TOKEN_ABUSE, "Token abuse / session hijack",
                "Alert when one IP sends this many invalid, expired or revoked tokens within the window.",
                5, 10, Severity.HIGH, "Bad tokens per IP"));
        r.add(new DetectionRule(PRIVILEGE_ESCALATION, "Privilege escalation attempt",
                "Alert on every attempt to use admin-only resources without permission. Escalates to CRITICAL at threshold.",
                3, 15, Severity.HIGH, "Attempts before CRITICAL"));
        r.add(new DetectionRule(REQUEST_FLOOD, "API request flood (rate limit)",
                "Block an IP that sends more than this many API requests within the window.",
                120, 1, Severity.MEDIUM, "Requests per IP"));
        r.add(new DetectionRule(INJECTION, "SQL injection / XSS payloads",
                "Block requests containing known SQL injection or cross-site scripting patterns.",
                1, 10, Severity.HIGH, "Not used"));
        r.add(new DetectionRule(PHISHING, "Phishing content reported",
                "Alert administrators when a user analyses a URL or email rated as likely phishing.",
                70, 60, Severity.MEDIUM, "Risk score to alert (0-100)"));
        r.add(new DetectionRule(CREDENTIAL_EXPOSURE, "Credential exposure",
                "Alert when a user reports that their password appears in known breach data.",
                1, 60, Severity.HIGH, "Not used"));
        return r;
    }

    public void ensureDefaults() {
        for (DetectionRule d : defaults()) {
            if (!repository.existsById(d.getRuleKey())) {
                repository.save(d);
            }
        }
        reload();
    }

    public void reload() {
        cache.clear();
        repository.findAll().forEach(r -> cache.put(r.getRuleKey(), r));
    }

    public DetectionRule get(String key) {
        DetectionRule r = cache.get(key);
        if (r == null) {
            r = defaults().stream().filter(d -> d.getRuleKey().equals(key)).findFirst()
                    .orElseThrow(() -> new IllegalArgumentException("Unknown rule " + key));
        }
        return r;
    }

    public boolean enabled(String key) {
        return get(key).isEnabled();
    }

    public List<DetectionRule> all() {
        return cache.values().stream().sorted(Comparator.comparing(DetectionRule::getRuleKey)).toList();
    }

    public DetectionRule update(String key, Boolean enabled, Integer threshold, Integer windowMinutes, Severity severity) {
        DetectionRule r = repository.findById(key).orElseThrow(() -> ApiException.notFound("Rule not found"));
        if (enabled != null) r.setEnabled(enabled);
        if (threshold != null) {
            if (threshold < 0 || threshold > 100000) throw ApiException.badRequest("Threshold out of range.");
            if (key.equals(UNUSUAL_TIME) && threshold > 23) throw ApiException.badRequest("Hour must be 0-23.");
            if (key.equals(REQUEST_FLOOD) && threshold < 10) throw ApiException.badRequest("Rate limit must be at least 10 requests.");
            r.setThreshold(threshold);
        }
        if (windowMinutes != null) {
            if (windowMinutes < 0 || windowMinutes > 1440) throw ApiException.badRequest("Window must be 0-1440 minutes.");
            r.setWindowMinutes(windowMinutes);
        }
        if (severity != null) r.setSeverity(severity);
        repository.save(r);
        reload();
        return r;
    }
}
