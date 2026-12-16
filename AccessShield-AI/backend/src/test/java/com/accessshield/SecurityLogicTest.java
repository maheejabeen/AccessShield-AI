package com.accessshield;

import com.accessshield.detection.PayloadInspector;
import com.accessshield.security.PasswordPolicy;
import com.accessshield.security.TotpService;
import com.accessshield.service.PhishingAnalyzer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.*;

/** Fast unit tests for the core detection logic (no database or Spring context needed). */
class SecurityLogicTest {

    private final PayloadInspector inspector = new PayloadInspector();
    private final PasswordPolicy policy = new PasswordPolicy();
    private final TotpService totp = new TotpService();
    private final PhishingAnalyzer phishing = new PhishingAnalyzer();

    @ParameterizedTest
    @ValueSource(strings = {
            "admin@accessshield.local' OR '1'='1", "admin'--", "' UNION SELECT email, password_hash FROM users --",
            "1; DROP TABLE users", "1' AND SLEEP(5)-- -", "<script>alert('xss')</script>",
            "<img src=x onerror=alert(1)>", "<svg/onload=alert(document.cookie)>", "javascript:alert(1)"})
    void detectsAttackPayloads(String payload) {
        assertTrue(inspector.inspect(payload).isPresent(), "should detect: " + payload);
    }

    @ParameterizedTest
    @ValueSource(strings = {"security policy", "O'Brien", "John's laptop is slow, please help",
            "employee@accessshield.local", "Finance & Accounts", "I can't login -- please help", "Price is 5 or 6 dollars"})
    void allowsNormalInput(String input) {
        assertTrue(inspector.inspect(input).isEmpty(), "false positive on: " + input);
    }

    @Test
    void passwordPolicy() {
        assertTrue(policy.validate("Shield#Ops2026!", "admin@accessshield.local", "Security Administrator").isEmpty());
        assertFalse(policy.validate("password", "a@b.com", "A").isEmpty());
        assertFalse(policy.validate("Employee@2026!", "employee@x.com", "Demo Employee").isEmpty(), "must reject email name");
    }

    @Test
    void totpWorks() {
        String secret = totp.generateSecret();
        assertTrue(totp.verify(secret, totp.currentCode(secret)));
        assertFalse(totp.verify(secret, "abcdef"));
    }

    @Test
    void phishingVerdicts() {
        assertEquals("LIKELY_PHISHING", phishing.analyzeUrl("http://paypa1-secure-login.xyz/verify").verdict());
        assertEquals("LIKELY_PHISHING", phishing.analyzeUrl("http://paypal.com@evil.example/login").verdict());
        assertEquals("LOW_RISK", phishing.analyzeUrl("https://www.microsoft.com").verdict());
        assertEquals("LOW_RISK", phishing.analyzeEmail("Priya <priya@company.com>", "Lunch?", "Are we still on for lunch on Friday?").verdict());
    }
}
