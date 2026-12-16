package com.accessshield.detection;

import com.accessshield.model.*;
import com.accessshield.repository.KnownDeviceRepository;
import com.accessshield.repository.SecurityEventRepository;
import com.accessshield.repository.UserRepository;
import com.accessshield.security.ClientInfo;
import com.accessshield.service.AlertService;
import com.accessshield.service.AlertService.AlertSpec;
import com.accessshield.service.AuditService;
import com.accessshield.service.EventSpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * The rule-based detection engine.
 * Every security event is first written to the audit log, then evaluated against the
 * configurable rules. When a rule matches, an alert is raised for administrators.
 *
 * Future ML integration point: implement an extra analyzer that receives the same
 * SecurityEvent stream (see analyze()) and returns an anomaly score.
 */
@Service
public class SecurityMonitor {

    private static final Logger log = LoggerFactory.getLogger(SecurityMonitor.class);
    private static final Set<EventType> TOKEN_PROBLEMS =
            Set.of(EventType.INVALID_TOKEN, EventType.EXPIRED_TOKEN, EventType.REVOKED_SESSION_USE);

    private final AuditService audit;
    private final AlertService alerts;
    private final RuleService rules;
    private final SecurityEventRepository events;
    private final UserRepository users;
    private final KnownDeviceRepository devices;
    private final ZoneId zone;

    public SecurityMonitor(AuditService audit, AlertService alerts, RuleService rules, SecurityEventRepository events,
                           UserRepository users, KnownDeviceRepository devices,
                           @Value("${app.detection.timezone:Asia/Kolkata}") String zone) {
        this.audit = audit;
        this.alerts = alerts;
        this.rules = rules;
        this.events = events;
        this.users = users;
        this.devices = devices;
        this.zone = ZoneId.of(zone);
    }

    /** Record an event and run detection on it. */
    public SecurityEvent record(EventSpec spec) {
        SecurityEvent e = audit.persist(spec);
        try {
            analyze(e);
        } catch (Exception ex) {
            // Detection must never break the main request.
            log.error("Detection failed for event {}", e.getId(), ex);
        }
        return e;
    }

    private void analyze(SecurityEvent e) {
        switch (e.getEventType()) {
            case LOGIN_FAILURE, MFA_FAILURE -> {
                checkBruteForce(e);
                checkCredentialStuffing(e);
            }
            case INVALID_TOKEN, EXPIRED_TOKEN, REVOKED_SESSION_USE -> checkTokenAbuse(e);
            case PRIVILEGE_ESCALATION_ATTEMPT -> checkPrivilegeEscalation(e);
            case RATE_LIMIT_EXCEEDED -> checkFlood(e);
            case SQL_INJECTION_ATTEMPT, XSS_ATTEMPT -> checkInjection(e);
            case PHISHING_DETECTED -> checkPhishing(e);
            case CREDENTIAL_EXPOSURE -> checkExposure(e);
            default -> {
            }
        }
    }

    // ------------------------------------------------------------------ rules

    private void checkBruteForce(SecurityEvent e) {
        DetectionRule r = rules.get(RuleService.BRUTE_FORCE);
        if (!r.isEnabled() || e.getUserEmail() == null) return;
        Instant after = windowStart(r);
        long failures = events.countByEventTypeAndUserEmailIgnoreCaseAndCreatedAtAfter(EventType.LOGIN_FAILURE, e.getUserEmail(), after)
                + events.countByEventTypeAndUserEmailIgnoreCaseAndCreatedAtAfter(EventType.MFA_FAILURE, e.getUserEmail(), after);
        if (failures < r.getThreshold()) return;
        var res = alerts.raise(new AlertSpec(r.getRuleKey(), r.getSeverity(),
                "Brute-force attack on " + e.getUserEmail(),
                failures + " failed logins for this account in the last " + r.getWindowMinutes()
                        + " minutes. Latest attempt from IP " + e.getIpAddress() + ".",
                e.getUserEmail(), null, "/api/auth/login",
                "Keep the account locked, confirm with the user, block the source IP at the firewall, and force a password reset if the attempts continue.",
                e.isSimulated(), e.getId(), r.getWindowMinutes()));
        if (res.created()) {
            derived(e, EventType.BRUTE_FORCE_DETECTED, r.getSeverity(), e.getUserEmail(),
                    failures + " failed logins within " + r.getWindowMinutes() + " minutes");
            bumpRisk(e.getUserEmail(), 20);
        }
    }

    private void checkCredentialStuffing(SecurityEvent e) {
        DetectionRule r = rules.get(RuleService.CREDENTIAL_STUFFING);
        if (!r.isEnabled() || e.getIpAddress() == null || e.getEventType() != EventType.LOGIN_FAILURE) return;
        long accounts = events.countDistinctEmailsByTypeAndIp(EventType.LOGIN_FAILURE, e.getIpAddress(), windowStart(r));
        if (accounts < r.getThreshold()) return;
        var res = alerts.raise(new AlertSpec(r.getRuleKey(), r.getSeverity(),
                "Credential stuffing from " + e.getIpAddress(),
                "One IP address failed logins on " + accounts + " different accounts in " + r.getWindowMinutes()
                        + " minutes. This matches credential stuffing or password spraying.",
                null, e.getIpAddress(), "/api/auth/login",
                "Block the IP address, review the targeted accounts, enforce MFA for all users, and check for leaked credential lists.",
                e.isSimulated(), e.getId(), r.getWindowMinutes()));
        if (res.created()) {
            derived(e, EventType.CREDENTIAL_STUFFING_DETECTED, r.getSeverity(), null,
                    accounts + " different accounts targeted from " + e.getIpAddress());
        }
    }

    private void checkTokenAbuse(SecurityEvent e) {
        DetectionRule r = rules.get(RuleService.TOKEN_ABUSE);
        if (!r.isEnabled()) return;
        if (e.getEventType() == EventType.REVOKED_SESSION_USE && e.getUserEmail() != null) {
            alerts.raise(new AlertSpec(r.getRuleKey(), Severity.HIGH,
                    "Revoked session reused for " + e.getUserEmail(),
                    "A token from a revoked or logged-out session was used again. This can mean the token was stolen (session hijacking).",
                    e.getUserEmail(), e.getIpAddress(), e.getResource(),
                    "Revoke all sessions of this user, reset the password, and check the device used from IP " + e.getIpAddress() + ".",
                    e.isSimulated(), e.getId(), r.getWindowMinutes()));
            bumpRisk(e.getUserEmail(), 10);
        }
        long bad = events.countByEventTypeInAndIpAddressAndCreatedAtAfter(TOKEN_PROBLEMS, e.getIpAddress(), windowStart(r));
        if (bad < r.getThreshold()) return;
        var res = alerts.raise(new AlertSpec(r.getRuleKey(), r.getSeverity(),
                "Token abuse from " + e.getIpAddress(),
                bad + " invalid, expired or revoked tokens were sent from this IP in " + r.getWindowMinutes() + " minutes.",
                null, e.getIpAddress(), e.getResource(),
                "Block the IP address and review which accounts the tokens belonged to. Forged tokens may indicate an attempt to bypass authentication.",
                e.isSimulated(), e.getId(), r.getWindowMinutes()));
        if (res.created()) {
            derived(e, EventType.TOKEN_ABUSE_DETECTED, r.getSeverity(), null, bad + " bad tokens from " + e.getIpAddress());
        }
    }

    private void checkPrivilegeEscalation(SecurityEvent e) {
        DetectionRule r = rules.get(RuleService.PRIVILEGE_ESCALATION);
        if (!r.isEnabled() || e.getUserEmail() == null) return;
        long attempts = events.countByEventTypeAndUserEmailIgnoreCaseAndCreatedAtAfter(
                EventType.PRIVILEGE_ESCALATION_ATTEMPT, e.getUserEmail(), windowStart(r));
        Severity sev = attempts >= r.getThreshold() ? Severity.CRITICAL : r.getSeverity();
        alerts.raise(new AlertSpec(r.getRuleKey(), sev,
                "Privilege escalation attempt by " + e.getUserEmail(),
                "User without admin rights tried to access " + e.getResource() + " (" + attempts
                        + " attempt(s) in " + r.getWindowMinutes() + " minutes). The request was blocked.",
                e.getUserEmail(), null, e.getResource(),
                "Confirm whether the user needs this access. If not expected, suspend the account and revoke its sessions.",
                e.isSimulated(), e.getId(), r.getWindowMinutes()));
        bumpRisk(e.getUserEmail(), 5);
    }

    private void checkFlood(SecurityEvent e) {
        DetectionRule r = rules.get(RuleService.REQUEST_FLOOD);
        if (!r.isEnabled()) return;
        alerts.raise(new AlertSpec(r.getRuleKey(), r.getSeverity(),
                "API request flood from " + e.getIpAddress(),
                e.getDetails(), e.getUserEmail(), e.getIpAddress(), e.getResource(),
                "The IP is being rate limited automatically. If traffic continues, block it at the firewall/WAF and check for scraping or DoS.",
                e.isSimulated(), e.getId(), 10));
    }

    private void checkInjection(SecurityEvent e) {
        DetectionRule r = rules.get(RuleService.INJECTION);
        if (!r.isEnabled()) return;
        boolean sql = e.getEventType() == EventType.SQL_INJECTION_ATTEMPT;
        alerts.raise(new AlertSpec(r.getRuleKey(), r.getSeverity(),
                (sql ? "SQL injection" : "Cross-site scripting (XSS)") + " attempt from " + e.getIpAddress(),
                "Malicious input was blocked at " + e.getResource() + ". " + e.getDetails(),
                e.getUserEmail(), e.getIpAddress(), e.getResource(),
                "Request was blocked. Review the source IP and user, and run an authorized OWASP ZAP scan on this endpoint.",
                e.isSimulated(), e.getId(), r.getWindowMinutes()));
        if (e.getUserEmail() != null) bumpRisk(e.getUserEmail(), 10);
    }

    private void checkPhishing(SecurityEvent e) {
        DetectionRule r = rules.get(RuleService.PHISHING);
        if (!r.isEnabled()) return;
        alerts.raise(new AlertSpec(r.getRuleKey(), r.getSeverity(),
                "Likely phishing reported by " + e.getUserEmail(),
                e.getDetails(), e.getUserEmail(), null, e.getResource(),
                "Block the domain/sender in the email gateway, warn staff, and check whether anyone entered credentials.",
                e.isSimulated(), e.getId(), r.getWindowMinutes()));
    }

    private void checkExposure(SecurityEvent e) {
        DetectionRule r = rules.get(RuleService.CREDENTIAL_EXPOSURE);
        if (!r.isEnabled() || e.getUserEmail() == null) return;
        var res = alerts.raise(new AlertSpec(r.getRuleKey(), r.getSeverity(),
                "Exposed password for " + e.getUserEmail(),
                e.getDetails(), e.getUserEmail(), null, null,
                "Ask the user to change the password now, enable MFA, and check recent logins for this account.",
                e.isSimulated(), e.getId(), r.getWindowMinutes()));
        if (res.created()) bumpRisk(e.getUserEmail(), 25);
    }

    // ---------------------------------------------------- successful login checks

    /** Runs checks on a successful login. Returns short notices shown to the user. */
    public List<String> analyzeSuccessfulLogin(User user, ClientInfo client) {
        List<String> notices = new ArrayList<>();
        try {
            // 1. Possible compromise: success after several recent failures.
            DetectionRule comp = rules.get(RuleService.ACCOUNT_COMPROMISE);
            if (comp.isEnabled()) {
                long recentFailures = events.countByEventTypeAndUserEmailIgnoreCaseAndCreatedAtAfter(
                        EventType.LOGIN_FAILURE, user.getEmail(), windowStart(comp));
                if (recentFailures >= comp.getThreshold()) {
                    SecurityEvent ev = audit.persist(EventSpec.of(EventType.POSSIBLE_ACCOUNT_COMPROMISE, comp.getSeverity(), Outcome.DETECTED)
                            .user(user.getEmail()).client(client).resource("/api/auth/login")
                            .details("Login succeeded after " + recentFailures + " recent failed attempts"));
                    alerts.raise(new AlertSpec(comp.getRuleKey(), comp.getSeverity(),
                            "Possible account compromise: " + user.getEmail(),
                            "Login succeeded from " + client.ip() + " (" + client.deviceLabel() + ") after " + recentFailures
                                    + " failed attempts. The password may have been guessed.",
                            user.getEmail(), client.ip(), "/api/auth/login",
                            "Contact the user immediately. If they did not sign in, suspend the account, revoke sessions and reset the password.",
                            client.simulated(), ev.getId(), comp.getWindowMinutes()));
                    bumpRisk(user.getEmail(), 30);
                    notices.add("We noticed several failed sign-in attempts on your account before this login.");
                }
            }

            // 2. New device.
            DetectionRule nd = rules.get(RuleService.NEW_DEVICE);
            var existing = devices.findByUserAndFingerprint(user, client.fingerprint());
            if (existing.isEmpty()) {
                boolean hasOtherDevices = devices.countByUser(user) > 0;
                KnownDevice d = new KnownDevice();
                d.setUser(user);
                d.setFingerprint(client.fingerprint());
                d.setLabel(client.deviceLabel());
                d.setLastIp(client.ip());
                devices.save(d);
                if (hasOtherDevices && nd.isEnabled()) {
                    SecurityEvent ev = audit.persist(EventSpec.of(EventType.NEW_DEVICE_LOGIN, nd.getSeverity(), Outcome.DETECTED)
                            .user(user.getEmail()).client(client).resource("/api/auth/login")
                            .details("First login from " + client.deviceLabel() + " at IP " + client.ip()));
                    alerts.raise(new AlertSpec(nd.getRuleKey(), nd.getSeverity(),
                            "New device login: " + user.getEmail(),
                            "Signed in from a new device (" + client.deviceLabel() + ") at IP " + client.ip() + ".",
                            user.getEmail(), client.ip(), "/api/auth/login",
                            "Usually harmless. If combined with other alerts, confirm with the user.",
                            client.simulated(), ev.getId(), 60));
                    notices.add("New device detected: " + client.deviceLabel() + ".");
                }
            } else {
                KnownDevice d = existing.get();
                d.setLastSeenAt(Instant.now());
                d.setLastIp(client.ip());
                devices.save(d);
            }

            // 3. Unusual time.
            DetectionRule ut = rules.get(RuleService.UNUSUAL_TIME);
            int hour = ZonedDateTime.now(zone).getHour();
            if (ut.isEnabled() && hour < ut.getThreshold()) {
                SecurityEvent ev = audit.persist(EventSpec.of(EventType.UNUSUAL_TIME_LOGIN, ut.getSeverity(), Outcome.DETECTED)
                        .user(user.getEmail()).client(client).resource("/api/auth/login")
                        .details("Login at " + hour + ":00 (" + zone + ") is outside normal hours"));
                alerts.raise(new AlertSpec(ut.getRuleKey(), ut.getSeverity(),
                        "Login at unusual time: " + user.getEmail(),
                        "Sign-in at " + hour + ":00 " + zone + " from " + client.ip() + ".",
                        user.getEmail(), null, "/api/auth/login",
                        "Check if this user normally works at night.",
                        client.simulated(), ev.getId(), 120));
            }
        } catch (Exception ex) {
            log.error("Login analysis failed", ex);
        }
        return notices;
    }

    // ---------------------------------------------------------------- helpers

    private void derived(SecurityEvent source, EventType type, Severity sev, String email, String details) {
        ClientInfo ci = new ClientInfo(source.getIpAddress(), source.getUserAgent(), "", source.isSimulated());
        audit.persist(EventSpec.of(type, sev, Outcome.DETECTED).user(email).client(ci)
                .resource(source.getResource()).details(details));
    }

    private void bumpRisk(String email, int points) {
        users.findByEmailIgnoreCase(email).ifPresent(u -> {
            u.setRiskScore(u.getRiskScore() + points);
            users.save(u);
        });
    }

    private static Instant windowStart(DetectionRule r) {
        return Instant.now().minus(Duration.ofMinutes(Math.max(r.getWindowMinutes(), 1)));
    }
}
