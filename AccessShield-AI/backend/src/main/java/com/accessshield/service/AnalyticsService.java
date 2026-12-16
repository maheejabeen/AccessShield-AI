package com.accessshield.service;

import com.accessshield.dto.UserDto;
import com.accessshield.exception.ApiException;
import com.accessshield.model.*;
import com.accessshield.repository.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.*;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.*;
import java.util.stream.Collectors;

/** Builds dashboard statistics and daily / weekly / monthly security reports. */
@Service
public class AnalyticsService {

    private static final Set<EventType> FAILURES = Set.of(EventType.LOGIN_FAILURE, EventType.MFA_FAILURE);

    private final SecurityEventRepository events;
    private final AlertRepository alerts;
    private final UserRepository users;
    private final UserSessionRepository sessions;
    private final ZoneId zone;

    public AnalyticsService(SecurityEventRepository events, AlertRepository alerts, UserRepository users,
                            UserSessionRepository sessions, @Value("${app.detection.timezone:Asia/Kolkata}") String zone) {
        this.events = events;
        this.alerts = alerts;
        this.users = users;
        this.sessions = sessions;
        this.zone = ZoneId.of(zone);
    }

    public Map<String, Object> dashboard(int days, boolean includeSimulated) {
        int d = Math.min(Math.max(days, 1), 90);
        Instant from = Instant.now().minus(Duration.ofDays(d));
        List<SecurityEvent> range = events.findBetween(from, Instant.now().plusSeconds(1), includeSimulated);

        Map<String, Object> m = new LinkedHashMap<>();
        m.put("rangeDays", d);
        m.put("includeSimulated", includeSimulated);
        m.put("totalUsers", users.countBySystemAccountFalse());
        m.put("lockedUsers", users.countBySystemAccountFalseAndStatus(AccountStatus.LOCKED));
        m.put("suspendedUsers", users.countBySystemAccountFalseAndStatus(AccountStatus.SUSPENDED));
        m.put("successfulLogins", range.stream().filter(e -> e.getEventType() == EventType.LOGIN_SUCCESS).count());
        m.put("failedLogins", range.stream().filter(e -> FAILURES.contains(e.getEventType())).count());
        m.put("suspiciousActivities", range.stream()
                .filter(e -> e.getSeverity() == Severity.HIGH || e.getSeverity() == Severity.CRITICAL || e.getOutcome() == Outcome.DETECTED)
                .count());
        m.put("blockedAttempts", range.stream().filter(e -> e.getOutcome() == Outcome.BLOCKED).count());
        m.put("activeSessions", sessions.countActive(Instant.now()));
        m.put("openAlerts", alerts.countByStatus(AlertStatus.OPEN));

        List<UserDto> highRisk = users.findBySystemAccountFalseAndRiskScoreGreaterThanEqualOrderByRiskScoreDesc(40)
                .stream().limit(10).map(UserDto::from).toList();
        m.put("highRiskAccounts", highRisk.size());
        m.put("highRiskAccountList", highRisk);

        Map<String, Long> sev = new LinkedHashMap<>();
        for (Severity s : Severity.values()) sev.put(s.name(), 0L);
        for (Object[] row : alerts.countBySeverity(from, includeSimulated)) sev.put(row[0].toString(), (Long) row[1]);
        m.put("alertSeverityDistribution", sev);

        m.put("loginTrend", dailyTrend(range, d));
        m.put("eventTypeBreakdown", topCounts(range.stream().map(e -> e.getEventType().name()), 10));
        m.put("topSourceIps", topCounts(range.stream().filter(e -> e.getOutcome() == Outcome.BLOCKED).map(SecurityEvent::getIpAddress), 5));
        m.put("recentIncidents", includeSimulated ? alerts.findTop10ByOrderByLastSeenAtDesc() : alerts.findTop10BySimulatedFalseOrderByLastSeenAtDesc());
        return m;
    }

    public Map<String, Object> report(String period, boolean includeSimulated) {
        String p = period == null ? "WEEKLY" : period.toUpperCase(Locale.ROOT);
        Duration span = switch (p) {
            case "DAILY" -> Duration.ofDays(1);
            case "WEEKLY" -> Duration.ofDays(7);
            case "MONTHLY" -> Duration.ofDays(30);
            default -> throw ApiException.badRequest("Period must be DAILY, WEEKLY or MONTHLY.");
        };
        Instant to = Instant.now();
        Instant from = to.minus(span);
        List<SecurityEvent> range = events.findBetween(from, to.plusSeconds(1), includeSimulated);

        Map<String, Object> r = new LinkedHashMap<>();
        r.put("period", p);
        r.put("from", from);
        r.put("to", to);
        r.put("generatedAt", Instant.now());
        r.put("includeSimulated", includeSimulated);
        r.put("totalEvents", range.size());

        long success = range.stream().filter(e -> e.getEventType() == EventType.LOGIN_SUCCESS).count();
        long failed = range.stream().filter(e -> FAILURES.contains(e.getEventType())).count();
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("successfulLogins", success);
        summary.put("failedLogins", failed);
        summary.put("loginFailureRate", success + failed == 0 ? 0 : Math.round(failed * 1000.0 / (success + failed)) / 10.0);
        summary.put("blockedRequests", range.stream().filter(e -> e.getOutcome() == Outcome.BLOCKED).count());
        summary.put("detections", range.stream().filter(e -> e.getOutcome() == Outcome.DETECTED).count());
        summary.put("accountsLocked", range.stream().filter(e -> e.getEventType() == EventType.ACCOUNT_LOCKED).count());
        summary.put("alertsRaised", alerts.countCreatedBetween(from, to.plusSeconds(1), includeSimulated));
        summary.put("alertsResolved", alerts.countResolvedBetween(from, to.plusSeconds(1), includeSimulated));
        long totalUsers = users.countBySystemAccountFalse();
        long mfaUsers = users.findAll().stream().filter(u -> !u.isSystemAccount() && u.isMfaEnabled()).count();
        summary.put("mfaAdoptionPercent", totalUsers == 0 ? 0 : Math.round(mfaUsers * 1000.0 / totalUsers) / 10.0);
        r.put("summary", summary);

        r.put("bySeverity", topCounts(range.stream().map(e -> e.getSeverity().name()), 10));
        r.put("byEventType", topCounts(range.stream().map(e -> e.getEventType().name()), 40));
        r.put("topTargetedAccounts", topCounts(range.stream()
                .filter(e -> FAILURES.contains(e.getEventType()) || e.getEventType() == EventType.PRIVILEGE_ESCALATION_ATTEMPT)
                .map(SecurityEvent::getUserEmail).filter(Objects::nonNull), 10));
        r.put("topBlockedSources", topCounts(range.stream().filter(e -> e.getOutcome() == Outcome.BLOCKED)
                .map(SecurityEvent::getIpAddress).filter(Objects::nonNull), 10));
        r.put("trend", p.equals("DAILY") ? hourlyTrend(range) : dailyTrend(range, (int) span.toDays()));
        r.put("recommendations", recommendations(range, summary));
        return r;
    }

    public String exportCsv(int days, boolean includeSimulated) {
        Instant from = Instant.now().minus(Duration.ofDays(Math.min(Math.max(days, 1), 365)));
        StringBuilder sb = new StringBuilder("id,timestamp,event_type,severity,outcome,user,ip,resource,details,simulated,hash\n");
        for (SecurityEvent e : events.findBetween(from, Instant.now().plusSeconds(1), includeSimulated)) {
            sb.append(e.getId()).append(',')
                    .append(e.getCreatedAt()).append(',')
                    .append(e.getEventType()).append(',')
                    .append(e.getSeverity()).append(',')
                    .append(e.getOutcome()).append(',')
                    .append(csv(e.getUserEmail())).append(',')
                    .append(csv(e.getIpAddress())).append(',')
                    .append(csv(e.getResource())).append(',')
                    .append(csv(e.getDetails())).append(',')
                    .append(e.isSimulated()).append(',')
                    .append(e.getHash()).append('\n');
        }
        return sb.toString();
    }

    // ------------------------------------------------------------------ helpers

    private List<Map<String, Object>> dailyTrend(List<SecurityEvent> range, int days) {
        LocalDate today = LocalDate.now(zone);
        Map<LocalDate, long[]> buckets = new LinkedHashMap<>();
        for (int i = days - 1; i >= 0; i--) buckets.put(today.minusDays(i), new long[4]);
        for (SecurityEvent e : range) {
            long[] b = buckets.get(e.getCreatedAt().atZone(zone).toLocalDate());
            if (b != null) count(b, e);
        }
        DateTimeFormatter f = DateTimeFormatter.ofPattern("dd MMM");
        return buckets.entrySet().stream().map(en -> point(en.getKey().format(f), en.getValue())).toList();
    }

    private List<Map<String, Object>> hourlyTrend(List<SecurityEvent> range) {
        ZonedDateTime now = ZonedDateTime.now(zone).truncatedTo(ChronoUnit.HOURS);
        Map<ZonedDateTime, long[]> buckets = new LinkedHashMap<>();
        for (int i = 23; i >= 0; i--) buckets.put(now.minusHours(i), new long[4]);
        for (SecurityEvent e : range) {
            long[] b = buckets.get(e.getCreatedAt().atZone(zone).truncatedTo(ChronoUnit.HOURS));
            if (b != null) count(b, e);
        }
        DateTimeFormatter f = DateTimeFormatter.ofPattern("HH:00");
        return buckets.entrySet().stream().map(en -> point(en.getKey().format(f), en.getValue())).toList();
    }

    private static void count(long[] b, SecurityEvent e) {
        if (e.getEventType() == EventType.LOGIN_SUCCESS) b[0]++;
        if (FAILURES.contains(e.getEventType())) b[1]++;
        if (e.getOutcome() == Outcome.BLOCKED) b[2]++;
        if (e.getOutcome() == Outcome.DETECTED || e.getSeverity().ordinal() >= Severity.HIGH.ordinal()) b[3]++;
    }

    private static Map<String, Object> point(String label, long[] b) {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("label", label);
        p.put("success", b[0]);
        p.put("failed", b[1]);
        p.put("blocked", b[2]);
        p.put("threats", b[3]);
        return p;
    }

    private static List<Map<String, Object>> topCounts(java.util.stream.Stream<String> values, int limit) {
        return values.filter(Objects::nonNull)
                .collect(Collectors.groupingBy(v -> v, Collectors.counting()))
                .entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .limit(limit)
                .map(e -> {
                    Map<String, Object> x = new LinkedHashMap<>();
                    x.put("name", e.getKey());
                    x.put("count", e.getValue());
                    return x;
                }).toList();
    }

    private static List<String> recommendations(List<SecurityEvent> range, Map<String, Object> summary) {
        List<String> rec = new ArrayList<>();
        Map<EventType, Long> c = range.stream().collect(Collectors.groupingBy(SecurityEvent::getEventType, Collectors.counting()));
        if (c.getOrDefault(EventType.BRUTE_FORCE_DETECTED, 0L) + c.getOrDefault(EventType.CREDENTIAL_STUFFING_DETECTED, 0L) > 0)
            rec.add("Password attacks were detected. Make MFA mandatory for all accounts and block the reported source IPs.");
        if (((Number) summary.get("mfaAdoptionPercent")).doubleValue() < 80)
            rec.add("MFA adoption is " + summary.get("mfaAdoptionPercent") + "%. Target at least 80-100%.");
        if (c.getOrDefault(EventType.PRIVILEGE_ESCALATION_ATTEMPT, 0L) > 0)
            rec.add("Users attempted to access admin resources. Review their roles and confirm the attempts with their managers.");
        if (c.getOrDefault(EventType.SQL_INJECTION_ATTEMPT, 0L) + c.getOrDefault(EventType.XSS_ATTEMPT, 0L) > 0)
            rec.add("Injection payloads were blocked. Run an authorized OWASP ZAP scan and review the targeted endpoints.");
        if (c.getOrDefault(EventType.REVOKED_SESSION_USE, 0L) + c.getOrDefault(EventType.TOKEN_ABUSE_DETECTED, 0L) > 0)
            rec.add("Revoked or forged tokens were used. Check for stolen tokens and consider shorter token lifetimes.");
        if (c.getOrDefault(EventType.CREDENTIAL_EXPOSURE, 0L) > 0)
            rec.add("Some users reported breached passwords. Make sure they changed them and enabled MFA.");
        if (c.getOrDefault(EventType.PHISHING_DETECTED, 0L) > 0)
            rec.add("Phishing content was reported. Block the domains in the email gateway and run awareness training.");
        if (rec.isEmpty()) rec.add("No major threats in this period. Keep monitoring and review detection thresholds monthly.");
        return rec;
    }

    private static String csv(String v) {
        if (v == null) return "";
        String s = v;
        // Prevent CSV/formula injection when the file is opened in Excel.
        if (!s.isEmpty() && "=+-@\t\r".indexOf(s.charAt(0)) >= 0) s = "'" + s;
        return "\"" + s.replace("\"", "\"\"").replace("\n", " ") + "\"";
    }
}
