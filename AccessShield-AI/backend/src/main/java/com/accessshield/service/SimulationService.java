package com.accessshield.service;

import com.accessshield.detection.RuleService;
import com.accessshield.detection.SecurityMonitor;
import com.accessshield.exception.ApiException;
import com.accessshield.model.*;
import com.accessshield.repository.AlertRepository;
import com.accessshield.repository.SecurityEventRepository;
import com.accessshield.repository.SimulationRunRepository;
import com.accessshield.repository.UserRepository;
import com.accessshield.security.ClientInfo;
import com.accessshield.security.JwtService;
import com.accessshield.security.RateLimitFilter;
import com.accessshield.security.SimulationKeyHolder;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.*;

/**
 * Attack Simulation Laboratory.
 * Sends REAL HTTP requests to this same AccessShield server (localhost only), through the full
 * security filter chain, using internal lab accounts and reserved documentation IP addresses
 * (203.0.113.0/24, RFC 5737). Nothing is ever sent to external systems or real users.
 * Lab traffic is tagged with a secret header so all resulting events/alerts are marked "simulated".
 */
@Service
public class SimulationService {

    public static final String SIM_EMPLOYEE = "sim.employee@accessshield.lab";
    public static final String SIM_TARGET = "sim.target@accessshield.lab";

    public record Step(String name, String request, String expected, int actualStatus, boolean passed, String note) {
    }

    public record Scenario(String key, String name, String description, String category) {
    }

    public static final List<Scenario> SCENARIOS = List.of(
            new Scenario("BRUTE_FORCE", "Brute-force login", "Repeated wrong passwords against one lab account until it locks.", "Authentication"),
            new Scenario("CREDENTIAL_STUFFING", "Credential stuffing", "One IP tries leaked credentials on many different accounts.", "Authentication"),
            new Scenario("PRIVILEGE_ESCALATION", "Employee accessing admin resources", "A lab employee account calls admin-only APIs.", "Access control"),
            new Scenario("INVALID_JWT", "Forged / tampered JWT", "Tokens signed with a wrong key, 'alg:none' and modified tokens.", "Tokens"),
            new Scenario("EXPIRED_JWT", "Expired and revoked tokens", "An expired token and a token from a logged-out session.", "Tokens"),
            new Scenario("API_FLOOD", "Suspicious API request flood", "Burst of requests above the rate limit from one IP.", "API protection"),
            new Scenario("SQL_INJECTION", "SQL injection test inputs", "Safe, well-known SQL injection strings in login and search.", "Input validation"),
            new Scenario("XSS", "XSS test inputs", "Safe, well-known script injection strings in a form.", "Input validation"),
            new Scenario("FULL_SUITE", "Run all scenarios", "Runs every scenario above one after another.", "All"));

    private final Environment env;
    private final SimulationKeyHolder keyHolder;
    private final JwtService jwt;
    private final SessionService sessions;
    private final UserRepository users;
    private final RuleService rules;
    private final RateLimitFilter rateLimitFilter;
    private final SecurityEventRepository events;
    private final AlertRepository alerts;
    private final SimulationRunRepository runs;
    private final SecurityMonitor monitor;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    public SimulationService(Environment env, SimulationKeyHolder keyHolder, JwtService jwt, SessionService sessions,
                             UserRepository users, RuleService rules, RateLimitFilter rateLimitFilter,
                             SecurityEventRepository events, AlertRepository alerts, SimulationRunRepository runs,
                             SecurityMonitor monitor) {
        this.env = env;
        this.keyHolder = keyHolder;
        this.jwt = jwt;
        this.sessions = sessions;
        this.users = users;
        this.rules = rules;
        this.rateLimitFilter = rateLimitFilter;
        this.events = events;
        this.alerts = alerts;
        this.runs = runs;
        this.monitor = monitor;
    }

    public synchronized Map<String, Object> run(String scenarioKey, String startedBy) {
        String key = scenarioKey == null ? "" : scenarioKey.toUpperCase(Locale.ROOT);
        if (SCENARIOS.stream().noneMatch(s -> s.key().equals(key))) {
            throw ApiException.badRequest("Unknown scenario.");
        }
        Instant start = Instant.now().minusMillis(5);
        List<Step> steps = new ArrayList<>();
        List<String> keys = key.equals("FULL_SUITE")
                ? SCENARIOS.stream().map(Scenario::key).filter(k -> !k.equals("FULL_SUITE")).toList()
                : List.of(key);
        for (String k : keys) {
            switch (k) {
                case "BRUTE_FORCE" -> bruteForce(steps);
                case "CREDENTIAL_STUFFING" -> credentialStuffing(steps);
                case "PRIVILEGE_ESCALATION" -> privilegeEscalation(steps);
                case "INVALID_JWT" -> invalidJwt(steps);
                case "EXPIRED_JWT" -> expiredJwt(steps);
                case "API_FLOOD" -> apiFlood(steps);
                case "SQL_INJECTION" -> sqlInjection(steps);
                case "XSS" -> xss(steps);
                default -> { }
            }
        }

        long eventsGenerated = events.countBySimulatedTrueAndCreatedAtAfter(start);
        long alertsGenerated = alerts.countBySimulatedTrueAndCreatedAtAfter(start);
        int sent = steps.stream().mapToInt(s -> s.name().startsWith("Flood") ? parseCount(s.note()) : 1).sum();
        int blocked = (int) steps.stream().filter(s -> s.actualStatus() >= 400).count();
        boolean passed = steps.stream().allMatch(Step::passed);
        String summary = (passed ? "PASSED" : "ATTENTION") + ": " + steps.stream().filter(Step::passed).count() + "/"
                + steps.size() + " checks behaved as expected. " + eventsGenerated + " events recorded, "
                + alertsGenerated + " new alert(s) raised.";

        SimulationRun run = new SimulationRun();
        run.setScenario(key);
        run.setStartedBy(startedBy);
        run.setStartedAt(start);
        run.setFinishedAt(Instant.now());
        run.setPassed(passed);
        run.setRequestsSent(sent);
        run.setRequestsBlocked(blocked);
        run.setEventsGenerated((int) eventsGenerated);
        run.setAlertsGenerated((int) alertsGenerated);
        run.setSummary(summary);
        runs.save(run);

        monitor.record(EventSpec.of(EventType.SIMULATION_RUN, Severity.LOW, Outcome.INFO)
                .user(startedBy).client(ClientInfo.system(true)).resource("/api/simulation/run")
                .details("Scenario " + key + ": " + summary));

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("runId", run.getId());
        result.put("scenario", key);
        result.put("passed", passed);
        result.put("summary", summary);
        result.put("requestsSent", sent);
        result.put("eventsGenerated", eventsGenerated);
        result.put("alertsGenerated", alertsGenerated);
        result.put("steps", steps);
        result.put("startedAt", start);
        result.put("finishedAt", run.getFinishedAt());
        return result;
    }

    public List<SimulationRun> history() {
        return runs.findTop30ByOrderByIdDesc();
    }

    // -------------------------------------------------------------- scenarios

    private void bruteForce(List<Step> steps) {
        String ip = "203.0.113.25";
        User target = resetLabAccount(SIM_TARGET);
        int lockAt = rules.get(RuleService.ACCOUNT_LOCKOUT).getThreshold();
        boolean lockEnabled = rules.enabled(RuleService.ACCOUNT_LOCKOUT);
        int attempts = Math.max(lockAt, rules.get(RuleService.BRUTE_FORCE).getThreshold()) + 1;
        for (int i = 1; i <= attempts; i++) {
            String body = json("email", target.getEmail(), "password", "WrongGuess" + i + "!x");
            int status = send("POST", "/api/auth/login", body, null, ip);
            boolean shouldBeLocked = lockEnabled && i >= lockAt;
            int expected = shouldBeLocked ? 423 : 401;
            steps.add(new Step("Brute force attempt " + i, "POST /api/auth/login (wrong password)",
                    expected + (shouldBeLocked ? " Locked" : " Unauthorized"), status, status == expected,
                    shouldBeLocked ? "Account lockout is active" : "Wrong password rejected"));
        }
    }

    private void credentialStuffing(List<Step> steps) {
        String ip = "203.0.113.77";
        int n = rules.get(RuleService.CREDENTIAL_STUFFING).getThreshold() + 1;
        for (int i = 1; i <= n; i++) {
            String email = "leaked.user" + i + "@victim-corp.example";
            int status = send("POST", "/api/auth/login", json("email", email, "password", "Summer2024!"), null, ip);
            steps.add(new Step("Stuffing attempt " + i, "POST /api/auth/login as " + email, "401 Unauthorized",
                    status, status == 401, "Unknown/leaked credential rejected"));
        }
    }

    private void privilegeEscalation(List<Step> steps) {
        String ip = "203.0.113.40";
        User emp = resetLabAccount(SIM_EMPLOYEE);
        UserSession s = sessions.create(emp, new ClientInfo(ip, "AccessShield-Sim/1.0", "sim", true), Duration.ofMinutes(5));
        String token = jwt.createAccessToken(emp, s.getId(), s.getExpiresAt());
        int ok = send("GET", "/api/resources/employee/handbook", null, token, ip);
        steps.add(new Step("Allowed resource", "GET /api/resources/employee/handbook", "200 OK", ok, ok == 200,
                "Employees may read employee resources"));
        for (String path : List.of("/api/admin/users", "/api/admin/dashboard", "/api/resources/admin/finance-report", "/api/admin/rules")) {
            int st = send("GET", path, null, token, ip);
            steps.add(new Step("Admin resource", "GET " + path + " as EMPLOYEE", "403 Forbidden", st, st == 403,
                    "Role-based access control blocked the request"));
        }
        sessions.revoke(s.getId(), "Simulation finished");
    }

    private void invalidJwt(List<Step> steps) {
        String ip = "203.0.113.50";
        User emp = resetLabAccount(SIM_EMPLOYEE);
        byte[] fakeKey = new byte[64];
        new SecureRandom().nextBytes(fakeKey);
        String forged = Jwts.builder().subject(emp.getEmail()).claim("role", "ADMIN").claim("typ", "access")
                .issuer("accessshield-ai").id(UUID.randomUUID().toString())
                .expiration(Date.from(Instant.now().plusSeconds(600))).signWith(Keys.hmacShaKeyFor(fakeKey)).compact();
        String header = b64("{\"alg\":\"none\",\"typ\":\"JWT\"}");
        String payload = b64("{\"sub\":\"" + emp.getEmail() + "\",\"role\":\"ADMIN\",\"typ\":\"access\",\"iss\":\"accessshield-ai\"}");
        String algNone = header + "." + payload + ".";

        UserSession s = sessions.create(emp, new ClientInfo(ip, "AccessShield-Sim/1.0", "sim", true), Duration.ofMinutes(5));
        String real = jwt.createAccessToken(emp, s.getId(), s.getExpiresAt());
        String[] parts = real.split("\\.");
        String tampered = parts[0] + "." + b64(new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8)
                .replace("\"EMPLOYEE\"", "\"ADMIN\"")) + "." + parts[2];

        Map<String, String> tokens = new LinkedHashMap<>();
        tokens.put("Token signed with attacker's key (role=ADMIN)", forged);
        tokens.put("'alg: none' unsigned token", algNone);
        tokens.put("Real token with payload changed to ADMIN", tampered);
        tokens.put("Random garbage token", "abc.def.ghi");
        tokens.put("MFA step token used as access token", jwt.createMfaToken(emp));
        for (Map.Entry<String, String> t : tokens.entrySet()) {
            int st = send("GET", "/api/admin/users", null, t.getValue(), ip);
            steps.add(new Step(t.getKey(), "GET /api/admin/users", "401 Unauthorized", st, st == 401,
                    "Signature validation rejected the token"));
        }
        sessions.revoke(s.getId(), "Simulation finished");
    }

    private void expiredJwt(List<Step> steps) {
        String ip = "203.0.113.60";
        User emp = resetLabAccount(SIM_EMPLOYEE);
        UserSession s = sessions.create(emp, new ClientInfo(ip, "AccessShield-Sim/1.0", "sim", true), Duration.ofMinutes(5));
        String expired = jwt.createExpiredTokenForSimulation(emp, s.getId());
        int st1 = send("GET", "/api/me", null, expired, ip);
        steps.add(new Step("Expired JWT", "GET /api/me with token expired 90 min ago", "401 Unauthorized", st1, st1 == 401,
                "Expiry check rejected the token"));

        String valid = jwt.createAccessToken(emp, s.getId(), s.getExpiresAt());
        int st2 = send("GET", "/api/me", null, valid, ip);
        steps.add(new Step("Valid token before logout", "GET /api/me", "200 OK", st2, st2 == 200, "Normal access works"));
        sessions.revoke(s.getId(), "Simulated logout");
        int st3 = send("GET", "/api/me", null, valid, ip);
        steps.add(new Step("Reuse token after logout", "GET /api/me with revoked session token", "401 Unauthorized", st3, st3 == 401,
                "Session revocation works even though the JWT itself is not expired (stolen token protection)"));
    }

    private void apiFlood(List<Step> steps) {
        String ip = "203.0.113.90";
        rateLimitFilter.reset(ip);
        DetectionRule rule = rules.get(RuleService.REQUEST_FLOOD);
        if (!rule.isEnabled()) {
            steps.add(new Step("Flood", "-", "Rule enabled", 0, false, "REQUEST_FLOOD rule is disabled in Security Settings"));
            return;
        }
        int total = Math.min(rule.getThreshold() + 15, 1000);
        int ok = 0, limited = 0, firstLimitedAt = -1;
        for (int i = 1; i <= total; i++) {
            int st = send("GET", "/api/public/health", null, null, ip);
            if (st == 429) {
                limited++;
                if (firstLimitedAt < 0) firstLimitedAt = i;
            } else {
                ok++;
            }
        }
        steps.add(new Step("Flood burst", "GET /api/public/health x " + total, "Requests above " + rule.getThreshold() + " get 429",
                limited > 0 ? 429 : 200, limited > 0 && firstLimitedAt == rule.getThreshold() + 1,
                total + " sent: " + ok + " allowed, " + limited + " blocked (first block at request #" + firstLimitedAt + ")"));
        rateLimitFilter.reset(ip);
    }

    private void sqlInjection(List<Step> steps) {
        String ip = "203.0.113.110";
        User emp = resetLabAccount(SIM_EMPLOYEE);
        UserSession s = sessions.create(emp, new ClientInfo(ip, "AccessShield-Sim/1.0", "sim", true), Duration.ofMinutes(5));
        String token = jwt.createAccessToken(emp, s.getId(), s.getExpiresAt());

        int st = send("POST", "/api/auth/login", json("email", "admin@accessshield.local' OR '1'='1", "password", "anything"), null, ip);
        steps.add(new Step("Login bypass", "POST /api/auth/login email = admin' OR '1'='1", "400 Blocked", st, st == 400, "Tautology signature"));
        st = send("POST", "/api/auth/login", json("email", "admin@accessshield.local'--", "password", "x"), null, ip);
        steps.add(new Step("Comment bypass", "POST /api/auth/login email = admin'--", "400 Blocked", st, st == 400, "Comment terminator signature"));
        for (String q : List.of("' UNION SELECT email, password_hash FROM users --", "1; DROP TABLE users", "1' AND SLEEP(5)-- -")) {
            st = send("GET", "/api/resources/search?q=" + URLEncoder.encode(q, StandardCharsets.UTF_8), null, token, ip);
            steps.add(new Step("Search injection", "GET /api/resources/search?q=" + q, "400 Blocked", st, st == 400, "Query parameter inspected"));
        }
        st = send("GET", "/api/resources/search?q=" + URLEncoder.encode("security policy", StandardCharsets.UTF_8), null, token, ip);
        steps.add(new Step("Normal search (control)", "GET /api/resources/search?q=security policy", "200 OK", st, st == 200,
                "Normal input is not blocked (no false positive)"));
        sessions.revoke(s.getId(), "Simulation finished");
    }

    private void xss(List<Step> steps) {
        String ip = "203.0.113.120";
        List<String> payloads = List.of("<script>alert('xss')</script>", "<img src=x onerror=alert(1)>",
                "<svg/onload=alert(document.cookie)>", "Click here: javascript:alert(1)", "<iframe src=\"https://example.com\"></iframe>");
        for (String p : payloads) {
            String body = json("name", "Lab Tester", "email", "lab@accessshield.lab", "topic", "Support", "message", "Hello team, " + p);
            int st = send("POST", "/api/public/contact", body, null, ip);
            steps.add(new Step("XSS payload", "POST /api/public/contact message contains " + p, "400 Blocked", st, st == 400,
                    "Script signature detected"));
        }
        String okBody = json("name", "Lab Tester", "email", "lab@accessshield.lab", "topic", "Support",
                "message", "Hello team, this is a normal message from the simulation lab (control test).");
        int st = send("POST", "/api/public/contact", okBody, null, ip);
        steps.add(new Step("Normal message (control)", "POST /api/public/contact with plain text", "201 Created", st, st == 201,
                "Normal input is not blocked (no false positive)"));
    }

    // ---------------------------------------------------------------- helpers

    private User resetLabAccount(String email) {
        User u = users.findByEmailIgnoreCase(email)
                .orElseThrow(() -> new IllegalStateException("Lab account missing: " + email));
        u.setStatus(AccountStatus.ACTIVE);
        u.setFailedAttempts(0);
        u.setLockedUntil(null);
        return users.save(u);
    }

    private int send(String method, String path, String jsonBody, String bearer, String simulatedIp) {
        String port = env.getProperty("local.server.port", env.getProperty("server.port", "8080"));
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .timeout(Duration.ofSeconds(15))
                .header(SimulationKeyHolder.KEY_HEADER, keyHolder.key())
                .header(SimulationKeyHolder.IP_HEADER, simulatedIp)
                .header("User-Agent", "AccessShield-Sim/1.0 (Attack Simulation Lab)");
        if (bearer != null) b.header("Authorization", "Bearer " + bearer);
        if (jsonBody != null) {
            b.header("Content-Type", "application/json").method(method, HttpRequest.BodyPublishers.ofString(jsonBody));
        } else {
            b.method(method, HttpRequest.BodyPublishers.noBody());
        }
        try {
            return http.send(b.build(), HttpResponse.BodyHandlers.discarding()).statusCode();
        } catch (Exception e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            return 0;
        }
    }

    private static String json(String... kv) {
        StringBuilder sb = new StringBuilder("{");
        for (int i = 0; i < kv.length; i += 2) {
            if (i > 0) sb.append(',');
            sb.append('"').append(esc(kv[i])).append("\":\"").append(esc(kv[i + 1])).append('"');
        }
        return sb.append('}').toString();
    }

    private static String esc(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static String b64(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static int parseCount(String note) {
        try {
            return Integer.parseInt(note.substring(0, note.indexOf(' ')));
        } catch (Exception e) {
            return 1;
        }
    }
}
