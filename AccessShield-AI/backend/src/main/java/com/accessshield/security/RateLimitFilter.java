package com.accessshield.security;

import com.accessshield.detection.RuleService;
import com.accessshield.detection.SecurityMonitor;
import com.accessshield.model.DetectionRule;
import com.accessshield.model.EventType;
import com.accessshield.model.Outcome;
import com.accessshield.service.EventSpec;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Sliding-window rate limiter per client IP.
 *  - General API limit comes from the REQUEST_FLOOD rule (default 120 requests / minute).
 *  - Login/register have a fixed stricter limit (20 / minute) to slow down password guessing.
 * In a multi-server deployment this in-memory store should be replaced with Redis.
 */
public class RateLimitFilter extends OncePerRequestFilter {

    private static final int AUTH_LIMIT_PER_MINUTE = 20;

    private final RuleService rules;
    private final SecurityMonitor monitor;
    private final Map<String, Deque<Long>> windows = new ConcurrentHashMap<>();
    private final Map<String, Long> lastReported = new ConcurrentHashMap<>();

    public RateLimitFilter(RuleService rules, SecurityMonitor monitor) {
        this.rules = rules;
        this.monitor = monitor;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return "OPTIONS".equalsIgnoreCase(request.getMethod()) || !request.getRequestURI().startsWith("/api/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        ClientInfo client = ClientInfo.of(request);
        String path = request.getRequestURI();
        long now = System.currentTimeMillis();

        boolean authPath = path.equals("/api/auth/login") || path.equals("/api/auth/register") || path.equals("/api/auth/mfa/verify");
        if (authPath && !allow("auth:" + client.ip(), AUTH_LIMIT_PER_MINUTE, 60_000L, now)) {
            reject(request, response, client, "Login rate limit exceeded: more than " + AUTH_LIMIT_PER_MINUTE
                    + " authentication requests per minute", now);
            return;
        }

        DetectionRule rule = rules.get(RuleService.REQUEST_FLOOD);
        if (rule.isEnabled()) {
            long windowMs = Math.max(rule.getWindowMinutes(), 1) * 60_000L;
            if (!allow("api:" + client.ip(), rule.getThreshold(), windowMs, now)) {
                reject(request, response, client, "More than " + rule.getThreshold() + " API requests in "
                        + Math.max(rule.getWindowMinutes(), 1) + " minute(s)", now);
                return;
            }
        }
        chain.doFilter(request, response);
    }

    private boolean allow(String key, int limit, long windowMs, long now) {
        Deque<Long> q = windows.computeIfAbsent(key, k -> new ArrayDeque<>());
        synchronized (q) {
            while (!q.isEmpty() && q.peekFirst() <= now - windowMs) {
                q.pollFirst();
            }
            if (q.size() >= limit) {
                return false;
            }
            q.addLast(now);
            return true;
        }
    }

    private void reject(HttpServletRequest request, HttpServletResponse response, ClientInfo client, String reason, long now)
            throws IOException {
        // Record at most one event per IP every 30 seconds so a flood does not flood the audit log too.
        Long last = lastReported.get(client.ip());
        if (last == null || now - last > 30_000L) {
            lastReported.put(client.ip(), now);
            monitor.record(EventSpec.of(EventType.RATE_LIMIT_EXCEEDED, rules.get(RuleService.REQUEST_FLOOD).getSeverity(), Outcome.BLOCKED)
                    .client(client).resource(request.getMethod() + " " + request.getRequestURI()).details(reason));
        }
        response.setHeader("Retry-After", "60");
        JsonResponses.write(response, 429, "RATE_LIMITED", "Too many requests. Please wait a minute and try again.");
    }

    /** Called by a scheduler to free memory. */
    public void cleanup() {
        long cutoff = System.currentTimeMillis() - 60 * 60_000L;
        windows.entrySet().removeIf(e -> {
            synchronized (e.getValue()) {
                Long lastTs = e.getValue().peekLast();
                return lastTs == null || lastTs < cutoff;
            }
        });
        lastReported.entrySet().removeIf(e -> e.getValue() < cutoff);
    }

    /** Clears counters for an IP (used by the simulation lab after a flood test). */
    public void reset(String ip) {
        windows.remove("api:" + ip);
        windows.remove("auth:" + ip);
        lastReported.remove(ip);
    }
}
