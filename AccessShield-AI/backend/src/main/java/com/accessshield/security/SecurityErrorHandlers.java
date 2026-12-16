package com.accessshield.security;

import com.accessshield.detection.RuleService;
import com.accessshield.detection.SecurityMonitor;
import com.accessshield.model.EventType;
import com.accessshield.model.Outcome;
import com.accessshield.model.Severity;
import com.accessshield.service.EventSpec;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;

import java.io.IOException;

/** Handles 401 (no/invalid login) and 403 (logged in but not allowed) and records them. */
public class SecurityErrorHandlers implements AuthenticationEntryPoint, AccessDeniedHandler {

    private final SecurityMonitor monitor;
    private final RuleService rules;

    public SecurityErrorHandlers(SecurityMonitor monitor, RuleService rules) {
        this.monitor = monitor;
        this.rules = rules;
    }

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response, AuthenticationException ex)
            throws IOException {
        String path = request.getRequestURI();
        if (path.startsWith("/api/admin") || path.startsWith("/api/simulation") || path.startsWith("/api/resources")) {
            monitor.record(EventSpec.of(EventType.UNAUTHENTICATED_ACCESS, Severity.LOW, Outcome.BLOCKED)
                    .client(ClientInfo.of(request)).resource(request.getMethod() + " " + path)
                    .details("Request to protected resource without valid login"));
        }
        JsonResponses.write(response, 401, "UNAUTHORIZED", "Please sign in to access this resource.");
    }

    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response, AccessDeniedException ex)
            throws IOException {
        var auth = SecurityContextHolder.getContext().getAuthentication();
        String email = auth != null && auth.getPrincipal() instanceof AuthUser au ? au.email() : null;
        String role = auth != null && auth.getPrincipal() instanceof AuthUser au ? au.role().name() : "UNKNOWN";
        monitor.record(EventSpec.of(EventType.PRIVILEGE_ESCALATION_ATTEMPT,
                        rules.get(RuleService.PRIVILEGE_ESCALATION).getSeverity(), Outcome.BLOCKED)
                .user(email).client(ClientInfo.of(request)).resource(request.getMethod() + " " + request.getRequestURI())
                .details("Role " + role + " is not allowed to access this admin resource"));
        JsonResponses.write(response, 403, "FORBIDDEN", "You do not have permission to access this resource.");
    }
}
