package com.accessshield.controller;

import com.accessshield.detection.SecurityMonitor;
import com.accessshield.model.EventType;
import com.accessshield.model.Outcome;
import com.accessshield.model.Severity;
import com.accessshield.security.AuthUser;
import com.accessshield.security.ClientInfo;
import com.accessshield.service.EventSpec;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Sample protected business resources, used to demonstrate role-based access control.
 * In a customer deployment, these represent the organization's own sensitive APIs.
 */
@RestController
@RequestMapping("/api/resources")
public class ResourceController {

    private static final List<Map<String, String>> DOCUMENTS = List.of(
            Map.of("title", "Information Security Policy", "classification", "INTERNAL"),
            Map.of("title", "Employee Handbook 2026", "classification", "INTERNAL"),
            Map.of("title", "Password and MFA Guidelines", "classification", "INTERNAL"),
            Map.of("title", "Incident Response Plan", "classification", "CONFIDENTIAL"),
            Map.of("title", "Remote Work Security Checklist", "classification", "INTERNAL"),
            Map.of("title", "Data Classification Standard", "classification", "INTERNAL"));

    private final SecurityMonitor monitor;

    public ResourceController(SecurityMonitor monitor) {
        this.monitor = monitor;
    }

    @GetMapping("/employee/handbook")
    public Map<String, Object> handbook(@AuthenticationPrincipal AuthUser user) {
        return Map.of("resource", "Employee Handbook", "classification", "INTERNAL",
                "content", "Welcome to the organization. Report suspicious emails to the security team. Lock your screen when away.",
                "accessedBy", user.email());
    }

    /** ADMIN only (enforced in SecurityConfig). Every access is logged because it is sensitive. */
    @GetMapping("/admin/finance-report")
    public Map<String, Object> financeReport(@AuthenticationPrincipal AuthUser user, HttpServletRequest http) {
        monitor.record(EventSpec.of(EventType.RESOURCE_ACCESS, Severity.LOW, Outcome.ALLOWED)
                .user(user.email()).client(ClientInfo.of(http)).resource("GET /api/resources/admin/finance-report")
                .details("Confidential finance report opened"));
        return Map.of("resource", "Quarterly Finance Report (sample data)", "classification", "CONFIDENTIAL",
                "content", "Sample confidential content visible only to administrators.", "accessedBy", user.email());
    }

    /** Search uses in-memory filtering; database queries elsewhere are parameterized via JPA. */
    @GetMapping("/search")
    public List<Map<String, String>> search(@RequestParam(defaultValue = "") String q) {
        String needle = q.toLowerCase(Locale.ROOT).trim();
        if (needle.length() > 100) needle = needle.substring(0, 100);
        List<String> words = java.util.Arrays.stream(needle.split("\\s+")).filter(w -> w.length() >= 3).toList();
        return DOCUMENTS.stream().filter(d -> words.isEmpty()
                || words.stream().anyMatch(w -> d.get("title").toLowerCase(Locale.ROOT).contains(w))).toList();
    }
}
