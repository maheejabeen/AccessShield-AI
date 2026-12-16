package com.accessshield.controller;

import com.accessshield.dto.AdminDtos.ResolveRequest;
import com.accessshield.dto.UserDto;
import com.accessshield.model.*;
import com.accessshield.repository.SecurityEventRepository;
import com.accessshield.repository.UserRepository;
import com.accessshield.security.AuthUser;
import com.accessshield.security.ClientInfo;
import com.accessshield.service.*;
import jakarta.persistence.criteria.Predicate;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.*;

/** Dashboard, security monitoring, alerts, reports and audit verification (ADMIN only). */
@RestController
@RequestMapping("/api/admin")
public class AdminMonitoringController {

    private final AnalyticsService analytics;
    private final SecurityEventRepository events;
    private final AlertService alerts;
    private final AuditService audit;
    private final UserAdminService userAdmin;
    private final UserRepository users;

    public AdminMonitoringController(AnalyticsService analytics, SecurityEventRepository events, AlertService alerts,
                                     AuditService audit, UserAdminService userAdmin, UserRepository users) {
        this.analytics = analytics;
        this.events = events;
        this.alerts = alerts;
        this.audit = audit;
        this.userAdmin = userAdmin;
        this.users = users;
    }

    // ---------------------------------------------------------- dashboard

    @GetMapping("/dashboard")
    public Map<String, Object> dashboard(@RequestParam(defaultValue = "7") int days,
                                         @RequestParam(defaultValue = "true") boolean includeSimulated) {
        return analytics.dashboard(days, includeSimulated);
    }

    // ------------------------------------------------------------- events

    @GetMapping("/events")
    public Page<SecurityEvent> searchEvents(@RequestParam(required = false) EventType type,
                                            @RequestParam(required = false) Severity severity,
                                            @RequestParam(required = false) Outcome outcome,
                                            @RequestParam(required = false) String email,
                                            @RequestParam(required = false) String ip,
                                            @RequestParam(required = false) String q,
                                            @RequestParam(required = false) Boolean simulated,
                                            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate from,
                                            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate to,
                                            @RequestParam(defaultValue = "0") int page,
                                            @RequestParam(defaultValue = "25") int size) {
        // Criteria API = parameterized SQL, safe against injection.
        Specification<SecurityEvent> spec = (root, query, cb) -> {
            List<Predicate> p = new ArrayList<>();
            if (type != null) p.add(cb.equal(root.get("eventType"), type));
            if (severity != null) p.add(cb.equal(root.get("severity"), severity));
            if (outcome != null) p.add(cb.equal(root.get("outcome"), outcome));
            if (email != null && !email.isBlank()) p.add(cb.like(cb.lower(root.get("userEmail")), "%" + email.toLowerCase().trim() + "%"));
            if (ip != null && !ip.isBlank()) p.add(cb.like(root.get("ipAddress"), "%" + ip.trim() + "%"));
            if (q != null && !q.isBlank()) {
                String like = "%" + q.toLowerCase().trim() + "%";
                p.add(cb.or(cb.like(cb.lower(root.get("details")), like), cb.like(cb.lower(root.get("resource")), like),
                        cb.like(cb.lower(root.get("userEmail")), like)));
            }
            if (simulated != null) p.add(cb.equal(root.get("simulated"), simulated));
            if (from != null) p.add(cb.greaterThanOrEqualTo(root.get("createdAt"), from.atStartOfDay().toInstant(ZoneOffset.UTC)));
            if (to != null) p.add(cb.lessThan(root.get("createdAt"), to.plusDays(1).atStartOfDay().toInstant(ZoneOffset.UTC)));
            return cb.and(p.toArray(new Predicate[0]));
        };
        return events.findAll(spec, PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 200), Sort.by(Sort.Direction.DESC, "id")));
    }

    @GetMapping("/events/types")
    public Map<String, Object> eventTypes() {
        return Map.of("types", EventType.values(), "severities", Severity.values(), "outcomes", Outcome.values());
    }

    @GetMapping("/events/export")
    public ResponseEntity<byte[]> export(@RequestParam(defaultValue = "30") int days,
                                         @RequestParam(defaultValue = "true") boolean includeSimulated) {
        byte[] csv = analytics.exportCsv(days, includeSimulated).getBytes(StandardCharsets.UTF_8);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"accessshield-events-" + LocalDate.now() + ".csv\"")
                .contentType(new MediaType("text", "csv", StandardCharsets.UTF_8))
                .body(csv);
    }

    @GetMapping("/audit/verify")
    public Map<String, Object> verifyAudit() {
        return audit.verifyChain();
    }

    // ------------------------------------------------------------- alerts

    @GetMapping("/alerts")
    public Page<Alert> listAlerts(@RequestParam(required = false) AlertStatus status,
                                  @RequestParam(required = false) Severity severity,
                                  @RequestParam(defaultValue = "true") boolean includeSimulated,
                                  @RequestParam(defaultValue = "0") int page,
                                  @RequestParam(defaultValue = "20") int size) {
        return alerts.search(status, severity, includeSimulated, page, size);
    }

    /** Polled by the notification bell. */
    @GetMapping("/alerts/recent")
    public Map<String, Object> recentAlerts(@RequestParam(required = false) Long sinceEpochMs) {
        Instant since = sinceEpochMs == null ? Instant.now().minusSeconds(24 * 3600) : Instant.ofEpochMilli(sinceEpochMs);
        List<Alert> list = alerts.since(since);
        return Map.of("serverTime", Instant.now().toEpochMilli(),
                "openCount", alerts.search(AlertStatus.OPEN, null, true, 0, 1).getTotalElements(),
                "alerts", list.size() > 20 ? list.subList(0, 20) : list);
    }

    @GetMapping("/alerts/{id}")
    public Map<String, Object> alertDetail(@PathVariable Long id) {
        Alert a = alerts.get(id);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("alert", a);
        if (a.getAffectedUser() != null) {
            users.findByEmailIgnoreCase(a.getAffectedUser()).filter(u -> !u.isSystemAccount())
                    .ifPresent(u -> m.put("user", UserDto.from(u)));
            m.put("relatedEvents", events.findTop20ByUserEmailIgnoreCaseOrderByCreatedAtDesc(a.getAffectedUser()));
        }
        return m;
    }

    @PostMapping("/alerts/{id}/acknowledge")
    public Alert acknowledge(@AuthenticationPrincipal AuthUser admin, @PathVariable Long id) {
        return alerts.acknowledge(id, admin.email());
    }

    @PostMapping("/alerts/{id}/resolve")
    public Alert resolve(@AuthenticationPrincipal AuthUser admin, @PathVariable Long id, @RequestBody(required = false) ResolveRequest req) {
        return alerts.resolve(id, admin.email(), req == null ? null : req.note());
    }

    /** Response action: suspend the affected account (also revokes its sessions). */
    @PostMapping("/alerts/{id}/suspend-user")
    public Map<String, Object> suspendFromAlert(@AuthenticationPrincipal AuthUser admin, @PathVariable Long id, HttpServletRequest http) {
        Alert a = alerts.get(id);
        User u = users.findByEmailIgnoreCase(Optional.ofNullable(a.getAffectedUser()).orElse(""))
                .filter(x -> !x.isSystemAccount())
                .orElseThrow(() -> com.accessshield.exception.ApiException.badRequest("This alert has no real user account to suspend."));
        UserDto dto = userAdmin.suspend(admin, u.getId(), ClientInfo.of(http), "alert #" + id);
        alerts.acknowledge(id, admin.email());
        return Map.of("message", "Account suspended and sessions revoked.", "user", dto);
    }

    /** Response action: revoke all sessions of the affected account. */
    @PostMapping("/alerts/{id}/revoke-sessions")
    public Map<String, Object> revokeFromAlert(@AuthenticationPrincipal AuthUser admin, @PathVariable Long id, HttpServletRequest http) {
        Alert a = alerts.get(id);
        User u = users.findByEmailIgnoreCase(Optional.ofNullable(a.getAffectedUser()).orElse(""))
                .filter(x -> !x.isSystemAccount())
                .orElseThrow(() -> com.accessshield.exception.ApiException.badRequest("This alert has no real user account."));
        int n = userAdmin.revokeSessions(admin, u.getId(), ClientInfo.of(http));
        alerts.acknowledge(id, admin.email());
        return Map.of("message", n + " session(s) revoked.", "revoked", n);
    }

    // ------------------------------------------------------------ reports

    @GetMapping("/reports")
    public Map<String, Object> report(@RequestParam(defaultValue = "WEEKLY") String period,
                                      @RequestParam(defaultValue = "true") boolean includeSimulated) {
        return analytics.report(period, includeSimulated);
    }
}
