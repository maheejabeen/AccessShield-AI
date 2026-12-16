package com.accessshield.controller;

import com.accessshield.detection.RuleService;
import com.accessshield.dto.AdminDtos.RoleChangeRequest;
import com.accessshield.dto.AdminDtos.RuleUpdateRequest;
import com.accessshield.dto.SessionDto;
import com.accessshield.dto.UserDto;
import com.accessshield.model.*;
import com.accessshield.repository.ContactMessageRepository;
import com.accessshield.security.AuthUser;
import com.accessshield.security.ClientInfo;
import com.accessshield.service.EventSpec;
import com.accessshield.service.SessionService;
import com.accessshield.service.UserAdminService;
import com.accessshield.detection.SecurityMonitor;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

/** User management, access control, sessions and detection rules (ADMIN only). */
@RestController
@RequestMapping("/api/admin")
public class AdminAccessController {

    private final UserAdminService userAdmin;
    private final SessionService sessions;
    private final RuleService rules;
    private final ContactMessageRepository contacts;
    private final SecurityMonitor monitor;

    public AdminAccessController(UserAdminService userAdmin, SessionService sessions, RuleService rules,
                                 ContactMessageRepository contacts, SecurityMonitor monitor) {
        this.userAdmin = userAdmin;
        this.sessions = sessions;
        this.rules = rules;
        this.contacts = contacts;
        this.monitor = monitor;
    }

    // ------------------------------------------------------------ users

    @GetMapping("/users")
    public List<UserDto> users(@RequestParam(required = false) String q) {
        return userAdmin.search(q);
    }

    @GetMapping("/users/{id}")
    public Map<String, Object> user(@PathVariable Long id, @AuthenticationPrincipal AuthUser admin) {
        User u = userAdmin.get(id);
        return Map.of("user", UserDto.from(u),
                "sessions", sessions.activeForUser(u).stream().map(s -> SessionDto.from(s, admin.sessionId())).toList());
    }

    @PatchMapping("/users/{id}/role")
    public UserDto role(@AuthenticationPrincipal AuthUser admin, @PathVariable Long id, @Valid @RequestBody RoleChangeRequest req,
                        HttpServletRequest http) {
        return userAdmin.changeRole(admin, id, req.role(), ClientInfo.of(http));
    }

    @PostMapping("/users/{id}/lock")
    public UserDto lock(@AuthenticationPrincipal AuthUser admin, @PathVariable Long id, HttpServletRequest http) {
        return userAdmin.lock(admin, id, ClientInfo.of(http));
    }

    @PostMapping("/users/{id}/unlock")
    public UserDto unlock(@AuthenticationPrincipal AuthUser admin, @PathVariable Long id, HttpServletRequest http) {
        return userAdmin.unlock(admin, id, ClientInfo.of(http));
    }

    @PostMapping("/users/{id}/suspend")
    public UserDto suspend(@AuthenticationPrincipal AuthUser admin, @PathVariable Long id, HttpServletRequest http) {
        return userAdmin.suspend(admin, id, ClientInfo.of(http), null);
    }

    @PostMapping("/users/{id}/activate")
    public UserDto activate(@AuthenticationPrincipal AuthUser admin, @PathVariable Long id, HttpServletRequest http) {
        return userAdmin.activate(admin, id, ClientInfo.of(http));
    }

    @PostMapping("/users/{id}/reset-password")
    public Map<String, Object> resetPassword(@AuthenticationPrincipal AuthUser admin, @PathVariable Long id, HttpServletRequest http) {
        return userAdmin.resetPassword(admin, id, ClientInfo.of(http));
    }

    @PostMapping("/users/{id}/reset-mfa")
    public UserDto resetMfa(@AuthenticationPrincipal AuthUser admin, @PathVariable Long id, HttpServletRequest http) {
        return userAdmin.resetMfa(admin, id, ClientInfo.of(http));
    }

    @PostMapping("/users/{id}/reset-risk")
    public UserDto resetRisk(@AuthenticationPrincipal AuthUser admin, @PathVariable Long id) {
        return userAdmin.resetRisk(admin, id);
    }

    @PostMapping("/users/{id}/revoke-sessions")
    public Map<String, Object> revokeUserSessions(@AuthenticationPrincipal AuthUser admin, @PathVariable Long id, HttpServletRequest http) {
        int n = userAdmin.revokeSessions(admin, id, ClientInfo.of(http));
        return Map.of("revoked", n, "message", n + " session(s) revoked.");
    }

    // --------------------------------------------------------- sessions

    @GetMapping("/sessions")
    public List<SessionDto> activeSessions(@AuthenticationPrincipal AuthUser admin) {
        return sessions.allActive().stream().map(s -> SessionDto.from(s, admin.sessionId())).toList();
    }

    @DeleteMapping("/sessions/{id}")
    public Map<String, String> revokeSession(@AuthenticationPrincipal AuthUser admin, @PathVariable String id, HttpServletRequest http) {
        UserSession s = sessions.revoke(id, "Revoked by administrator " + admin.email());
        monitor.record(EventSpec.of(EventType.SESSION_REVOKED, Severity.MEDIUM, Outcome.SUCCESS)
                .user(s.getUser().getEmail()).client(ClientInfo.of(http))
                .details("Session from " + s.getIpAddress() + " revoked by " + admin.email()));
        return Map.of("message", "Session revoked.");
    }

    // ---------------------------------------------------- access matrix

    @GetMapping("/access/matrix")
    public List<Map<String, Object>> accessMatrix() {
        return List.of(
                row("Own profile, sessions, MFA, password", "/api/me/**", true, true),
                row("Phishing analyzer & breach checker", "/api/phishing/**, /api/breach/**", true, true),
                row("Employee resources (handbook)", "/api/resources/employee/**", true, true),
                row("Document search", "/api/resources/search", true, true),
                row("Confidential finance report", "/api/resources/admin/**", false, true),
                row("Security dashboard & reports", "/api/admin/dashboard, /api/admin/reports", false, true),
                row("Threat monitoring, events & alerts", "/api/admin/events, /api/admin/alerts", false, true),
                row("User management & sessions", "/api/admin/users, /api/admin/sessions", false, true),
                row("Detection rules / security settings", "/api/admin/rules", false, true),
                row("Attack simulation lab", "/api/simulation/**", false, true));
    }

    private static Map<String, Object> row(String name, String path, boolean employee, boolean admin) {
        return Map.of("resource", name, "path", path, "EMPLOYEE", employee, "ADMIN", admin);
    }

    // ------------------------------------------------------------ rules

    @GetMapping("/rules")
    public List<DetectionRule> rules() {
        return rules.all();
    }

    @PutMapping("/rules/{key}")
    public DetectionRule updateRule(@AuthenticationPrincipal AuthUser admin, @PathVariable String key,
                                    @RequestBody RuleUpdateRequest req, HttpServletRequest http) {
        DetectionRule r = rules.update(key, req.enabled(), req.threshold(), req.windowMinutes(), req.severity());
        monitor.record(EventSpec.of(EventType.RULE_CHANGED, Severity.LOW, Outcome.SUCCESS)
                .user(admin.email()).client(ClientInfo.of(http)).resource("/api/admin/rules/" + key)
                .details("Detection rule " + key + " updated: enabled=" + r.isEnabled() + ", threshold=" + r.getThreshold()
                        + ", window=" + r.getWindowMinutes() + ", severity=" + r.getSeverity()));
        return r;
    }

    // ---------------------------------------------------------- contact

    @GetMapping("/contact-messages")
    public List<ContactMessage> contactMessages() {
        return contacts.findTop100ByOrderByIdDesc();
    }
}
