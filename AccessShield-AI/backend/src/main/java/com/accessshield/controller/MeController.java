package com.accessshield.controller;

import com.accessshield.dto.AuthDtos.ChangePasswordRequest;
import com.accessshield.dto.AuthDtos.MfaCodeRequest;
import com.accessshield.dto.SessionDto;
import com.accessshield.dto.UserDto;
import com.accessshield.exception.ApiException;
import com.accessshield.model.*;
import com.accessshield.repository.KnownDeviceRepository;
import com.accessshield.repository.SecurityEventRepository;
import com.accessshield.repository.UserRepository;
import com.accessshield.security.AuthUser;
import com.accessshield.security.ClientInfo;
import com.accessshield.security.PasswordPolicy;
import com.accessshield.detection.SecurityMonitor;
import com.accessshield.service.AuthService;
import com.accessshield.service.EventSpec;
import com.accessshield.service.SessionService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Endpoints for the signed-in user's own account (User Dashboard). */
@RestController
@RequestMapping("/api/me")
public class MeController {

    private final UserRepository users;
    private final SessionService sessions;
    private final AuthService auth;
    private final SecurityEventRepository events;
    private final KnownDeviceRepository devices;
    private final PasswordPolicy policy;
    private final SecurityMonitor monitor;

    public MeController(UserRepository users, SessionService sessions, AuthService auth, SecurityEventRepository events,
                        KnownDeviceRepository devices, PasswordPolicy policy, SecurityMonitor monitor) {
        this.users = users;
        this.sessions = sessions;
        this.auth = auth;
        this.events = events;
        this.devices = devices;
        this.policy = policy;
        this.monitor = monitor;
    }

    private User me(AuthUser p) {
        return users.findById(p.id()).orElseThrow(() -> ApiException.notFound("User not found"));
    }

    @GetMapping
    public UserDto profile(@AuthenticationPrincipal AuthUser p) {
        return UserDto.from(me(p));
    }

    /** Security overview for the user dashboard. */
    @GetMapping("/overview")
    public Map<String, Object> overview(@AuthenticationPrincipal AuthUser p) {
        User u = me(p);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("user", UserDto.from(u));
        m.put("activeSessions", sessions.activeForUser(u).size());
        m.put("knownDevices", devices.findByUserOrderByLastSeenAtDesc(u).stream().map(d -> Map.of(
                "label", d.getLabel() == null ? "Unknown" : d.getLabel(),
                "lastIp", d.getLastIp() == null ? "" : d.getLastIp(),
                "firstSeenAt", d.getFirstSeenAt(), "lastSeenAt", d.getLastSeenAt())).toList());
        int score = 40;
        if (u.isMfaEnabled()) score += 40;
        if (u.getRiskScore() == 0) score += 20; else if (u.getRiskScore() < 40) score += 10;
        m.put("securityScore", Math.min(score, 100));
        m.put("tips", tips(u));
        return m;
    }

    private List<String> tips(User u) {
        List<String> t = new java.util.ArrayList<>();
        if (!u.isMfaEnabled()) t.add("Turn on multi-factor authentication to block stolen-password attacks.");
        if (u.getRiskScore() >= 40) t.add("Your account has recent security alerts. Consider changing your password.");
        t.add("Never share OTP codes. AccessShield staff will never ask for them.");
        t.add("Check the Phishing Analyzer before clicking unexpected links.");
        return t;
    }

    @GetMapping("/sessions")
    public List<SessionDto> mySessions(@AuthenticationPrincipal AuthUser p) {
        return sessions.activeForUser(me(p)).stream().map(s -> SessionDto.from(s, p.sessionId())).toList();
    }

    @DeleteMapping("/sessions/{id}")
    public Map<String, String> revokeMySession(@AuthenticationPrincipal AuthUser p, @PathVariable String id, HttpServletRequest http) {
        UserSession s = sessions.get(id);
        if (!s.getUser().getId().equals(p.id())) {
            throw ApiException.notFound("Session not found"); // do not reveal other users' sessions
        }
        sessions.revoke(id, "Revoked by user");
        monitor.record(EventSpec.of(EventType.SESSION_REVOKED, Severity.LOW, Outcome.SUCCESS)
                .user(p.email()).client(ClientInfo.of(http)).details("User signed out a session from " + s.getIpAddress()));
        return Map.of("message", "Session revoked.");
    }

    @GetMapping("/activity")
    public List<SecurityEvent> activity(@AuthenticationPrincipal AuthUser p) {
        return events.findTop20ByUserEmailIgnoreCaseOrderByCreatedAtDesc(p.email());
    }

    @PostMapping("/password")
    public Map<String, String> changePassword(@AuthenticationPrincipal AuthUser p, @Valid @RequestBody ChangePasswordRequest req,
                                              HttpServletRequest http) {
        auth.changePassword(p, req, ClientInfo.of(http));
        return Map.of("message", "Password changed. Other sessions were signed out.");
    }

    @PostMapping("/password/strength")
    public Map<String, Object> strength(@AuthenticationPrincipal AuthUser p, @RequestBody Map<String, String> body) {
        User u = me(p);
        String pw = body.getOrDefault("password", "");
        return Map.of("score", policy.score(pw), "problems", policy.validate(pw, u.getEmail(), u.getFullName()));
    }

    @PostMapping("/mfa/setup")
    public Map<String, String> mfaSetup(@AuthenticationPrincipal AuthUser p) {
        return auth.startMfaSetup(p);
    }

    @PostMapping("/mfa/enable")
    public Map<String, String> mfaEnable(@AuthenticationPrincipal AuthUser p, @Valid @RequestBody MfaCodeRequest req, HttpServletRequest http) {
        auth.enableMfa(p, req.code(), ClientInfo.of(http));
        return Map.of("message", "Multi-factor authentication is now enabled.");
    }

    @PostMapping("/mfa/disable")
    public Map<String, String> mfaDisable(@AuthenticationPrincipal AuthUser p, @Valid @RequestBody MfaCodeRequest req, HttpServletRequest http) {
        auth.disableMfa(p, req.code(), ClientInfo.of(http));
        return Map.of("message", "Multi-factor authentication disabled.");
    }

    @ExceptionHandler(IllegalStateException.class)
    public org.springframework.http.ResponseEntity<Map<String, Object>> crypto(IllegalStateException ex) {
        return org.springframework.http.ResponseEntity.status(HttpStatus.CONFLICT).body(
                com.accessshield.exception.GlobalExceptionHandler.body(409, "MFA_KEY_CHANGED",
                        "MFA data cannot be read (encryption key changed). Ask an admin to reset your MFA."));
    }
}
