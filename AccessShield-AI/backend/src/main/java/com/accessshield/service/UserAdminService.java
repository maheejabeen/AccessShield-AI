package com.accessshield.service;

import com.accessshield.detection.SecurityMonitor;
import com.accessshield.dto.UserDto;
import com.accessshield.exception.ApiException;
import com.accessshield.model.*;
import com.accessshield.repository.UserRepository;
import com.accessshield.security.AuthUser;
import com.accessshield.security.ClientInfo;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.util.List;
import java.util.Map;

/** Administrator actions on user accounts. Every action is written to the audit log. */
@Service
public class UserAdminService {

    private final UserRepository users;
    private final SessionService sessions;
    private final SecurityMonitor monitor;
    private final PasswordEncoder encoder;
    private final SecureRandom random = new SecureRandom();

    public UserAdminService(UserRepository users, SessionService sessions, SecurityMonitor monitor, PasswordEncoder encoder) {
        this.users = users;
        this.sessions = sessions;
        this.monitor = monitor;
        this.encoder = encoder;
    }

    public List<UserDto> search(String q) {
        String query = q == null ? "" : q.trim();
        return users.search(query).stream().map(UserDto::from).toList();
    }

    public User get(Long id) {
        User u = users.findById(id).orElseThrow(() -> ApiException.notFound("User not found"));
        if (u.isSystemAccount()) throw ApiException.notFound("User not found");
        return u;
    }

    private void notSelf(AuthUser admin, User target, String action) {
        if (admin.id().equals(target.getId())) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "SELF_ACTION", "You cannot " + action + " your own account.");
        }
    }

    public UserDto changeRole(AuthUser admin, Long id, Role role, ClientInfo client) {
        User u = get(id);
        notSelf(admin, u, "change the role of");
        Role old = u.getRole();
        u.setRole(role);
        users.save(u);
        monitor.record(EventSpec.of(EventType.ROLE_CHANGED, Severity.MEDIUM, Outcome.SUCCESS)
                .user(u.getEmail()).client(client).resource("/api/admin/users/" + id + "/role")
                .details("Role changed from " + old + " to " + role + " by " + admin.email()));
        return UserDto.from(u);
    }

    public UserDto lock(AuthUser admin, Long id, ClientInfo client) {
        User u = get(id);
        notSelf(admin, u, "lock");
        u.setStatus(AccountStatus.LOCKED);
        u.setLockedUntil(null); // locked until an admin unlocks
        users.save(u);
        int n = sessions.revokeAll(u, "Account locked by administrator", null);
        monitor.record(EventSpec.of(EventType.ACCOUNT_LOCKED, Severity.MEDIUM, Outcome.SUCCESS)
                .user(u.getEmail()).client(client).details("Locked by " + admin.email() + "; " + n + " session(s) revoked"));
        return UserDto.from(u);
    }

    public UserDto unlock(AuthUser admin, Long id, ClientInfo client) {
        User u = get(id);
        u.setStatus(AccountStatus.ACTIVE);
        u.setFailedAttempts(0);
        u.setLockedUntil(null);
        users.save(u);
        monitor.record(EventSpec.of(EventType.ACCOUNT_UNLOCKED, Severity.LOW, Outcome.SUCCESS)
                .user(u.getEmail()).client(client).details("Unlocked by " + admin.email()));
        return UserDto.from(u);
    }

    public UserDto suspend(AuthUser admin, Long id, ClientInfo client, String reason) {
        User u = get(id);
        notSelf(admin, u, "suspend");
        u.setStatus(AccountStatus.SUSPENDED);
        users.save(u);
        int n = sessions.revokeAll(u, "Account suspended", null);
        monitor.record(EventSpec.of(EventType.ACCOUNT_SUSPENDED, Severity.HIGH, Outcome.SUCCESS)
                .user(u.getEmail()).client(client)
                .details("Suspended by " + admin.email() + (reason != null ? " (" + reason + ")" : "") + "; " + n + " session(s) revoked"));
        return UserDto.from(u);
    }

    public UserDto activate(AuthUser admin, Long id, ClientInfo client) {
        User u = get(id);
        u.setStatus(AccountStatus.ACTIVE);
        u.setFailedAttempts(0);
        u.setLockedUntil(null);
        users.save(u);
        monitor.record(EventSpec.of(EventType.ACCOUNT_ACTIVATED, Severity.LOW, Outcome.SUCCESS)
                .user(u.getEmail()).client(client).details("Activated by " + admin.email()));
        return UserDto.from(u);
    }

    /** Account recovery: generates a one-time temporary password the user must change at next login. */
    public Map<String, Object> resetPassword(AuthUser admin, Long id, ClientInfo client) {
        User u = get(id);
        String temp = temporaryPassword();
        u.setPasswordHash(encoder.encode(temp));
        u.setMustChangePassword(true);
        u.setStatus(AccountStatus.ACTIVE);
        u.setFailedAttempts(0);
        u.setLockedUntil(null);
        users.save(u);
        int n = sessions.revokeAll(u, "Password reset by administrator", null);
        monitor.record(EventSpec.of(EventType.PASSWORD_RESET_BY_ADMIN, Severity.MEDIUM, Outcome.SUCCESS)
                .user(u.getEmail()).client(client)
                .details("Temporary password issued by " + admin.email() + "; " + n + " session(s) revoked"));
        return Map.of("temporaryPassword", temp,
                "message", "Give this temporary password to the user through a trusted channel. It is shown only once.");
    }

    /** Recovery for a lost phone: turns MFA off so the user can set it up again. */
    public UserDto resetMfa(AuthUser admin, Long id, ClientInfo client) {
        User u = get(id);
        u.setMfaEnabled(false);
        u.setMfaSecretEncrypted(null);
        u.setMfaPendingSecretEncrypted(null);
        users.save(u);
        monitor.record(EventSpec.of(EventType.MFA_DISABLED, Severity.MEDIUM, Outcome.SUCCESS)
                .user(u.getEmail()).client(client).details("MFA reset by administrator " + admin.email()));
        return UserDto.from(u);
    }

    public UserDto resetRisk(AuthUser admin, Long id) {
        User u = get(id);
        u.setRiskScore(0);
        users.save(u);
        return UserDto.from(u);
    }

    public int revokeSessions(AuthUser admin, Long id, ClientInfo client) {
        User u = get(id);
        int n = sessions.revokeAll(u, "Revoked by administrator", admin.id().equals(u.getId()) ? admin.sessionId() : null);
        monitor.record(EventSpec.of(EventType.SESSION_REVOKED, Severity.MEDIUM, Outcome.SUCCESS)
                .user(u.getEmail()).client(client).details(n + " session(s) revoked by " + admin.email()));
        return n;
    }

    private String temporaryPassword() {
        String upper = "ABCDEFGHJKLMNPQRSTUVWXYZ", lower = "abcdefghijkmnpqrstuvwxyz", digits = "23456789", special = "!@#$%&*?";
        String all = upper + lower + digits + special;
        StringBuilder sb = new StringBuilder();
        sb.append(upper.charAt(random.nextInt(upper.length())));
        sb.append(lower.charAt(random.nextInt(lower.length())));
        sb.append(digits.charAt(random.nextInt(digits.length())));
        sb.append(special.charAt(random.nextInt(special.length())));
        for (int i = 0; i < 10; i++) sb.append(all.charAt(random.nextInt(all.length())));
        char[] c = sb.toString().toCharArray();
        for (int i = c.length - 1; i > 0; i--) {
            int j = random.nextInt(i + 1);
            char t = c[i]; c[i] = c[j]; c[j] = t;
        }
        return new String(c);
    }
}
