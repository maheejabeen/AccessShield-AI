package com.accessshield.service;

import com.accessshield.detection.RuleService;
import com.accessshield.detection.SecurityMonitor;
import com.accessshield.dto.AuthDtos.*;
import com.accessshield.dto.UserDto;
import com.accessshield.exception.ApiException;
import com.accessshield.model.*;
import com.accessshield.repository.OrganizationRepository;
import com.accessshield.repository.UserRepository;
import com.accessshield.security.*;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.OptionalLong;

@Service
public class AuthService {

    private static final String GENERIC_LOGIN_ERROR = "Invalid email or password.";

    private final UserRepository users;
    private final OrganizationRepository organizations;
    private final PasswordEncoder encoder;
    private final PasswordPolicy policy;
    private final JwtService jwt;
    private final SessionService sessions;
    private final SecurityMonitor monitor;
    private final RuleService rules;
    private final TotpService totp;
    private final CryptoService crypto;
    private final BreachCheckService breach;
    private final String dummyHash;

    public AuthService(UserRepository users, OrganizationRepository organizations, PasswordEncoder encoder,
                       PasswordPolicy policy, JwtService jwt, SessionService sessions, SecurityMonitor monitor,
                       RuleService rules, TotpService totp, CryptoService crypto, BreachCheckService breach) {
        this.users = users;
        this.organizations = organizations;
        this.encoder = encoder;
        this.policy = policy;
        this.jwt = jwt;
        this.sessions = sessions;
        this.monitor = monitor;
        this.rules = rules;
        this.totp = totp;
        this.crypto = crypto;
        this.breach = breach;
        // Used to spend the same time on unknown emails, so attackers cannot detect valid accounts by timing.
        this.dummyHash = encoder.encode("not-a-real-password-" + System.nanoTime());
    }

    // ----------------------------------------------------------- registration

    public UserDto register(RegisterRequest req, ClientInfo client) {
        String email = req.email().trim().toLowerCase(Locale.ROOT);
        List<String> problems = policy.validate(req.password(), email, req.fullName());
        if (!problems.isEmpty()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "WEAK_PASSWORD", String.join(" ", problems));
        }
        if (users.existsByEmailIgnoreCase(email)) {
            throw new ApiException(HttpStatus.CONFLICT, "EMAIL_EXISTS", "An account with this email already exists.");
        }
        rejectIfBreached(req.password());

        User u = new User();
        u.setFullName(req.fullName().trim());
        u.setEmail(email);
        u.setPasswordHash(encoder.encode(req.password()));
        u.setRole(Role.EMPLOYEE); // self-registration can never create an admin
        u.setDepartment(req.department() == null || req.department().isBlank() ? null : req.department().trim());
        u.setOrganization(organizations.findAll().stream().findFirst().orElse(null));
        u.setPasswordChangedAt(Instant.now());
        users.save(u);

        monitor.record(EventSpec.of(EventType.USER_REGISTERED, Severity.LOW, Outcome.SUCCESS)
                .user(email).client(client).resource("/api/auth/register").details("New employee account registered"));
        return UserDto.from(u);
    }

    // ------------------------------------------------------------------ login

    public AuthResponse login(LoginRequest req, ClientInfo client) {
        String email = req.email().trim().toLowerCase(Locale.ROOT);
        User user = users.findByEmailIgnoreCase(email).orElse(null);

        if (user == null) {
            encoder.matches(req.password(), dummyHash);
            fail(email, client, "Unknown account");
            throw unauthorized();
        }

        if (user.getStatus() == AccountStatus.SUSPENDED) {
            fail(email, client, "Login attempt on suspended account");
            throw new ApiException(HttpStatus.FORBIDDEN, "ACCOUNT_SUSPENDED",
                    "This account is suspended. Please contact your administrator.");
        }

        if (user.getStatus() == AccountStatus.LOCKED) {
            if (user.getLockedUntil() != null && user.getLockedUntil().isBefore(Instant.now())) {
                user.setStatus(AccountStatus.ACTIVE);
                user.setFailedAttempts(0);
                user.setLockedUntil(null);
                users.save(user);
                monitor.record(EventSpec.of(EventType.ACCOUNT_UNLOCKED, Severity.LOW, Outcome.INFO)
                        .user(email).client(client).details("Lock period expired - account unlocked automatically"));
            } else {
                encoder.matches(req.password(), dummyHash);
                fail(email, client, "Login attempt on locked account");
                throw locked(user);
            }
        }

        if (!encoder.matches(req.password(), user.getPasswordHash())) {
            registerFailure(user, client, EventType.LOGIN_FAILURE, "Wrong password");
            if (user.getStatus() == AccountStatus.LOCKED) throw locked(user);
            throw unauthorized();
        }

        if (user.isMfaEnabled()) {
            return AuthResponse.mfa(jwt.createMfaToken(user));
        }
        return completeLogin(user, client, "Password");
    }

    public AuthResponse verifyMfa(MfaVerifyRequest req, ClientInfo client) {
        Claims claims;
        try {
            claims = jwt.parse(req.mfaToken());
        } catch (JwtException | IllegalArgumentException e) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "MFA_TOKEN_INVALID", "Verification expired. Please sign in again.");
        }
        if (!JwtService.TYPE_MFA.equals(claims.get("typ", String.class))) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "MFA_TOKEN_INVALID", "Verification expired. Please sign in again.");
        }
        User user = users.findByEmailIgnoreCase(claims.getSubject()).orElseThrow(this::unauthorized);
        if (user.getStatus() != AccountStatus.ACTIVE) {
            throw locked(user);
        }
        if (!user.isMfaEnabled() || user.getMfaSecretEncrypted() == null) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "MFA_TOKEN_INVALID", "Verification expired. Please sign in again.");
        }
        String secret;
        try {
            secret = crypto.decrypt(user.getMfaSecretEncrypted());
        } catch (IllegalStateException e) {
            throw new ApiException(HttpStatus.CONFLICT, "MFA_KEY_CHANGED",
                    "MFA data cannot be read (server encryption key changed). Ask an administrator to reset your MFA.");
        }
        if (!totp.verify(secret, req.code())) {
            registerFailure(user, client, EventType.MFA_FAILURE, "Wrong MFA code");
            if (user.getStatus() == AccountStatus.LOCKED) throw locked(user);
            throw new ApiException(HttpStatus.UNAUTHORIZED, "MFA_INVALID", "The verification code is not correct.");
        }
        return completeLogin(user, client, "Password + MFA");
    }

    private AuthResponse completeLogin(User user, ClientInfo client, String method) {
        // Run detection before resetting counters so recent failures are visible to the rules.
        List<String> notices = monitor.analyzeSuccessfulLogin(user, client);

        user.setFailedAttempts(0);
        user.setLockedUntil(null);
        user.setLastLoginAt(Instant.now());
        user.setLastLoginIp(client.ip());
        users.save(user);

        UserSession session = sessions.create(user, client, jwt.accessTtl());
        String token = jwt.createAccessToken(user, session.getId(), session.getExpiresAt());

        monitor.record(EventSpec.of(EventType.LOGIN_SUCCESS, Severity.LOW, Outcome.SUCCESS)
                .user(user.getEmail()).client(client).resource("/api/auth/login")
                .details("Signed in with " + method + " from " + client.deviceLabel()));
        return new AuthResponse(false, null, token, session.getExpiresAt(), UserDto.from(user), notices);
    }

    private void registerFailure(User user, ClientInfo client, EventType type, String reason) {
        user.setFailedAttempts(user.getFailedAttempts() + 1);
        DetectionRule lockRule = rules.get(RuleService.ACCOUNT_LOCKOUT);
        boolean lockNow = lockRule.isEnabled() && user.getFailedAttempts() >= lockRule.getThreshold();
        if (lockNow) {
            user.setStatus(AccountStatus.LOCKED);
            user.setLockedUntil(Instant.now().plus(Duration.ofMinutes(Math.max(lockRule.getWindowMinutes(), 1))));
        }
        users.save(user);
        monitor.record(EventSpec.of(type, Severity.MEDIUM, Outcome.BLOCKED)
                .user(user.getEmail()).client(client).resource("/api/auth/login")
                .details(reason + " (attempt " + user.getFailedAttempts() + ")"));
        if (lockNow) {
            monitor.record(EventSpec.of(EventType.ACCOUNT_LOCKED, lockRule.getSeverity(), Outcome.BLOCKED)
                    .user(user.getEmail()).client(client).resource("/api/auth/login")
                    .details("Locked for " + lockRule.getWindowMinutes() + " minutes after "
                            + user.getFailedAttempts() + " failed attempts"));
        }
    }

    private void fail(String email, ClientInfo client, String reason) {
        monitor.record(EventSpec.of(EventType.LOGIN_FAILURE, Severity.MEDIUM, Outcome.BLOCKED)
                .user(email).client(client).resource("/api/auth/login").details(reason));
    }

    private ApiException unauthorized() {
        return new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", GENERIC_LOGIN_ERROR);
    }

    private ApiException locked(User user) {
        long minutes = user.getLockedUntil() == null ? 0
                : Math.max(1, Duration.between(Instant.now(), user.getLockedUntil()).toMinutes() + 1);
        return new ApiException(HttpStatus.LOCKED, "ACCOUNT_LOCKED",
                "Account temporarily locked because of too many failed attempts. Try again in about "
                        + minutes + " minute(s) or contact your administrator.");
    }

    // ----------------------------------------------------------------- logout

    public void logout(AuthUser principal, ClientInfo client) {
        sessions.revoke(principal.sessionId(), "User logout");
        monitor.record(EventSpec.of(EventType.LOGOUT, Severity.LOW, Outcome.INFO)
                .user(principal.email()).client(client).resource("/api/auth/logout").details("User signed out"));
    }

    // -------------------------------------------------------- password change

    public void changePassword(AuthUser principal, ChangePasswordRequest req, ClientInfo client) {
        User user = users.findById(principal.id()).orElseThrow(() -> ApiException.notFound("User not found"));
        if (!encoder.matches(req.currentPassword(), user.getPasswordHash())) {
            monitor.record(EventSpec.of(EventType.LOGIN_FAILURE, Severity.MEDIUM, Outcome.BLOCKED)
                    .user(user.getEmail()).client(client).resource("/api/me/password")
                    .details("Wrong current password during password change"));
            throw new ApiException(HttpStatus.BAD_REQUEST, "WRONG_PASSWORD", "Current password is not correct.");
        }
        if (encoder.matches(req.newPassword(), user.getPasswordHash())) {
            throw ApiException.badRequest("New password must be different from the current one.");
        }
        List<String> problems = policy.validate(req.newPassword(), user.getEmail(), user.getFullName());
        if (!problems.isEmpty()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "WEAK_PASSWORD", String.join(" ", problems));
        }
        rejectIfBreached(req.newPassword());
        user.setPasswordHash(encoder.encode(req.newPassword()));
        user.setMustChangePassword(false);
        user.setPasswordChangedAt(Instant.now());
        users.save(user);
        int revoked = sessions.revokeAll(user, "Password changed", principal.sessionId());
        monitor.record(EventSpec.of(EventType.PASSWORD_CHANGED, Severity.LOW, Outcome.SUCCESS)
                .user(user.getEmail()).client(client).resource("/api/me/password")
                .details("Password changed; " + revoked + " other session(s) signed out"));
    }

    private void rejectIfBreached(String password) {
        OptionalLong seen = breach.timesSeen(password);
        if (seen.isPresent() && seen.getAsLong() > 0) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "BREACHED_PASSWORD",
                    "This password has appeared in " + seen.getAsLong()
                            + " known data breaches. Please choose a different password.");
        }
    }

    // -------------------------------------------------------------------- MFA

    public Map<String, String> startMfaSetup(AuthUser principal) {
        User user = users.findById(principal.id()).orElseThrow(() -> ApiException.notFound("User not found"));
        if (user.isMfaEnabled()) {
            throw ApiException.badRequest("MFA is already enabled.");
        }
        String secret = totp.generateSecret();
        user.setMfaPendingSecretEncrypted(crypto.encrypt(secret));
        users.save(user);
        return Map.of("secret", secret, "otpauthUri", totp.otpAuthUri(secret, user.getEmail()));
    }

    public void enableMfa(AuthUser principal, String code, ClientInfo client) {
        User user = users.findById(principal.id()).orElseThrow(() -> ApiException.notFound("User not found"));
        if (user.getMfaPendingSecretEncrypted() == null) {
            throw ApiException.badRequest("Start MFA setup first.");
        }
        String secret = crypto.decrypt(user.getMfaPendingSecretEncrypted());
        if (!totp.verify(secret, code)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "MFA_INVALID", "Code is not correct. Check your phone's time and try again.");
        }
        user.setMfaSecretEncrypted(user.getMfaPendingSecretEncrypted());
        user.setMfaPendingSecretEncrypted(null);
        user.setMfaEnabled(true);
        users.save(user);
        monitor.record(EventSpec.of(EventType.MFA_ENABLED, Severity.LOW, Outcome.SUCCESS)
                .user(user.getEmail()).client(client).details("Authenticator app MFA enabled"));
    }

    public void disableMfa(AuthUser principal, String code, ClientInfo client) {
        User user = users.findById(principal.id()).orElseThrow(() -> ApiException.notFound("User not found"));
        if (!user.isMfaEnabled()) {
            throw ApiException.badRequest("MFA is not enabled.");
        }
        if (!totp.verify(crypto.decrypt(user.getMfaSecretEncrypted()), code)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "MFA_INVALID", "Code is not correct.");
        }
        user.setMfaEnabled(false);
        user.setMfaSecretEncrypted(null);
        users.save(user);
        monitor.record(EventSpec.of(EventType.MFA_DISABLED, Severity.MEDIUM, Outcome.INFO)
                .user(user.getEmail()).client(client).details("MFA turned off by the user"));
    }
}
