package com.accessshield.security;

import com.accessshield.detection.SecurityMonitor;
import com.accessshield.model.AccountStatus;
import com.accessshield.model.EventType;
import com.accessshield.model.Outcome;
import com.accessshield.model.Severity;
import com.accessshield.model.User;
import com.accessshield.model.UserSession;
import com.accessshield.repository.UserSessionRepository;
import com.accessshield.service.EventSpec;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Validates "Authorization: Bearer <jwt>".
 * Besides the signature and expiry, it checks that the session (jti) still exists, is not
 * revoked, and that the account is active. Role is read from the database, not trusted from the token.
 */
public class JwtAuthFilter extends OncePerRequestFilter {

    private static final Set<String> ALLOWED_WHILE_PASSWORD_CHANGE =
            Set.of("/api/me", "/api/me/password", "/api/auth/logout");

    private final JwtService jwtService;
    private final UserSessionRepository sessions;
    private final SecurityMonitor monitor;

    public JwtAuthFilter(JwtService jwtService, UserSessionRepository sessions, SecurityMonitor monitor) {
        this.jwtService = jwtService;
        this.sessions = sessions;
        this.monitor = monitor;
    }

    private static boolean isPublic(String path) {
        return path.startsWith("/api/public/") || path.equals("/api/auth/login")
                || path.equals("/api/auth/register") || path.equals("/api/auth/mfa/verify");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String header = request.getHeader("Authorization");
        if (header == null || !header.startsWith("Bearer ")) {
            chain.doFilter(request, response);
            return;
        }
        String path = request.getRequestURI();
        boolean publicPath = isPublic(path);
        String token = header.substring(7).trim();
        ClientInfo client = ClientInfo.of(request);
        String resource = request.getMethod() + " " + path;

        Claims claims;
        try {
            claims = jwtService.parse(token);
        } catch (ExpiredJwtException ex) {
            if (publicPath) { chain.doFilter(request, response); return; }
            monitor.record(EventSpec.of(EventType.EXPIRED_TOKEN, Severity.LOW, Outcome.BLOCKED)
                    .user(ex.getClaims() != null ? ex.getClaims().getSubject() : null).client(client).resource(resource)
                    .details("Expired JWT rejected"));
            JsonResponses.write(response, 401, "TOKEN_EXPIRED", "Your session has expired. Please sign in again.");
            return;
        } catch (JwtException | IllegalArgumentException ex) {
            if (publicPath) { chain.doFilter(request, response); return; }
            monitor.record(EventSpec.of(EventType.INVALID_TOKEN, Severity.MEDIUM, Outcome.BLOCKED)
                    .client(client).resource(resource)
                    .details("Invalid JWT rejected: " + ex.getClass().getSimpleName()));
            JsonResponses.write(response, 401, "TOKEN_INVALID", "Invalid authentication token.");
            return;
        }

        if (!JwtService.TYPE_ACCESS.equals(claims.get("typ", String.class))) {
            if (publicPath) { chain.doFilter(request, response); return; }
            monitor.record(EventSpec.of(EventType.INVALID_TOKEN, Severity.MEDIUM, Outcome.BLOCKED)
                    .user(claims.getSubject()).client(client).resource(resource)
                    .details("Wrong token type used as access token"));
            JsonResponses.write(response, 401, "TOKEN_INVALID", "Invalid authentication token.");
            return;
        }

        Optional<UserSession> sessionOpt = claims.getId() == null ? Optional.empty() : sessions.findById(claims.getId());
        if (sessionOpt.isEmpty() || !sessionOpt.get().isActive()
                || !sessionOpt.get().getUser().getEmail().equalsIgnoreCase(claims.getSubject())) {
            if (publicPath) { chain.doFilter(request, response); return; }
            monitor.record(EventSpec.of(EventType.REVOKED_SESSION_USE, Severity.HIGH, Outcome.BLOCKED)
                    .user(claims.getSubject()).client(client).resource(resource)
                    .details("Token belongs to a revoked, logged-out or unknown session"));
            JsonResponses.write(response, 401, "SESSION_REVOKED", "This session is no longer valid. Please sign in again.");
            return;
        }

        UserSession session = sessionOpt.get();
        User user = session.getUser();
        if (user.getStatus() != AccountStatus.ACTIVE) {
            JsonResponses.write(response, 403, "ACCOUNT_" + user.getStatus().name(),
                    "Your account is " + user.getStatus().name().toLowerCase() + ". Contact your administrator.");
            return;
        }
        if (user.isMustChangePassword() && !ALLOWED_WHILE_PASSWORD_CHANGE.contains(path)) {
            JsonResponses.write(response, 403, "PASSWORD_CHANGE_REQUIRED", "You must change your password before continuing.");
            return;
        }

        // Update "last seen" at most once per minute to keep DB writes low.
        if (session.getLastSeenAt() == null || session.getLastSeenAt().isBefore(Instant.now().minus(Duration.ofMinutes(1)))) {
            session.setLastSeenAt(Instant.now());
            sessions.save(session);
        }

        AuthUser principal = new AuthUser(user.getId(), user.getEmail(), user.getRole(), session.getId());
        var auth = new UsernamePasswordAuthenticationToken(principal, null,
                List.of(new SimpleGrantedAuthority("ROLE_" + user.getRole().name())));
        SecurityContextHolder.getContext().setAuthentication(auth);
        chain.doFilter(request, response);
    }
}
