package com.accessshield.service;

import com.accessshield.exception.ApiException;
import com.accessshield.model.User;
import com.accessshield.model.UserSession;
import com.accessshield.repository.UserSessionRepository;
import com.accessshield.security.ClientInfo;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Service
public class SessionService {

    private final UserSessionRepository repository;

    public SessionService(UserSessionRepository repository) {
        this.repository = repository;
    }

    public UserSession create(User user, ClientInfo client, Duration ttl) {
        UserSession s = new UserSession();
        s.setId(UUID.randomUUID().toString());
        s.setUser(user);
        s.setIpAddress(client.ip());
        s.setUserAgent(client.userAgent());
        s.setExpiresAt(Instant.now().plus(ttl));
        s.setLastSeenAt(Instant.now());
        s.setSimulated(client.simulated());
        return repository.save(s);
    }

    public UserSession get(String id) {
        return repository.findById(id).orElseThrow(() -> ApiException.notFound("Session not found"));
    }

    public UserSession revoke(String id, String reason) {
        UserSession s = get(id);
        if (!s.isRevoked()) {
            s.setRevoked(true);
            s.setRevokedAt(Instant.now());
            s.setRevokedReason(reason);
            repository.save(s);
        }
        return s;
    }

    public int revokeAll(User user, String reason, String exceptSessionId) {
        int n = 0;
        for (UserSession s : repository.findActiveByUser(user, Instant.now())) {
            if (s.getId().equals(exceptSessionId)) continue;
            s.setRevoked(true);
            s.setRevokedAt(Instant.now());
            s.setRevokedReason(reason);
            repository.save(s);
            n++;
        }
        return n;
    }

    public List<UserSession> activeForUser(User user) {
        return repository.findActiveByUser(user, Instant.now());
    }

    public List<UserSession> allActive() {
        return repository.findActive(Instant.now());
    }
}
