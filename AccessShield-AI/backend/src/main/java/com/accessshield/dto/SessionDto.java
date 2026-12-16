package com.accessshield.dto;

import com.accessshield.model.UserSession;
import com.accessshield.security.ClientInfo;

import java.time.Instant;

public record SessionDto(String id, String userEmail, String userName, String role, String ipAddress, String device,
                         Instant createdAt, Instant expiresAt, Instant lastSeenAt, boolean active, boolean current,
                         boolean simulated) {

    public static SessionDto from(UserSession s, String currentSessionId) {
        String device = new ClientInfo(s.getIpAddress(), s.getUserAgent(), "", false).deviceLabel();
        return new SessionDto(s.getId(), s.getUser().getEmail(), s.getUser().getFullName(), s.getUser().getRole().name(),
                s.getIpAddress(), device, s.getCreatedAt(), s.getExpiresAt(), s.getLastSeenAt(), s.isActive(),
                s.getId().equals(currentSessionId), s.isSimulated());
    }
}
