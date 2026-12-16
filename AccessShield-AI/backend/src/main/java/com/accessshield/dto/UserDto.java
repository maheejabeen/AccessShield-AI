package com.accessshield.dto;

import com.accessshield.model.User;

import java.time.Instant;

/** Safe view of a user (never includes password hash or MFA secret). */
public record UserDto(Long id, String fullName, String email, String role, String status, String department,
                      String organization, boolean mfaEnabled, boolean mustChangePassword, int riskScore,
                      int failedAttempts, Instant lockedUntil, Instant lastLoginAt, String lastLoginIp,
                      Instant createdAt) {

    public static UserDto from(User u) {
        return new UserDto(u.getId(), u.getFullName(), u.getEmail(), u.getRole().name(), u.getStatus().name(),
                u.getDepartment(), u.getOrganization() != null ? u.getOrganization().getName() : null,
                u.isMfaEnabled(), u.isMustChangePassword(), u.getRiskScore(), u.getFailedAttempts(),
                u.getLockedUntil(), u.getLastLoginAt(), u.getLastLoginIp(), u.getCreatedAt());
    }
}
