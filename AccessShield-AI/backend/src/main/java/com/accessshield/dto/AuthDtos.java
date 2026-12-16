package com.accessshield.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.List;

/** Request/response bodies for authentication. */
public final class AuthDtos {

    private AuthDtos() {
    }

    public record RegisterRequest(
            @NotBlank @Size(min = 2, max = 100)
            @Pattern(regexp = "^[\\p{L} .'-]+$", message = "may contain letters, spaces, dots, apostrophes and hyphens only")
            String fullName,
            @NotBlank @Email @Size(max = 150) String email,
            @NotBlank @Size(max = 128) String password,
            @Size(max = 100) @Pattern(regexp = "^[\\p{L}0-9 &.,'-]*$", message = "contains invalid characters") String department) {
    }

    public record LoginRequest(@NotBlank @Size(max = 150) String email,
                               @NotBlank @Size(max = 128) String password) {
    }

    public record MfaVerifyRequest(@NotBlank String mfaToken, @NotBlank @Pattern(regexp = "\\d{6}") String code) {
    }

    public record ChangePasswordRequest(@NotBlank String currentPassword, @NotBlank @Size(max = 128) String newPassword) {
    }

    public record MfaCodeRequest(@NotBlank @Pattern(regexp = "\\d{6}") String code) {
    }

    public record AuthResponse(boolean mfaRequired, String mfaToken, String token, Instant expiresAt,
                               UserDto user, List<String> securityNotices) {
        public static AuthResponse mfa(String mfaToken) {
            return new AuthResponse(true, mfaToken, null, null, null, List.of());
        }
    }
}
