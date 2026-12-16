package com.accessshield.security;

import com.accessshield.model.Role;

/** The authenticated principal placed in the SecurityContext by JwtAuthFilter. */
public record AuthUser(Long id, String email, Role role, String sessionId) {
}
