package com.accessshield.security;

import com.accessshield.model.User;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.UUID;

/** Creates and validates HS256 JWTs. Access tokens carry the session id as "jti". */
@Service
public class JwtService {

    private static final Logger log = LoggerFactory.getLogger(JwtService.class);
    public static final String TYPE_ACCESS = "access";
    public static final String TYPE_MFA = "mfa";

    private final SecretKey key;
    private final String issuer;
    private final Duration accessTtl;

    public JwtService(@Value("${app.security.jwt.secret:}") String secret,
                      @Value("${app.security.jwt.issuer}") String issuer,
                      @Value("${app.security.jwt.expiration-minutes}") long expirationMinutes) {
        byte[] keyBytes;
        if (secret == null || secret.isBlank()) {
            log.warn("JWT secret not configured - using a random key. Tokens will be invalid after restart.");
            keyBytes = new byte[64];
            new SecureRandom().nextBytes(keyBytes);
        } else {
            keyBytes = Base64.getDecoder().decode(secret.trim());
            if (keyBytes.length < 32) {
                throw new IllegalStateException("JWT secret must be at least 256 bits (32 bytes, base64 encoded).");
            }
        }
        this.key = Keys.hmacShaKeyFor(keyBytes);
        this.issuer = issuer;
        this.accessTtl = Duration.ofMinutes(expirationMinutes);
    }

    public Duration accessTtl() {
        return accessTtl;
    }

    public String createAccessToken(User user, String sessionId, Instant expiresAt) {
        return Jwts.builder()
                .issuer(issuer)
                .subject(user.getEmail())
                .id(sessionId)
                .claim("role", user.getRole().name())
                .claim("typ", TYPE_ACCESS)
                .issuedAt(new Date())
                .expiration(Date.from(expiresAt))
                .signWith(key)
                .compact();
    }

    /** Short-lived token proving the password step passed; only usable at /api/auth/mfa/verify. */
    public String createMfaToken(User user) {
        return Jwts.builder()
                .issuer(issuer)
                .subject(user.getEmail())
                .id(UUID.randomUUID().toString())
                .claim("typ", TYPE_MFA)
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plus(Duration.ofMinutes(5))))
                .signWith(key)
                .compact();
    }

    /** Used only by the Simulation Lab to test that expired tokens are rejected. */
    public String createExpiredTokenForSimulation(User user, String sessionId) {
        Instant past = Instant.now().minus(Duration.ofHours(2));
        return Jwts.builder()
                .issuer(issuer)
                .subject(user.getEmail())
                .id(sessionId)
                .claim("role", user.getRole().name())
                .claim("typ", TYPE_ACCESS)
                .issuedAt(Date.from(past))
                .expiration(Date.from(past.plus(Duration.ofMinutes(30))))
                .signWith(key)
                .compact();
    }

    /**
     * Validates signature, issuer and expiry.
     * @throws io.jsonwebtoken.ExpiredJwtException when expired
     * @throws JwtException for any other problem (bad signature, malformed, wrong issuer)
     */
    public Claims parse(String token) {
        return Jwts.parser()
                .verifyWith(key)
                .requireIssuer(issuer)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }
}
