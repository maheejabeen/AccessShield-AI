package com.accessshield.service;

import com.accessshield.exception.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.HexFormat;
import java.util.OptionalLong;

/**
 * Checks passwords against the Have I Been Pwned "Pwned Passwords" database using k-anonymity:
 * only the first 5 hex characters of the SHA-1 hash leave the server, so the password
 * (and even its full hash) is never shared or stored.
 */
@Service
public class BreachCheckService {

    private static final Logger log = LoggerFactory.getLogger(BreachCheckService.class);

    private final boolean enabled;
    private final String apiUrl;
    private final HttpClient client;
    private final Duration timeout;

    public BreachCheckService(@Value("${app.breach-check.enabled:true}") boolean enabled,
                              @Value("${app.breach-check.api-url}") String apiUrl,
                              @Value("${app.breach-check.timeout-seconds:4}") int timeoutSeconds) {
        this.enabled = enabled;
        this.apiUrl = apiUrl;
        this.timeout = Duration.ofSeconds(timeoutSeconds);
        this.client = HttpClient.newBuilder().connectTimeout(timeout).build();
    }

    public boolean isEnabled() {
        return enabled;
    }

    /** Returns the SHA-1 range list for a 5-char hash prefix (used by the browser-side checker). */
    public String range(String prefix) {
        if (!enabled) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "BREACH_CHECK_DISABLED", "Breach checking is disabled.");
        }
        if (prefix == null || !prefix.matches("[0-9A-Fa-f]{5}")) {
            throw ApiException.badRequest("Prefix must be exactly 5 hexadecimal characters.");
        }
        try {
            HttpRequest req = HttpRequest.newBuilder(URI.create(apiUrl + prefix.toUpperCase()))
                    .timeout(timeout)
                    .header("Add-Padding", "true")
                    .header("User-Agent", "AccessShield-AI")
                    .GET().build();
            HttpResponse<String> res = client.send(req, HttpResponse.BodyHandlers.ofString());
            if (res.statusCode() != 200) {
                throw new ApiException(HttpStatus.BAD_GATEWAY, "BREACH_SOURCE_ERROR", "Breach database returned an error.");
            }
            return res.body();
        } catch (ApiException e) {
            throw e;
        } catch (Exception e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            log.warn("Breach range lookup failed: {}", e.getMessage());
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "BREACH_SOURCE_UNREACHABLE",
                    "Could not reach the breach database. Check the server's internet connection.");
        }
    }

    /**
     * Server-side check at registration / password change.
     * Returns the breach count, or empty if the service could not be reached (fail-open).
     */
    public OptionalLong timesSeen(String password) {
        if (!enabled) return OptionalLong.empty();
        try {
            String sha1 = HexFormat.of().withUpperCase()
                    .formatHex(MessageDigest.getInstance("SHA-1").digest(password.getBytes(StandardCharsets.UTF_8)));
            String body = range(sha1.substring(0, 5));
            String suffix = sha1.substring(5);
            for (String line : body.split("\\r?\\n")) {
                String[] parts = line.trim().split(":");
                if (parts.length == 2 && parts[0].equalsIgnoreCase(suffix)) {
                    long count = Long.parseLong(parts[1].trim());
                    return count > 0 ? OptionalLong.of(count) : OptionalLong.of(0);
                }
            }
            return OptionalLong.of(0);
        } catch (Exception e) {
            log.info("Breach check skipped (service unavailable): {}", e.getMessage());
            return OptionalLong.empty();
        }
    }
}
