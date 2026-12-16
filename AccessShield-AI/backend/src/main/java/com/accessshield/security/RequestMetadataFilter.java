package com.accessshield.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.regex.Pattern;

/** First filter: works out the client IP, user agent and device fingerprint. */
public class RequestMetadataFilter extends OncePerRequestFilter {

    private static final Pattern IPV4 = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");

    private final SimulationKeyHolder simulationKey;
    private final boolean trustForwardedHeaders;

    public RequestMetadataFilter(SimulationKeyHolder simulationKey, boolean trustForwardedHeaders) {
        this.simulationKey = simulationKey;
        this.trustForwardedHeaders = trustForwardedHeaders;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        boolean simulated = simulationKey.matches(request.getHeader(SimulationKeyHolder.KEY_HEADER));

        String ip = request.getRemoteAddr();
        if (simulated) {
            String simIp = request.getHeader(SimulationKeyHolder.IP_HEADER);
            ip = (simIp != null && IPV4.matcher(simIp).matches()) ? simIp : "198.51.100.10";
        } else if (trustForwardedHeaders) {
            String xff = request.getHeader("X-Forwarded-For");
            if (xff != null && !xff.isBlank()) {
                ip = xff.split(",")[0].trim();
            }
        }
        if (ip != null && ip.length() > 64) {
            ip = ip.substring(0, 64);
        }

        String ua = request.getHeader("User-Agent");
        ua = ua == null ? "unknown" : (ua.length() > 300 ? ua.substring(0, 300) : ua);
        String lang = request.getHeader("Accept-Language");
        String fingerprint = sha256(ua + "|" + (lang == null ? "" : lang));

        request.setAttribute(ClientInfo.ATTRIBUTE, new ClientInfo(ip, ua, fingerprint, simulated));
        chain.doFilter(request, response);
    }

    static String sha256(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
