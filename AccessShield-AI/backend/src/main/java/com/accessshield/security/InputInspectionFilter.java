package com.accessshield.security;

import com.accessshield.detection.PayloadInspector;
import com.accessshield.detection.PayloadInspector.Finding;
import com.accessshield.detection.RuleService;
import com.accessshield.detection.SecurityMonitor;
import com.accessshield.model.EventType;
import com.accessshield.model.Outcome;
import com.accessshield.service.EventSpec;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Iterator;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Lightweight web application firewall layer.
 * Checks query parameters and JSON string fields for SQL injection / XSS signatures and
 * blocks the request (HTTP 400) when found. Password fields are never inspected or logged.
 */
public class InputInspectionFilter extends OncePerRequestFilter {

    private static final int MAX_BODY = 256 * 1024;
    private static final Set<String> SKIP_FIELDS = Set.of("password", "currentpassword", "newpassword",
            "confirmpassword", "code", "mfatoken", "token");

    private final PayloadInspector inspector;
    private final SecurityMonitor monitor;
    private final RuleService rules;
    private final ObjectMapper mapper = new ObjectMapper();

    public InputInspectionFilter(PayloadInspector inspector, SecurityMonitor monitor, RuleService rules) {
        this.inspector = inspector;
        this.monitor = monitor;
        this.rules = rules;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String p = request.getRequestURI();
        // Phishing analyzer receives suspicious text on purpose; the lab sends test payloads via HTTP and must be inspected.
        return !p.startsWith("/api/") || p.startsWith("/api/phishing/") || "OPTIONS".equalsIgnoreCase(request.getMethod());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (!rules.enabled(RuleService.INJECTION)) {
            chain.doFilter(request, response);
            return;
        }

        // 1) Query parameters
        for (Map.Entry<String, String[]> e : request.getParameterMap().entrySet()) {
            for (String v : e.getValue()) {
                Optional<Finding> f = inspector.inspect(v);
                if (f.isPresent()) {
                    block(request, response, f.get(), "query parameter '" + e.getKey() + "'", v);
                    return;
                }
            }
        }

        // 2) JSON body
        HttpServletRequest toPass = request;
        String ct = request.getContentType();
        if (ct != null && ct.toLowerCase(Locale.ROOT).contains("application/json")) {
            byte[] body = request.getInputStream().readNBytes(MAX_BODY + 1);
            if (body.length > MAX_BODY) {
                JsonResponses.write(response, 413, "PAYLOAD_TOO_LARGE", "Request body is too large.");
                return;
            }
            toPass = new CachedBodyRequest(request, body);
            if (body.length > 0) {
                try {
                    JsonNode root = mapper.readTree(body);
                    String[] hit = new String[2];
                    Optional<Finding> f = scan(root, "", hit);
                    if (f.isPresent()) {
                        block(request, response, f.get(), "field '" + hit[0] + "'", hit[1]);
                        return;
                    }
                } catch (IOException ignored) {
                    // Invalid JSON: let the controller return a normal 400.
                }
            }
        }
        chain.doFilter(toPass, response);
    }

    private Optional<Finding> scan(JsonNode node, String path, String[] hit) {
        if (node == null) return Optional.empty();
        if (node.isTextual()) {
            Optional<Finding> f = inspector.inspect(node.asText());
            if (f.isPresent()) {
                hit[0] = path.isEmpty() ? "(root)" : path;
                hit[1] = node.asText();
            }
            return f;
        }
        if (node.isObject()) {
            Iterator<Map.Entry<String, JsonNode>> it = node.fields();
            while (it.hasNext()) {
                Map.Entry<String, JsonNode> e = it.next();
                if (SKIP_FIELDS.contains(e.getKey().toLowerCase(Locale.ROOT))) continue;
                Optional<Finding> f = scan(e.getValue(), path.isEmpty() ? e.getKey() : path + "." + e.getKey(), hit);
                if (f.isPresent()) return f;
            }
        } else if (node.isArray()) {
            for (int i = 0; i < node.size(); i++) {
                Optional<Finding> f = scan(node.get(i), path + "[" + i + "]", hit);
                if (f.isPresent()) return f;
            }
        }
        return Optional.empty();
    }

    private void block(HttpServletRequest request, HttpServletResponse response, Finding f, String where, String value)
            throws IOException {
        ClientInfo client = ClientInfo.of(request);
        EventType type = f.type() == PayloadInspector.AttackType.SQL_INJECTION
                ? EventType.SQL_INJECTION_ATTEMPT : EventType.XSS_ATTEMPT;
        String snippet = value.length() > 120 ? value.substring(0, 120) + "..." : value;
        var auth = org.springframework.security.core.context.SecurityContextHolder.getContext().getAuthentication();
        String email = auth != null && auth.getPrincipal() instanceof AuthUser au ? au.email() : null;
        monitor.record(EventSpec.of(type, rules.get(RuleService.INJECTION).getSeverity(), Outcome.BLOCKED)
                .user(email).client(client).resource(request.getMethod() + " " + request.getRequestURI())
                .details("Signature: " + f.signature() + " in " + where + ". Payload: " + snippet));
        JsonResponses.write(response, 400, "MALICIOUS_INPUT",
                "The request was blocked because it contains potentially malicious input.");
    }
}
