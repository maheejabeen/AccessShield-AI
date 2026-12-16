package com.accessshield.service;

import com.accessshield.model.SecurityEvent;
import com.accessshield.repository.SecurityEventRepository;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Writes tamper-evident audit records. Each event's hash covers its own fields plus the previous
 * event's hash. If anyone edits or deletes a row directly in the database, verifyChain() reports it.
 * Events are saved in their own transaction, so they are kept even when the request itself fails.
 */
@Service
public class AuditService {

    public static final String GENESIS = "GENESIS";

    private final SecurityEventRepository repository;
    private final TransactionTemplate tx;
    private String lastHash;

    public AuditService(SecurityEventRepository repository, PlatformTransactionManager tm) {
        this.repository = repository;
        this.tx = new TransactionTemplate(tm);
        this.tx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    public synchronized SecurityEvent persist(EventSpec spec) {
        if (lastHash == null) {
            lastHash = repository.findTopByOrderByIdDesc().map(SecurityEvent::getHash).orElse(GENESIS);
        }
        SecurityEvent e = new SecurityEvent();
        e.setEventType(spec.type);
        e.setSeverity(spec.severity);
        e.setOutcome(spec.outcome);
        e.setUserEmail(trim(spec.email == null ? null : spec.email.toLowerCase(), 150));
        e.setIpAddress(trim(spec.client.ip(), 64));
        e.setUserAgent(trim(spec.client.userAgent(), 300));
        e.setResource(trim(spec.resource, 200));
        e.setDetails(trim(spec.details, 1000));
        e.setSimulated(spec.client.simulated());
        e.setCreatedAt(Instant.now().truncatedTo(ChronoUnit.MILLIS));
        e.setPreviousHash(lastHash);
        e.setHash(computeHash(e, lastHash));
        SecurityEvent saved = tx.execute(status -> repository.save(e));
        lastHash = saved.getHash();
        return saved;
    }

    /** Re-computes the whole hash chain in batches. */
    public Map<String, Object> verifyChain() {
        String prev = GENESIS;
        long checked = 0;
        long lastId = 0;
        Map<String, Object> result = new LinkedHashMap<>();
        while (true) {
            List<SecurityEvent> batch = repository.findByIdGreaterThanOrderByIdAsc(lastId, PageRequest.of(0, 500));
            if (batch.isEmpty()) break;
            for (SecurityEvent e : batch) {
                checked++;
                String expected = computeHash(e, prev);
                if (!prev.equals(e.getPreviousHash()) || !expected.equals(e.getHash())) {
                    result.put("valid", false);
                    result.put("checked", checked);
                    result.put("firstInvalidEventId", e.getId());
                    result.put("message", "Audit chain broken at event #" + e.getId()
                            + ". The record was modified or an earlier record was deleted.");
                    return result;
                }
                prev = e.getHash();
                lastId = e.getId();
            }
        }
        result.put("valid", true);
        result.put("checked", checked);
        result.put("message", checked + " audit records verified. No tampering detected.");
        return result;
    }

    static String computeHash(SecurityEvent e, String previousHash) {
        String data = String.join("|",
                previousHash,
                String.valueOf(e.getEventType()),
                String.valueOf(e.getSeverity()),
                String.valueOf(e.getOutcome()),
                String.valueOf(e.getUserEmail()),
                String.valueOf(e.getIpAddress()),
                String.valueOf(e.getUserAgent()),
                String.valueOf(e.getResource()),
                String.valueOf(e.getDetails()),
                String.valueOf(e.isSimulated()),
                String.valueOf(e.getCreatedAt().toEpochMilli()));
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    private static String trim(String s, int max) {
        if (s == null) return null;
        return s.length() > max ? s.substring(0, max) : s;
    }
}
