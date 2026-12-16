package com.accessshield.service;

import com.accessshield.exception.ApiException;
import com.accessshield.model.Alert;
import com.accessshield.model.AlertStatus;
import com.accessshield.model.Severity;
import com.accessshield.repository.AlertRepository;
import com.accessshield.repository.UserRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

@Service
public class AlertService {

    /** Parameters for a new alert. */
    public record AlertSpec(String ruleKey, Severity severity, String title, String description,
                            String affectedUser, String sourceIp, String resource, String recommendedAction,
                            boolean simulated, Long triggerEventId, int dedupMinutes) {
    }

    public record RaiseResult(Alert alert, boolean created) {
    }

    private final AlertRepository repository;
    private final UserRepository userRepository;

    public AlertService(AlertRepository repository, UserRepository userRepository) {
        this.repository = repository;
        this.userRepository = userRepository;
    }

    /**
     * Creates an alert, or - if the same rule already has an open alert for the same user/IP
     * recently - increases its occurrence count instead (prevents alert floods).
     */
    @Transactional
    public synchronized RaiseResult raise(AlertSpec s) {
        int window = Math.max(s.dedupMinutes(), 10);
        String user = s.affectedUser() == null ? null : s.affectedUser().toLowerCase();
        List<Alert> dup = repository.findOpenDuplicates(s.ruleKey(), user, s.sourceIp(),
                Instant.now().minus(Duration.ofMinutes(window)));
        if (!dup.isEmpty()) {
            Alert a = dup.get(0);
            a.setOccurrences(a.getOccurrences() + 1);
            a.setLastSeenAt(Instant.now());
            if (s.severity().ordinal() > a.getSeverity().ordinal()) {
                a.setSeverity(s.severity());
                a.setTitle(s.title());
            }
            return new RaiseResult(repository.save(a), false);
        }
        Alert a = new Alert();
        a.setRuleKey(s.ruleKey());
        a.setSeverity(s.severity());
        a.setTitle(s.title());
        a.setDescription(s.description());
        a.setAffectedUser(user);
        a.setSourceIp(s.sourceIp());
        a.setAffectedResource(s.resource());
        a.setRecommendedAction(s.recommendedAction());
        a.setSimulated(s.simulated());
        a.setTriggerEventId(s.triggerEventId());
        return new RaiseResult(repository.save(a), true);
    }

    public Page<Alert> search(AlertStatus status, Severity severity, boolean includeSimulated, int page, int size) {
        return repository.search(status, severity, includeSimulated, PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 100)));
    }

    public Alert get(Long id) {
        return repository.findById(id).orElseThrow(() -> ApiException.notFound("Alert not found"));
    }

    @Transactional
    public Alert acknowledge(Long id, String by) {
        Alert a = get(id);
        if (a.getStatus() == AlertStatus.OPEN) {
            a.setStatus(AlertStatus.ACKNOWLEDGED);
        }
        return repository.save(a);
    }

    @Transactional
    public Alert resolve(Long id, String by, String note) {
        Alert a = get(id);
        if (a.getStatus() != AlertStatus.RESOLVED) {
            a.setStatus(AlertStatus.RESOLVED);
            a.setResolvedAt(Instant.now());
            a.setResolvedBy(by);
            a.setResolutionNote(note == null ? null : note.length() > 500 ? note.substring(0, 500) : note);
            if (a.getAffectedUser() != null) {
                userRepository.findByEmailIgnoreCase(a.getAffectedUser()).ifPresent(u -> {
                    u.setRiskScore(u.getRiskScore() - 10);
                    userRepository.save(u);
                });
            }
        }
        return repository.save(a);
    }

    public List<Alert> since(Instant after) {
        return repository.findByLastSeenAtAfterOrderByLastSeenAtDesc(after);
    }
}
