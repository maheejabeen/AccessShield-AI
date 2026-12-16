package com.accessshield.repository;

import com.accessshield.model.Alert;
import com.accessshield.model.AlertStatus;
import com.accessshield.model.Severity;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

public interface AlertRepository extends JpaRepository<Alert, Long> {

    @Query("select a from Alert a where a.ruleKey = :rule and a.status <> com.accessshield.model.AlertStatus.RESOLVED "
            + "and ((:user is null and a.affectedUser is null) or a.affectedUser = :user) "
            + "and ((:ip is null and a.sourceIp is null) or a.sourceIp = :ip) "
            + "and a.lastSeenAt > :after order by a.id desc")
    List<Alert> findOpenDuplicates(@Param("rule") String rule, @Param("user") String user, @Param("ip") String ip,
                                   @Param("after") Instant after);

    @Query("select a from Alert a where (:status is null or a.status = :status) and (:severity is null or a.severity = :severity) "
            + "and (:sim = true or a.simulated = false) order by a.lastSeenAt desc")
    Page<Alert> search(@Param("status") AlertStatus status, @Param("severity") Severity severity,
                       @Param("sim") boolean includeSimulated, Pageable pageable);

    List<Alert> findTop10ByOrderByLastSeenAtDesc();

    List<Alert> findTop10BySimulatedFalseOrderByLastSeenAtDesc();

    List<Alert> findByLastSeenAtAfterOrderByLastSeenAtDesc(Instant after);

    long countByStatus(AlertStatus status);

    @Query("select a.severity, count(a) from Alert a where a.createdAt >= :from and (:sim = true or a.simulated = false) group by a.severity")
    List<Object[]> countBySeverity(@Param("from") Instant from, @Param("sim") boolean includeSimulated);

    @Query("select count(a) from Alert a where a.createdAt >= :from and a.createdAt < :to and (:sim = true or a.simulated = false)")
    long countCreatedBetween(@Param("from") Instant from, @Param("to") Instant to, @Param("sim") boolean includeSimulated);

    @Query("select count(a) from Alert a where a.resolvedAt >= :from and a.resolvedAt < :to and (:sim = true or a.simulated = false)")
    long countResolvedBetween(@Param("from") Instant from, @Param("to") Instant to, @Param("sim") boolean includeSimulated);

    long countBySimulatedTrueAndCreatedAtAfter(Instant after);

    Optional<Alert> findFirstByOrderByIdDesc();
}
