package com.accessshield.repository;

import com.accessshield.model.EventType;
import com.accessshield.model.Outcome;
import com.accessshield.model.SecurityEvent;
import com.accessshield.model.Severity;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;

public interface SecurityEventRepository extends JpaRepository<SecurityEvent, Long>, JpaSpecificationExecutor<SecurityEvent> {

    Optional<SecurityEvent> findTopByOrderByIdDesc();

    List<SecurityEvent> findByIdGreaterThanOrderByIdAsc(Long id, Pageable pageable);

    long countByEventTypeAndUserEmailIgnoreCaseAndCreatedAtAfter(EventType type, String email, Instant after);

    long countByEventTypeInAndIpAddressAndCreatedAtAfter(Collection<EventType> types, String ip, Instant after);

    long countByEventTypeAndIpAddressAndCreatedAtAfter(EventType type, String ip, Instant after);

    long countByEventTypeAndUserEmailIgnoreCaseAndIpAddressAndCreatedAtAfter(EventType type, String email, String ip, Instant after);

    @Query("select count(distinct e.userEmail) from SecurityEvent e where e.eventType = :type "
            + "and e.ipAddress = :ip and e.createdAt > :after")
    long countDistinctEmailsByTypeAndIp(@Param("type") EventType type, @Param("ip") String ip, @Param("after") Instant after);

    List<SecurityEvent> findTop20ByUserEmailIgnoreCaseOrderByCreatedAtDesc(String email);

    // ---- dashboard / report aggregates ----
    @Query("select count(e) from SecurityEvent e where e.eventType = :type and e.createdAt >= :from and (:sim = true or e.simulated = false)")
    long countType(@Param("type") EventType type, @Param("from") Instant from, @Param("sim") boolean includeSimulated);

    @Query("select count(e) from SecurityEvent e where e.outcome = :outcome and e.createdAt >= :from and (:sim = true or e.simulated = false)")
    long countOutcome(@Param("outcome") Outcome outcome, @Param("from") Instant from, @Param("sim") boolean includeSimulated);

    @Query("select count(e) from SecurityEvent e where e.severity in :sev and e.createdAt >= :from and (:sim = true or e.simulated = false)")
    long countSeverityIn(@Param("sev") Collection<Severity> severities, @Param("from") Instant from, @Param("sim") boolean includeSimulated);

    @Query("select e from SecurityEvent e where e.createdAt >= :from and e.createdAt < :to and (:sim = true or e.simulated = false) order by e.createdAt asc")
    List<SecurityEvent> findBetween(@Param("from") Instant from, @Param("to") Instant to, @Param("sim") boolean includeSimulated);

    @Query("select e.eventType, count(e) from SecurityEvent e where e.createdAt >= :from and (:sim = true or e.simulated = false) group by e.eventType")
    List<Object[]> countByType(@Param("from") Instant from, @Param("sim") boolean includeSimulated);

    long countBySimulatedTrueAndCreatedAtAfter(Instant after);
}
