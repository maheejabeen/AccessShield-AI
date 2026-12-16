package com.accessshield.model;

import jakarta.persistence.*;
import java.time.Instant;

/**
 * Audit record. Each event stores the SHA-256 hash of the previous event,
 * forming a hash chain, so editing or deleting old rows can be detected.
 */
@Entity
@Table(name = "security_events", indexes = {
        @Index(name = "idx_events_created", columnList = "createdAt"),
        @Index(name = "idx_events_type", columnList = "eventType"),
        @Index(name = "idx_events_email", columnList = "userEmail"),
        @Index(name = "idx_events_ip", columnList = "ipAddress")
})
public class SecurityEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @org.hibernate.annotations.JdbcTypeCode(org.hibernate.type.SqlTypes.VARCHAR)
    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 40)
    private EventType eventType;

    @org.hibernate.annotations.JdbcTypeCode(org.hibernate.type.SqlTypes.VARCHAR)
    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 10)
    private Severity severity;

    @org.hibernate.annotations.JdbcTypeCode(org.hibernate.type.SqlTypes.VARCHAR)
    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 10)
    private Outcome outcome;

    @Column(length = 150)
    private String userEmail;
    @Column(length = 64)
    private String ipAddress;
    @Column(length = 300)
    private String userAgent;
    @Column(length = 200)
    private String resource;
    @Column(length = 1000)
    private String details;

    private boolean simulated = false;

    @Column(nullable = false)
    private Instant createdAt;

    @Column(length = 64)
    private String previousHash;
    @Column(length = 64, nullable = false)
    private String hash;

    public Long getId() { return id; }
    public EventType getEventType() { return eventType; }
    public void setEventType(EventType eventType) { this.eventType = eventType; }
    public Severity getSeverity() { return severity; }
    public void setSeverity(Severity severity) { this.severity = severity; }
    public Outcome getOutcome() { return outcome; }
    public void setOutcome(Outcome outcome) { this.outcome = outcome; }
    public String getUserEmail() { return userEmail; }
    public void setUserEmail(String userEmail) { this.userEmail = userEmail; }
    public String getIpAddress() { return ipAddress; }
    public void setIpAddress(String ipAddress) { this.ipAddress = ipAddress; }
    public String getUserAgent() { return userAgent; }
    public void setUserAgent(String userAgent) { this.userAgent = userAgent; }
    public String getResource() { return resource; }
    public void setResource(String resource) { this.resource = resource; }
    public String getDetails() { return details; }
    public void setDetails(String details) { this.details = details; }
    public boolean isSimulated() { return simulated; }
    public void setSimulated(boolean simulated) { this.simulated = simulated; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public String getPreviousHash() { return previousHash; }
    public void setPreviousHash(String previousHash) { this.previousHash = previousHash; }
    public String getHash() { return hash; }
    public void setHash(String hash) { this.hash = hash; }
}
