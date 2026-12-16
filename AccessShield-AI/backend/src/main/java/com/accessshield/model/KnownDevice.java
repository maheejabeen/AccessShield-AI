package com.accessshield.model;

import jakarta.persistence.*;
import java.time.Instant;

/** Device a user has logged in from before (fingerprint = SHA-256 of browser signals). */
@Entity
@Table(name = "known_devices", uniqueConstraints = @UniqueConstraint(columnNames = {"user_id", "fingerprint"}))
public class KnownDevice {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id")
    private User user;

    @Column(nullable = false, length = 64)
    private String fingerprint;

    @Column(length = 120)
    private String label;

    @Column(length = 64)
    private String lastIp;

    private Instant firstSeenAt = Instant.now();
    private Instant lastSeenAt = Instant.now();

    public Long getId() { return id; }
    public User getUser() { return user; }
    public void setUser(User user) { this.user = user; }
    public String getFingerprint() { return fingerprint; }
    public void setFingerprint(String fingerprint) { this.fingerprint = fingerprint; }
    public String getLabel() { return label; }
    public void setLabel(String label) { this.label = label; }
    public String getLastIp() { return lastIp; }
    public void setLastIp(String lastIp) { this.lastIp = lastIp; }
    public Instant getFirstSeenAt() { return firstSeenAt; }
    public Instant getLastSeenAt() { return lastSeenAt; }
    public void setLastSeenAt(Instant lastSeenAt) { this.lastSeenAt = lastSeenAt; }
}
