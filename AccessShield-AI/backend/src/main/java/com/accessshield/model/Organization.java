package com.accessshield.model;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "organizations")
public class Organization {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true, length = 120)
    private String name;

    /** FREE_TRIAL, PROFESSIONAL, ENTERPRISE */
    @Column(nullable = false, length = 30)
    private String plan = "FREE_TRIAL";

    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public Organization() {
    }

    public Organization(String name, String plan) {
        this.name = name;
        this.plan = plan;
    }

    public Long getId() { return id; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getPlan() { return plan; }
    public void setPlan(String plan) { this.plan = plan; }
    public Instant getCreatedAt() { return createdAt; }
}
