package com.accessshield.model;

import jakarta.persistence.*;

/**
 * Configurable detection rule. Admins can change threshold, time window,
 * severity and on/off from the Security Settings page.
 */
@Entity
@Table(name = "detection_rules")
public class DetectionRule {

    @Id
    @Column(length = 40)
    private String ruleKey;

    @Column(nullable = false, length = 100)
    private String name;

    @Column(length = 500)
    private String description;

    private boolean enabled = true;

    /** Meaning depends on rule (attempts, requests, accounts, hour). */
    private int threshold;

    private int windowMinutes;

    @org.hibernate.annotations.JdbcTypeCode(org.hibernate.type.SqlTypes.VARCHAR)
    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 10)
    private Severity severity;

    @Column(length = 100)
    private String thresholdLabel;

    public DetectionRule() {
    }

    public DetectionRule(String ruleKey, String name, String description, int threshold, int windowMinutes,
                         Severity severity, String thresholdLabel) {
        this.ruleKey = ruleKey;
        this.name = name;
        this.description = description;
        this.threshold = threshold;
        this.windowMinutes = windowMinutes;
        this.severity = severity;
        this.thresholdLabel = thresholdLabel;
    }

    public String getRuleKey() { return ruleKey; }
    public String getName() { return name; }
    public String getDescription() { return description; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public int getThreshold() { return threshold; }
    public void setThreshold(int threshold) { this.threshold = threshold; }
    public int getWindowMinutes() { return windowMinutes; }
    public void setWindowMinutes(int windowMinutes) { this.windowMinutes = windowMinutes; }
    public Severity getSeverity() { return severity; }
    public void setSeverity(Severity severity) { this.severity = severity; }
    public String getThresholdLabel() { return thresholdLabel; }
}
