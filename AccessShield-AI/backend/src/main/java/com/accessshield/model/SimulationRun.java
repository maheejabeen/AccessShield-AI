package com.accessshield.model;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "simulation_runs")
public class SimulationRun {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 40)
    private String scenario;

    @Column(length = 150)
    private String startedBy;

    private Instant startedAt;
    private Instant finishedAt;

    private boolean passed;
    private int requestsSent;
    private int requestsBlocked;
    private int eventsGenerated;
    private int alertsGenerated;

    @Column(length = 1000)
    private String summary;

    public Long getId() { return id; }
    public String getScenario() { return scenario; }
    public void setScenario(String scenario) { this.scenario = scenario; }
    public String getStartedBy() { return startedBy; }
    public void setStartedBy(String startedBy) { this.startedBy = startedBy; }
    public Instant getStartedAt() { return startedAt; }
    public void setStartedAt(Instant startedAt) { this.startedAt = startedAt; }
    public Instant getFinishedAt() { return finishedAt; }
    public void setFinishedAt(Instant finishedAt) { this.finishedAt = finishedAt; }
    public boolean isPassed() { return passed; }
    public void setPassed(boolean passed) { this.passed = passed; }
    public int getRequestsSent() { return requestsSent; }
    public void setRequestsSent(int requestsSent) { this.requestsSent = requestsSent; }
    public int getRequestsBlocked() { return requestsBlocked; }
    public void setRequestsBlocked(int requestsBlocked) { this.requestsBlocked = requestsBlocked; }
    public int getEventsGenerated() { return eventsGenerated; }
    public void setEventsGenerated(int eventsGenerated) { this.eventsGenerated = eventsGenerated; }
    public int getAlertsGenerated() { return alertsGenerated; }
    public void setAlertsGenerated(int alertsGenerated) { this.alertsGenerated = alertsGenerated; }
    public String getSummary() { return summary; }
    public void setSummary(String summary) { this.summary = summary; }
}
