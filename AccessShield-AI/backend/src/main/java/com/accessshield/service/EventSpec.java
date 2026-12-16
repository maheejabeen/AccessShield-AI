package com.accessshield.service;

import com.accessshield.model.EventType;
import com.accessshield.model.Outcome;
import com.accessshield.model.Severity;
import com.accessshield.security.ClientInfo;

/** Small builder describing a security event to be recorded. */
public class EventSpec {

    final EventType type;
    final Severity severity;
    final Outcome outcome;
    String email;
    ClientInfo client = ClientInfo.system(false);
    String resource;
    String details;

    private EventSpec(EventType type, Severity severity, Outcome outcome) {
        this.type = type;
        this.severity = severity;
        this.outcome = outcome;
    }

    public static EventSpec of(EventType type, Severity severity, Outcome outcome) {
        return new EventSpec(type, severity, outcome);
    }

    public EventSpec user(String email) {
        this.email = email;
        return this;
    }

    public EventSpec client(ClientInfo client) {
        if (client != null) this.client = client;
        return this;
    }

    public EventSpec resource(String resource) {
        this.resource = resource;
        return this;
    }

    public EventSpec details(String details) {
        this.details = details;
        return this;
    }
}
