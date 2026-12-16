package com.accessshield.controller;

import com.accessshield.dto.AdminDtos.ContactRequest;
import com.accessshield.model.ContactMessage;
import com.accessshield.repository.ContactMessageRepository;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/public")
public class PublicController {

    private final ContactMessageRepository contacts;

    public PublicController(ContactMessageRepository contacts) {
        this.contacts = contacts;
    }

    @GetMapping("/health")
    public Map<String, Object> health() {
        return Map.of("status", "UP", "service", "AccessShield AI", "time", Instant.now().toString());
    }

    @PostMapping("/contact")
    public ResponseEntity<Map<String, Object>> contact(@jakarta.validation.Valid @RequestBody ContactRequest req) {
        ContactMessage m = new ContactMessage();
        m.setName(req.name().trim());
        m.setEmail(req.email().trim());
        m.setCompany(req.company());
        m.setTopic(req.topic());
        m.setMessage(req.message().trim());
        contacts.save(m);
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(Map.of("id", m.getId(), "message", "Thank you. Our team will contact you soon."));
    }

    /** Subscription plans shown on the Pricing page. Prices are sample values for demonstration. */
    @GetMapping("/plans")
    public List<Map<String, Object>> plans() {
        return List.of(
                Map.of("key", "FREE_TRIAL", "name", "Free Trial", "price", "Free for 14 days", "users", "Up to 25 users",
                        "features", List.of("Secure authentication + MFA", "Brute-force & lockout protection", "Security dashboard", "7-day event history")),
                Map.of("key", "PROFESSIONAL", "name", "Professional", "price", "Sample: ₹199 / user / month", "users", "Up to 500 users",
                        "features", List.of("Everything in Free Trial", "Full detection rule engine", "Phishing & credential protection",
                                "Attack simulation lab", "Daily / weekly / monthly reports", "90-day tamper-evident audit log")),
                Map.of("key", "ENTERPRISE", "name", "Enterprise", "price", "Custom pricing", "users", "Unlimited users",
                        "features", List.of("Everything in Professional", "SIEM & IAM integrations (roadmap)", "Custom retention & compliance exports",
                                "Dedicated onboarding", "Priority support")));
    }
}
