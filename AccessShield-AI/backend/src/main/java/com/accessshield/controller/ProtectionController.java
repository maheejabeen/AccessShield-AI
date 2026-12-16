package com.accessshield.controller;

import com.accessshield.detection.RuleService;
import com.accessshield.detection.SecurityMonitor;
import com.accessshield.dto.AdminDtos.BreachReportRequest;
import com.accessshield.dto.AdminDtos.EmailAnalysisRequest;
import com.accessshield.dto.AdminDtos.UrlAnalysisRequest;
import com.accessshield.model.EventType;
import com.accessshield.model.Outcome;
import com.accessshield.model.Severity;
import com.accessshield.security.AuthUser;
import com.accessshield.security.ClientInfo;
import com.accessshield.service.BreachCheckService;
import com.accessshield.service.EventSpec;
import com.accessshield.service.PhishingAnalyzer;
import com.accessshield.service.PhishingAnalyzer.Result;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.MediaType;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/** Phishing analysis and credential exposure checking (Module 4). */
@RestController
public class ProtectionController {

    private final PhishingAnalyzer analyzer;
    private final BreachCheckService breach;
    private final SecurityMonitor monitor;
    private final RuleService rules;

    public ProtectionController(PhishingAnalyzer analyzer, BreachCheckService breach, SecurityMonitor monitor, RuleService rules) {
        this.analyzer = analyzer;
        this.breach = breach;
        this.monitor = monitor;
        this.rules = rules;
    }

    @PostMapping("/api/phishing/analyze-url")
    public Result analyzeUrl(@AuthenticationPrincipal AuthUser user, @Valid @RequestBody UrlAnalysisRequest req, HttpServletRequest http) {
        Result r = analyzer.analyzeUrl(req.url());
        report(user, http, r, "URL: " + req.url());
        return r;
    }

    @PostMapping("/api/phishing/analyze-email")
    public Result analyzeEmail(@AuthenticationPrincipal AuthUser user, @Valid @RequestBody EmailAnalysisRequest req, HttpServletRequest http) {
        Result r = analyzer.analyzeEmail(req.sender(), req.subject(), req.body());
        report(user, http, r, "Email from " + req.sender() + " subject: " + req.subject());
        return r;
    }

    private void report(AuthUser user, HttpServletRequest http, Result r, String what) {
        if (r.score() >= rules.get(RuleService.PHISHING).getThreshold()) {
            monitor.record(EventSpec.of(EventType.PHISHING_DETECTED, Severity.MEDIUM, Outcome.DETECTED)
                    .user(user.email()).client(ClientInfo.of(http)).resource("Phishing Analyzer")
                    .details("Score " + r.score() + "/100 - " + what));
        }
    }

    /**
     * k-anonymity proxy: the browser hashes the password with SHA-1 and sends only the first 5 characters.
     * The browser then compares the returned suffixes locally. The password never reaches this server.
     */
    @GetMapping(value = "/api/breach/range/{prefix}", produces = MediaType.TEXT_PLAIN_VALUE)
    public String range(@PathVariable String prefix) {
        return breach.range(prefix);
    }

    /** Browser reports only the result (exposed yes/no and count), never the password. */
    @PostMapping("/api/breach/report")
    public Map<String, String> reportExposure(@AuthenticationPrincipal AuthUser user, @RequestBody BreachReportRequest req,
                                              HttpServletRequest http) {
        if (req.exposed()) {
            monitor.record(EventSpec.of(EventType.CREDENTIAL_EXPOSURE, Severity.HIGH, Outcome.DETECTED)
                    .user(user.email()).client(ClientInfo.of(http)).resource("Credential Exposure Check")
                    .details("User checked a password that appears " + Math.max(req.count(), 1) + " time(s) in known breaches"));
            return Map.of("message", "Administrators have been notified. Please change this password everywhere you used it.");
        }
        return Map.of("message", "Not found in known breaches.");
    }
}
