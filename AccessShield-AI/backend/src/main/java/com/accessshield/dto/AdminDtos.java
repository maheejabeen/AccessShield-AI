package com.accessshield.dto;

import com.accessshield.model.Role;
import com.accessshield.model.Severity;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public final class AdminDtos {

    private AdminDtos() {
    }

    public record RoleChangeRequest(@NotNull Role role) {
    }

    public record RuleUpdateRequest(Boolean enabled, Integer threshold, Integer windowMinutes, Severity severity) {
    }

    public record ResolveRequest(@Size(max = 500) String note) {
    }

    public record ContactRequest(@NotBlank @Size(max = 100) String name,
                                 @NotBlank @Email @Size(max = 150) String email,
                                 @Size(max = 120) String company,
                                 @Size(max = 40) String topic,
                                 @NotBlank @Size(min = 10, max = 2000) String message) {
    }

    public record UrlAnalysisRequest(@NotBlank @Size(max = 2000) String url) {
    }

    public record EmailAnalysisRequest(@Size(max = 200) String sender, @Size(max = 300) String subject,
                                       @NotBlank @Size(max = 20000) String body) {
    }

    public record BreachReportRequest(boolean exposed, long count) {
    }

    public record SimulationRequest(@NotBlank String scenario) {
    }
}
