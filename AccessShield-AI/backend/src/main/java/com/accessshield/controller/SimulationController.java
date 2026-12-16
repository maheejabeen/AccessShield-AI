package com.accessshield.controller;

import com.accessshield.dto.AdminDtos.SimulationRequest;
import com.accessshield.model.SimulationRun;
import com.accessshield.security.AuthUser;
import com.accessshield.service.SimulationService;
import jakarta.validation.Valid;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

/** Attack Simulation Laboratory (ADMIN only). */
@RestController
@RequestMapping("/api/simulation")
public class SimulationController {

    private final SimulationService simulation;

    public SimulationController(SimulationService simulation) {
        this.simulation = simulation;
    }

    @GetMapping("/scenarios")
    public List<SimulationService.Scenario> scenarios() {
        return SimulationService.SCENARIOS;
    }

    @PostMapping("/run")
    public Map<String, Object> run(@AuthenticationPrincipal AuthUser admin, @Valid @RequestBody SimulationRequest req) {
        return simulation.run(req.scenario(), admin.email());
    }

    @GetMapping("/history")
    public List<SimulationRun> history() {
        return simulation.history();
    }
}
