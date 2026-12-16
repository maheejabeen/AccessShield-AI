package com.accessshield.repository;

import com.accessshield.model.SimulationRun;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface SimulationRunRepository extends JpaRepository<SimulationRun, Long> {
    List<SimulationRun> findTop30ByOrderByIdDesc();
}
