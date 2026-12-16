package com.accessshield.repository;

import com.accessshield.model.DetectionRule;
import org.springframework.data.jpa.repository.JpaRepository;

public interface DetectionRuleRepository extends JpaRepository<DetectionRule, String> {
}
