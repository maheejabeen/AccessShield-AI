package com.accessshield.repository;

import com.accessshield.model.KnownDevice;
import com.accessshield.model.User;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface KnownDeviceRepository extends JpaRepository<KnownDevice, Long> {
    Optional<KnownDevice> findByUserAndFingerprint(User user, String fingerprint);
    long countByUser(User user);
    List<KnownDevice> findByUserOrderByLastSeenAtDesc(User user);
}
