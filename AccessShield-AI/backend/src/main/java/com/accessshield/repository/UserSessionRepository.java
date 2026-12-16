package com.accessshield.repository;

import com.accessshield.model.User;
import com.accessshield.model.UserSession;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;

public interface UserSessionRepository extends JpaRepository<UserSession, String> {

    @Query("select s from UserSession s where s.revoked = false and s.expiresAt > :now order by s.createdAt desc")
    List<UserSession> findActive(@Param("now") Instant now);

    @Query("select count(s) from UserSession s where s.revoked = false and s.expiresAt > :now and s.simulated = false")
    long countActive(@Param("now") Instant now);

    @Query("select s from UserSession s where s.user = :user and s.revoked = false and s.expiresAt > :now order by s.createdAt desc")
    List<UserSession> findActiveByUser(@Param("user") User user, @Param("now") Instant now);
}
