package com.accessshield.repository;

import com.accessshield.model.AccountStatus;
import com.accessshield.model.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface UserRepository extends JpaRepository<User, Long> {

    Optional<User> findByEmailIgnoreCase(String email);

    boolean existsByEmailIgnoreCase(String email);

    long countBySystemAccountFalse();

    long countBySystemAccountFalseAndStatus(AccountStatus status);

    List<User> findBySystemAccountFalseAndRiskScoreGreaterThanEqualOrderByRiskScoreDesc(int minScore);

    @Query("select u from User u where u.systemAccount = false and "
            + "(lower(u.email) like lower(concat('%', :q, '%')) "
            + "or lower(u.fullName) like lower(concat('%', :q, '%'))) order by u.createdAt desc")
    List<User> search(@Param("q") String q);
}
