package io.seswar.warrant.node.enroll;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

public interface JoinTokenRepository extends JpaRepository<JoinToken, UUID> {

    Optional<JoinToken> findByTokenSha256(String tokenSha256);

    // Called by NodeEnrollmentService.join after signing. The conditions repeat the checks so two Joins racing on one
    // token cannot both win: only the update that finds used_at still null counts.
    @Modifying
    @Query("""
            update JoinToken t set t.usedAt = :now, t.usedHostname = :host, t.usedFingerprint = :fp
            where t.id = :id and t.usedAt is null and t.expiresAt > :now""")
    int consume(@Param("id") UUID id, @Param("now") Instant now, @Param("host") String host, @Param("fp") String fp);
}
