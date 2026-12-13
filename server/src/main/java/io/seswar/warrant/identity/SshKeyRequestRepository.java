package io.seswar.warrant.identity;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SshKeyRequestRepository extends JpaRepository<SshKeyRequest, UUID> {

    List<SshKeyRequest> findBySubjectIdAndStateOrderByRequestedAtAsc(UUID subjectId, SshKeyRequest.State state);

    List<SshKeyRequest> findByStateOrderByRequestedAtAsc(SshKeyRequest.State state);

    Optional<SshKeyRequest> findByFingerprintAndState(String fingerprint, SshKeyRequest.State state);
}
