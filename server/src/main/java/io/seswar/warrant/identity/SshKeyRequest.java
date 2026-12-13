package io.seswar.warrant.identity;

import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Instant;
import java.util.UUID;

/** A key a subject asked to add. It only reaches subject_ssh_key once someone else approves it. */
@Entity
@Table(name = "ssh_key_request")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class SshKeyRequest {

    public enum State { PENDING, APPROVED, REJECTED, CANCELLED }

    @Id
    private UUID id;
    private UUID subjectId;
    private String fingerprint;
    @Enumerated(EnumType.STRING)
    private State state;
    private Instant requestedAt;
    private UUID decidedBy;
    private Instant decidedAt;
    private String reason;

    static SshKeyRequest of(UUID subjectId, String fingerprint, Instant now) {
        SshKeyRequest r = new SshKeyRequest();
        r.id = UUID.randomUUID();
        r.subjectId = subjectId;
        r.fingerprint = fingerprint;
        r.state = State.PENDING;
        r.requestedAt = now;
        return r;
    }

    // Called by SshKeyApprovalController and SshKeyController; only a pending request can be decided.
    void decide(State to, UUID by, Instant now, String reason) {
        if (state != State.PENDING) {
            throw new IllegalStateException("key request is " + state + ", not PENDING");
        }
        this.state = to;
        this.decidedBy = by;
        this.decidedAt = now;
        this.reason = reason;
    }
}
