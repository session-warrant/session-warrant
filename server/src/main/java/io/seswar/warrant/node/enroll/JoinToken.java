package io.seswar.warrant.node.enroll;

import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Instant;
import java.util.UUID;

/** 노드 등록 토큰(V9). 원문은 두지 않는다 — {@code tokenSha256} 만. 한 번 쓰면 {@code usedAt} 이 찬다. */
@Entity
@Table(name = "node_join_token")
@Getter
@Builder
@NoArgsConstructor
@AllArgsConstructor(access = AccessLevel.PRIVATE)
public class JoinToken {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    private String tokenSha256;

    /** 있으면 이 CN 의 CSR 만 받는다. */
    private String hostname;

    private UUID createdBy;

    private Instant createdAt;

    private Instant expiresAt;

    private Instant usedAt;

    private String usedHostname;

    private String usedFingerprint;
}
