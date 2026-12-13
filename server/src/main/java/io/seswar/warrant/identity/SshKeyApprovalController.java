package io.seswar.warrant.identity;

import io.seswar.warrant.common.Changed;
import org.springframework.context.ApplicationEventPublisher;

import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * SSH 키 등록 승인(승인자 전용, SecurityConfig). 영장과 같은 규칙 — 자기 키는 자기가 승인하지 못한다.
 * 승인하면 키가 그 사람의 subject_ssh_key 로 옮겨져 다음 영장부터 들어간다.
 */
@RestController
@RequestMapping("/api/ssh-key-requests")
@RequiredArgsConstructor
public class SshKeyApprovalController {

    private final ApplicationEventPublisher events;
    private final CurrentSubject current;
    private final SubjectRepository subjects;
    private final SshKeyRequestRepository requests;
    private final Clock clock;

    public record View(UUID id, UUID subjectId, String principal, String fingerprint, Instant requestedAt) {
    }

    public record Reject(String reason) {
    }

    @GetMapping
    public List<View> pending() {
        return requests.findByStateOrderByRequestedAtAsc(SshKeyRequest.State.PENDING).stream()
                .map(r -> new View(r.getId(), r.getSubjectId(),
                        subjects.findById(r.getSubjectId()).map(Subject::getPrincipal).orElse(null),
                        r.getFingerprint(), r.getRequestedAt()))
                .toList();
    }

    @PostMapping("/{id}/approve")
    @Transactional
    public View approve(@PathVariable UUID id, Authentication auth) {
        events.publishEvent(Changed.KEYS);
        SshKeyRequest r = decidable(id, auth);
        Subject owner = subjects.findById(r.getSubjectId()).orElseThrow();
        if (subjects.keyHeldByOther(r.getFingerprint(), owner.getId())) {
            throw new IllegalStateException("this key was registered to someone else meanwhile");
        }
        r.decide(SshKeyRequest.State.APPROVED, current.require(auth).getId(), clock.instant(), null);
        owner.addKey(r.getFingerprint());
        subjects.saveAndFlush(owner);
        return new View(r.getId(), owner.getId(), owner.getPrincipal(), r.getFingerprint(), r.getRequestedAt());
    }

    @PostMapping("/{id}/reject")
    @Transactional
    public View reject(@PathVariable UUID id, @RequestBody(required = false) Reject body, Authentication auth) {
        events.publishEvent(Changed.KEYS);
        SshKeyRequest r = decidable(id, auth);
        r.decide(SshKeyRequest.State.REJECTED, current.require(auth).getId(), clock.instant(),
                body == null ? null : body.reason());
        Subject owner = subjects.findById(r.getSubjectId()).orElseThrow();
        return new View(r.getId(), owner.getId(), owner.getPrincipal(), r.getFingerprint(), r.getRequestedAt());
    }

    private SshKeyRequest decidable(UUID id, Authentication auth) {
        SshKeyRequest r = requests.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "unknown key request " + id));
        if (r.getSubjectId().equals(current.require(auth).getId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "you cannot approve your own key");
        }
        return r;
    }
}
