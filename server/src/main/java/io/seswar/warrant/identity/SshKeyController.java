package io.seswar.warrant.identity;

import io.seswar.warrant.common.Changed;
import org.springframework.context.ApplicationEventPublisher;

import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * 「내 SSH 키」. 영장은 신청한 사람의 키 지문이 맞는 세션에만 붙으므로, 키를 등록해야 영장이 쓸모가 있다.
 * 새 키는 승인 대기(PENDING)로 들어가고, 다른 승인자가 승인해야 쓰인다(SshKeyApprovalController).
 * 승인된 키는 앞으로 신청하는 영장부터 들어간다 — 이미 발급된 영장은 서명할 때의 키를 그대로 갖는다.
 * 한 키는 한 사람에게만(subject_ssh_key.fingerprint UNIQUE) — 둘에게 있으면 세션이 누구 것인지 모호해진다.
 */
@RestController
@RequestMapping("/api/me/ssh-keys")
@RequiredArgsConstructor
public class SshKeyController {

    private final ApplicationEventPublisher events;
    private final CurrentSubject current;
    private final SubjectRepository subjects;
    private final SshKeyRequestRepository requests;
    private final Clock clock;

    public record AddKey(String key) {
    }

    public record Pending(String fingerprint, Instant requestedAt) {
    }

    public record Keys(List<String> fingerprints, List<Pending> pending) {
    }

    private Keys keysOf(Subject s) {
        return new Keys(List.copyOf(s.getSshKeyFingerprints()),
                requests.findBySubjectIdAndStateOrderByRequestedAtAsc(s.getId(), SshKeyRequest.State.PENDING).stream()
                        .map(r -> new Pending(r.getFingerprint(), r.getRequestedAt())).toList());
    }

    @GetMapping
    public Keys list(Authentication auth) {
        return keysOf(current.require(auth));
    }

    @PostMapping
    @Transactional
    public ResponseEntity<?> add(@RequestBody AddKey body, Authentication auth) {
        events.publishEvent(Changed.KEYS);
        String fp;
        try {
            fp = SshKeys.fingerprint(body.key());
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        }
        Subject me = current.require(auth);
        var pending = requests.findByFingerprintAndState(fp, SshKeyRequest.State.PENDING);
        if (subjects.keyHeldByOther(fp, me.getId())
                || pending.filter(r -> !r.getSubjectId().equals(me.getId())).isPresent()) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", "this key belongs to someone else"));
        }
        if (!me.getSshKeyFingerprints().contains(fp) && pending.isEmpty()) {
            requests.saveAndFlush(SshKeyRequest.of(me.getId(), fp, clock.instant()));
        }
        return ResponseEntity.status(HttpStatus.CREATED).body(keysOf(me));
    }

    @DeleteMapping
    @Transactional
    public Keys remove(@RequestParam String fingerprint, Authentication auth) {
        events.publishEvent(Changed.KEYS);
        Subject me = current.require(auth);
        me.removeKey(fingerprint);
        subjects.saveAndFlush(me);
        requests.findByFingerprintAndState(fingerprint, SshKeyRequest.State.PENDING)
                .filter(r -> r.getSubjectId().equals(me.getId()))
                .ifPresent(r -> r.decide(SshKeyRequest.State.CANCELLED, me.getId(), clock.instant(), null));
        return keysOf(me);
    }
}
