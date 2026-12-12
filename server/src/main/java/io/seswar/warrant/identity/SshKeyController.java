package io.seswar.warrant.identity;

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

import java.util.List;
import java.util.Map;

/**
 * 「내 SSH 키」. 영장은 신청한 사람의 키 지문이 맞는 세션에만 붙으므로, 키를 등록해야 영장이 쓸모가 있다.
 * 새 키는 앞으로 신청하는 영장부터 들어간다 — 이미 발급된 영장은 서명할 때의 키를 그대로 갖는다.
 * 한 키는 한 사람에게만(subject_ssh_key.fingerprint UNIQUE) — 둘에게 있으면 세션이 누구 것인지 모호해진다.
 */
@RestController
@RequestMapping("/api/me/ssh-keys")
@RequiredArgsConstructor
public class SshKeyController {

    private final CurrentSubject current;
    private final SubjectRepository subjects;

    public record AddKey(String key) {
    }

    public record Keys(List<String> fingerprints) {
        static Keys of(Subject s) {
            return new Keys(List.copyOf(s.getSshKeyFingerprints()));
        }
    }

    @GetMapping
    public Keys list(Authentication auth) {
        return Keys.of(current.require(auth));
    }

    @PostMapping
    @Transactional
    public ResponseEntity<?> add(@RequestBody AddKey body, Authentication auth) {
        String fp;
        try {
            fp = SshKeys.fingerprint(body.key());
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        }
        Subject me = current.require(auth);
        if (subjects.keyHeldByOther(fp, me.getId())) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", "this key belongs to someone else"));
        }
        me.addKey(fp);
        subjects.saveAndFlush(me);
        return ResponseEntity.status(HttpStatus.CREATED).body(Keys.of(me));
    }

    @DeleteMapping
    @Transactional
    public Keys remove(@RequestParam String fingerprint, Authentication auth) {
        Subject me = current.require(auth);
        me.removeKey(fingerprint);
        subjects.saveAndFlush(me);
        return Keys.of(me);
    }
}
