package io.seswar.warrant.node.enroll;

import io.seswar.warrant.identity.CurrentSubject;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

/**
 * 노드 등록 토큰 발급 — 승인자만(SecurityConfig). 응답의 {@code token} 은 이때 한 번만 보인다.
 * {@code upstream} 을 알면(요청 본문이나 {@code warrant.node-join.upstream}) 노드에 붙여 넣을 설치 한 줄을 같이 준다.
 */
@RestController
@RequestMapping("/api/nodes/join-tokens")
@RequiredArgsConstructor
public class JoinTokenController {

    static final String GET_SH = "https://github.com/session-warrant/session-warrant/releases/latest/download/get.sh";

    private final NodeEnrollmentService enrollment;
    private final CurrentSubject current;

    @Value("${warrant.node-join.upstream:}")
    private String defaultUpstream;

    /** 둘 다 생략 가능. {@code hostname} 을 주면 그 이름의 노드만 이 토큰을 쓴다. */
    public record Request(String hostname, String upstream) {
    }

    public record View(UUID id, String token, Instant expiresAt, String hostname, String caPin, String upstream, String command) {
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public View issue(@RequestBody(required = false) Request body, Authentication auth) {
        String host = body == null || body.hostname() == null || body.hostname().isBlank() ? null : body.hostname().trim();
        String upstream = body != null && body.upstream() != null && !body.upstream().isBlank()
                ? body.upstream().trim() : defaultUpstream;
        var t = enrollment.issue(current.require(auth).getId(), host);
        String command = upstream.isBlank() ? null
                : "curl -fsSL " + GET_SH + " | sudo sh -s -- -join " + upstream + " -token " + t.token() + " -ca-pin " + t.caPin();
        return new View(t.id(), t.token(), t.expiresAt(), t.hostname(), t.caPin(), upstream.isBlank() ? null : upstream, command);
    }

    @ExceptionHandler(IllegalStateException.class)
    @ResponseStatus(HttpStatus.CONFLICT)
    Map<String, String> disabled(IllegalStateException e) {
        return Map.of("error", e.getMessage());
    }

    @ExceptionHandler(IllegalArgumentException.class)
    @ResponseStatus(HttpStatus.BAD_REQUEST)
    Map<String, String> bad(IllegalArgumentException e) {
        return Map.of("error", e.getMessage());
    }
}
