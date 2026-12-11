package io.seswar.warrant.node.enroll;

import io.seswar.warrant.signing.SigningKeyProvider;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;

/**
 * 노드 등록 — 승인자가 1회용 토큰을 발급하고({@link #issue}), 아직 인증서가 없는 노드가 그 토큰과 CSR 로 노드 인증서를
 * 받는다({@link #join}). 토큰 발급이 곧 「이 노드를 들여도 된다」는 승인이다.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class NodeEnrollmentService {

    private static final SecureRandom RANDOM = new SecureRandom();
    static final String PREFIX = "swj_";

    private final JoinTokenRepository tokens;
    private final NodeCa ca;
    private final SigningKeyProvider signingKeys;
    private final Clock clock;

    @Value("${warrant.node-join.token-ttl:PT30M}")
    private Duration ttl;

    /** 발급 결과. {@code token} 원문은 여기서 한 번만 나온다. */
    public record Issued(UUID id, String token, Instant expiresAt, String hostname, String caPin) {
    }

    /** 노드가 받아 가는 것. */
    public record Joined(X509Certificate certificate, X509Certificate ca, String signingKeyId, String signingKeyPem) {
    }

    /** 토큰이 없거나 · 만료됐거나 · 이미 쓰였거나 · 다른 호스트용이다. gRPC 로는 PERMISSION_DENIED. */
    public static class Refused extends RuntimeException {
        Refused(String reason) {
            super(reason);
        }
    }

    @Transactional
    public Issued issue(UUID createdBy, String hostname) {
        if (!ca.enabled()) {
            throw new IllegalStateException("노드 등록이 꺼져 있다 — 서버에 CA 키가 없다(warrant.node-ca, mtls 프로필)");
        }
        if (hostname != null && !NodeCa.HOSTNAME.matcher(hostname).matches()) {
            throw new IllegalArgumentException("호스트 이름이 아니다: " + hostname);
        }
        byte[] raw = new byte[32];
        RANDOM.nextBytes(raw);
        String token = PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        Instant now = clock.instant();
        JoinToken saved = tokens.save(JoinToken.builder()
                .tokenSha256(sha256(token)).hostname(hostname)
                .createdBy(createdBy).createdAt(now).expiresAt(now.plus(ttl)).build());
        log.info("join token issued: id={} host={} by={} expires={}", saved.getId(), hostname, createdBy, saved.getExpiresAt());
        return new Issued(saved.getId(), token, saved.getExpiresAt(), hostname, ca.pin());
    }

    /**
     * Called by NodeEnrollmentGrpcService.join. Checks the token, signs the CSR and marks the token used in one
     * transaction — a failure after signing leaves the token usable and the certificate is simply never returned.
     */
    @Transactional
    public Joined join(String token, byte[] csrDer) {
        if (!ca.enabled()) {
            throw new IllegalStateException("노드 등록이 꺼져 있다 — 서버에 CA 키가 없다");
        }
        PKCS10CertificationRequest csr = NodeCa.parse(csrDer);
        String host = NodeCa.commonName(csr);
        Instant now = clock.instant();
        JoinToken t = tokens.findByTokenSha256(sha256(token == null ? "" : token))
                .orElseThrow(() -> new Refused("모르는 등록 토큰"));
        if (t.getUsedAt() != null) {
            throw new Refused("이미 쓴 등록 토큰이다 (" + t.getUsedHostname() + ")");
        }
        if (!t.getExpiresAt().isAfter(now)) {
            throw new Refused("만료된 등록 토큰이다");
        }
        if (t.getHostname() != null && !t.getHostname().equals(host)) {
            throw new Refused("이 토큰은 " + t.getHostname() + " 용이다 (CSR CN " + host + ")");
        }
        X509Certificate cert = ca.sign(csr);
        String fp = NodeCa.fingerprint(cert);
        if (tokens.consume(t.getId(), now, host, fp) != 1) {
            throw new Refused("이미 쓴 등록 토큰이다");
        }
        log.info("node joined: host={} identity={} token={} issued-by={}", host, fp, t.getId(), t.getCreatedBy());
        return new Joined(cert, ca.certificate(), signingKeys.keyId(), signingKeys.publicKeyPem());
    }

    static String sha256(String s) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
