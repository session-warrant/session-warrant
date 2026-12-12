package io.seswar.warrant.identity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Instant;

/**
 * 콘솔에서 회원가입한 계정 (dev 프로필, V10). 신청 · 감사 역할만 받는다 — 승인자는 설정 파일 계정뿐이다.
 */
@Entity
@Table(name = "local_account")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class LocalAccount {
    @Id
    private String email;
    @Column(nullable = false)
    private String passwordHash;
    @Column(nullable = false)
    private Instant createdAt;

    public static LocalAccount of(String email, String passwordHash) {
        LocalAccount a = new LocalAccount();
        a.email = email;
        a.passwordHash = passwordHash;
        a.createdAt = Instant.now();
        return a;
    }
}
