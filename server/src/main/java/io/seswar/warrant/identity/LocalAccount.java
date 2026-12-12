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
 * 콘솔에서 회원가입한 계정 (dev 프로필, V10 · V11). 가입할 때 신청자(REQUESTER) · 관리자(APPROVER)를 고른다.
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
    /** REQUESTER: 신청 · 감사. APPROVER: 관리자 — 신청 · 승인 · 감사. */
    @Column(nullable = false)
    private String role;

    public boolean admin() {
        return "APPROVER".equals(role);
    }

    public static LocalAccount of(String email, String passwordHash, boolean admin) {
        LocalAccount a = new LocalAccount();
        a.email = email;
        a.passwordHash = passwordHash;
        a.role = admin ? "APPROVER" : "REQUESTER";
        a.createdAt = Instant.now();
        return a;
    }
}
