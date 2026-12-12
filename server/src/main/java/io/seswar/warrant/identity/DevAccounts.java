package io.seswar.warrant.identity;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;

/**
 * dev 프로필의 콘솔 로그인 계정 ({@code warrant.dev.accounts}, application-dev.yml).
 * OIDC 가 붙기 전까지의 대역이다 — 운영에는 로컬 계정을 두지 않는다. 비밀번호는 {@code {bcrypt}} 해시다.
 */
@ConfigurationProperties("warrant.dev")
public record DevAccounts(List<Account> accounts, Boolean signup, Boolean signupAdmin) {

    /** 역할 이름. 서버 권한 규칙(SecurityConfig)과 「나」 응답(MeController)이 같은 이름을 쓴다. */
    public static final List<String> ALL_ROLES = List.of("REQUESTER", "APPROVER", "AUDITOR");

    /**
     * {@code groups} 는 Keycloak 그룹 대역 — 정책별 승인 그룹(V7)을 dev 에서도 시험할 수 있게.
     * {@code roles} 는 REQUESTER · APPROVER · AUDITOR 중 고른다. 비우면 셋 다 받는다(예전 동작).
     */
    public record Account(String email, String password, List<String> groups, List<String> roles) {
        public Account {
            if (roles != null) {
                for (String r : roles) {
                    if (!ALL_ROLES.contains(r)) {
                        throw new IllegalArgumentException("warrant.dev.accounts: unknown role " + r + " for " + email
                                + " (use " + String.join(", ", ALL_ROLES) + ")");
                    }
                }
            }
        }

        public List<String> groups() {
            return groups == null ? List.of() : groups;
        }

        public List<String> roles() {
            return roles == null || roles.isEmpty() ? ALL_ROLES : roles;
        }
    }

    /** {@code warrant.dev.signup} — 콘솔 회원가입. 기본은 켜짐. */
    public boolean signupEnabled() {
        return signup == null || signup;
    }

    /**
     * {@code warrant.dev.signup-admin} — 가입하면서 관리자(승인자)를 고를 수 있다. 기본은 켜짐(실습용).
     * 공개 주소에서 켜 두면 누구나 관리자가 된다 — 실습이 끝나면 끈다.
     */
    public boolean signupAdminEnabled() {
        return signupEnabled() && (signupAdmin == null || signupAdmin);
    }

    public List<Account> accounts() {
        return accounts == null ? List.of() : accounts;
    }
}
