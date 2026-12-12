package io.seswar.warrant.identity;

import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Profile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * 콘솔 회원가입 (dev 프로필). 계정과 같은 이메일의 주체(subject)를 한 트랜잭션에 만든다 — 가입하면 바로 「나」가 있다.
 * 설정 파일 계정 · 이미 있는 계정 · 이미 있는 주체와 같은 이메일은 받지 않는다(남의 주체를 가입으로 가로채지 못하게).
 */
@Profile("dev")
@Service
@RequiredArgsConstructor
public class SignupService {

    static final Pattern EMAIL = Pattern.compile("^[^@\\s]{1,64}@[^@\\s]+\\.[^@\\s]+$");
    static final Pattern LOGIN = Pattern.compile("^[a-z_][a-z0-9_-]{0,31}$");

    private final DevAccounts config;
    private final LocalAccountRepository accounts;
    private final SubjectRepository subjects;
    private final PasswordEncoder passwords;

    public static final class Taken extends RuntimeException {
        Taken() {
            super("email already registered");
        }
    }

    /** Returns the normalized email. IllegalArgumentException for bad input, Taken when the email is in use. */
    @Transactional
    public String signup(String email, String password, String loginAccount, boolean admin) {
        String e = email == null ? "" : email.trim().toLowerCase(Locale.ROOT);
        if (e.length() > 254 || !EMAIL.matcher(e).matches()) {
            throw new IllegalArgumentException("email is not valid");
        }
        // bcrypt reads only the first 72 bytes.
        if (password == null || password.length() < 8 || password.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > 72) {
            throw new IllegalArgumentException("password must be 8 to 72 bytes");
        }
        String login = loginAccount == null || loginAccount.isBlank() ? null : loginAccount.trim();
        if (login != null && !LOGIN.matcher(login).matches()) {
            throw new IllegalArgumentException("login account is not a valid unix user name");
        }
        boolean configured = config.accounts().stream().anyMatch(a -> a.email().equalsIgnoreCase(e));
        if (configured || accounts.existsById(e) || subjects.findByPrincipal(e).isPresent()) {
            throw new Taken();
        }
        accounts.save(LocalAccount.of(e, passwords.encode(password), admin));
        subjects.save(Subject.of("dev|" + e, e, login, List.of()));
        return e;
    }
}
