-- 콘솔 회원가입 계정 (dev 프로필). 설정 파일 계정(warrant.dev.accounts)과 달리 승인자 역할은 받지 않는다.
-- 이메일은 소문자로 저장한다. 비밀번호는 {bcrypt} 해시만 둔다.
CREATE TABLE local_account (
    email         TEXT PRIMARY KEY,
    password_hash TEXT        NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
