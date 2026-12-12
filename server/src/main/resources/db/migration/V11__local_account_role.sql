-- 회원가입 때 고른 역할. REQUESTER = 신청 · 감사, APPROVER = 관리자(신청 · 승인 · 감사).
-- V10 으로 이미 가입한 계정은 REQUESTER 로 남는다.
ALTER TABLE local_account
    ADD COLUMN role TEXT NOT NULL DEFAULT 'REQUESTER' CHECK (role IN ('REQUESTER', 'APPROVER'));
