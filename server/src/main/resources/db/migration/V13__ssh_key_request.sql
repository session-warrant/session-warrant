-- SSH 키 등록 승인(2026-12-13). 신청자가 「내 SSH 키」에 넣은 키는 여기 PENDING 으로 들어가고,
-- 다른 승인자가 승인해야 subject_ssh_key 로 옮겨져 영장에 들어간다 — 남의 키를 자기 것으로 붙이는 걸 사람이 거른다.
-- 이 마이그레이션 전에 등록된 키는 그대로 유효하다.
CREATE TABLE ssh_key_request (
    id           UUID        PRIMARY KEY,
    subject_id   UUID        NOT NULL REFERENCES subject (id),
    fingerprint  TEXT        NOT NULL,
    state        TEXT        NOT NULL CHECK (state IN ('PENDING', 'APPROVED', 'REJECTED', 'CANCELLED')),
    requested_at TIMESTAMPTZ NOT NULL,
    decided_by   UUID        REFERENCES subject (id),
    decided_at   TIMESTAMPTZ,
    reason       TEXT
);
-- 같은 키를 두 사람이 동시에 신청하지 못한다.
CREATE UNIQUE INDEX ssh_key_request_pending ON ssh_key_request (fingerprint) WHERE state = 'PENDING';
CREATE INDEX ssh_key_request_subject ON ssh_key_request (subject_id);
