-- 노드 등록 토큰(2026-12-11). 승인자가 발급하는 1회용 값이다 — 아직 인증서가 없는 노드가 이걸로 CSR 을 들고 와
-- 노드 인증서를 받는다(gRPC NodeEnrollmentService.Join). 개인키는 노드를 떠나지 않는다.
-- 토큰 원문은 두지 않고 sha256 만 둔다 — DB 가 새도 쓸 수 있는 토큰은 나가지 않는다.
-- 발급자(created_by)와 받아 간 인증서 지문(used_fingerprint)이 남아 「누가 이 노드를 들였나」가 기록된다.
CREATE TABLE node_join_token (
    id               UUID        PRIMARY KEY,
    token_sha256     TEXT        NOT NULL UNIQUE,
    hostname         TEXT,                                    -- 있으면 이 CN 의 CSR 만 받는다
    created_by       UUID        NOT NULL REFERENCES subject (id),
    created_at       TIMESTAMPTZ NOT NULL,
    expires_at       TIMESTAMPTZ NOT NULL,
    used_at          TIMESTAMPTZ,                             -- null 이 아니면 다시 못 쓴다
    used_hostname    TEXT,
    used_fingerprint TEXT                                     -- 발급한 노드 인증서 = node.client_cert_fingerprint
);
