-- 노드가 push 받은 영장을 커널에 올렸는지(2026-12-13). warrantd 가 gRPC ReportInstall 로 보낸다.
-- 없으면 노드가 영장을 거부해도(정책 경로가 노드에 없다 등) 서버 · 콘솔에는 「발급됨」으로만 보였다.
-- 노드마다 마지막 revision 의 결과 한 줄만 둔다 — 옛 revision 의 보고가 늦게 와도 덮지 않는다.
CREATE TABLE warrant_install (
    warrant_id    BIGINT      NOT NULL REFERENCES warrant (warrant_id),  -- 커널 키
    hostname      TEXT        NOT NULL,
    node_identity TEXT        NOT NULL,                                  -- sha256:<인증서 지문> 또는 dev:<host>
    revision      INT         NOT NULL,
    installed     BOOLEAN     NOT NULL,
    error         TEXT,                                                  -- installed = false 일 때 이유
    reported_at   TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (warrant_id, hostname)
);
