package io.seswar.warrant.common;

/**
 * 「이 종류가 바뀌었다」 알림. 화면은 받으면 그 목록만 다시 조회한다 — 데이터는 싣지 않으므로
 * 조회 API 의 권한 검사가 그대로 적용된다. 커밋 뒤에만 나간다({@link ChangeStream}).
 */
public enum Changed {
    /** 영장 신청 · 승인 · 반려 · 회수 · 연장 · 노드 적용 보고 */
    WARRANT,
    /** SSH 키 신청 · 승인 · 반려 · 삭제 */
    KEYS;

    String eventName() {
        return name().toLowerCase();
    }
}
