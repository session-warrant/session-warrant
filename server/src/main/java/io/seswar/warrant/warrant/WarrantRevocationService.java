package io.seswar.warrant.warrant;

import io.seswar.warrant.common.Changed;
import org.springframework.context.ApplicationEventPublisher;

import io.seswar.warrant.warrant.store.LineageType;
import io.seswar.warrant.warrant.store.Warrant;
import io.seswar.warrant.warrant.store.WarrantLineage;
import io.seswar.warrant.warrant.store.WarrantLineageRepository;
import io.seswar.warrant.warrant.store.WarrantRepository;
import io.seswar.warrant.warrant.store.WarrantState;
import io.seswar.warrant.warrant.store.Warrant;
import io.seswar.warrant.warrant.store.WarrantRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.util.UUID;

/**
 * 회수. 연장과 같은 경로(새 revision push)이고, 커널에서는 {@code warrants[id].revoked = 1}
 * 한 바이트로 즉시 발효된다(§03, §05). DB 먼저 — push 가 실패해도 취소 사실은 남아야 한다.
 * push 는 커밋 뒤 호출자가 한다. 스트림이 끊긴 노드는 재연결 때 활성 집합에서 빠진 것으로 따라잡는다.
 */
@Service
@RequiredArgsConstructor
public class WarrantRevocationService {

    private final ApplicationEventPublisher events;
    private final WarrantRepository warrants;
    private final WarrantSealer sealer;
    private final WarrantLineageRepository lineage;
    private final Clock clock;

    // Transactional itself: the call below is a self-call and does not go through the proxy.
    @Transactional
    public Warrant revoke(UUID id) {
        return revoke(id, null);
    }

    /** @param actorId 회수한 사람. 계보에 남는다 */
    @Transactional
    public Warrant revoke(UUID id, UUID actorId) {
        events.publishEvent(Changed.WARRANT);
        Warrant w = warrants.findById(id).orElseThrow(() -> new IllegalArgumentException("unknown warrant " + id));
        if (w.getState() != WarrantState.ISSUED) {
            throw new IllegalStateException("warrant " + w.getDisplayId() + " is " + w.getState() + ", not ISSUED");
        }
        w.revoke();
        sealer.seal(w);
        lineage.save(WarrantLineage.of(w.getId(), LineageType.REVOKED, clock.instant(), actorId, null, null, null));
        return w;
    }
}
