package io.seswar.warrant.common;

import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter.SseEventBuilder;

import java.io.IOException;
import java.time.Duration;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

/**
 * 대시보드에 승인 큐 · 영장 · SSH 키가 바뀌었다고 알린다 — {@code GET /api/changes/stream}.
 * 로그인한 누구나 붙는다. 이벤트 이름만 보내고({@code warrant} · {@code keys}) 데이터는 없다.
 * 끊겼다 다시 붙으면 화면이 한 번 전부 다시 읽으므로 놓친 알림이 남지 않는다.
 *
 * <p>감사 스트림({@code AuditStream})과 같은 방식이다. 서버 한 대 안에서만 퍼진다.
 */
@Slf4j
@Component
@RestController
public class ChangeStream {

    static final Duration TIMEOUT = Duration.ofMinutes(30);
    // Below CloudFront's and common proxies' idle timeouts.
    static final Duration HEARTBEAT = Duration.ofSeconds(25);

    private final Set<SseEmitter> emitters = ConcurrentHashMap.newKeySet();
    private final ExecutorService sender = Executors.newVirtualThreadPerTaskExecutor();
    private final ScheduledExecutorService heartbeat = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "change-stream-heartbeat");
        t.setDaemon(true);
        return t;
    });

    ChangeStream() {
        long every = HEARTBEAT.toMillis();
        heartbeat.scheduleAtFixedRate(() -> broadcast(() -> SseEmitter.event().comment("")), every, every, TimeUnit.MILLISECONDS);
    }

    // The first event commits the response so the browser sees "open".
    @GetMapping(path = "/api/changes/stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter subscribe() {
        SseEmitter e = new SseEmitter(TIMEOUT.toMillis());
        emitters.add(e);
        e.onCompletion(() -> emitters.remove(e));
        e.onTimeout(e::complete);
        e.onError(t -> emitters.remove(e));
        send(e, SseEmitter.event().name("ready").data(""));
        return e;
    }

    // After commit, so a browser that refetches at once sees the change. Outside a transaction
    // (gRPC install reports) it fires right away.
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
    void changed(Changed c) {
        broadcast(() -> SseEmitter.event().name(c.eventName()).data(""));
    }

    private void broadcast(Supplier<SseEventBuilder> event) {
        for (SseEmitter e : emitters) {
            sender.execute(() -> send(e, event.get()));
        }
    }

    private void send(SseEmitter e, SseEventBuilder event) {
        try {
            e.send(event);
        } catch (IOException | IllegalStateException gone) {
            emitters.remove(e);
            log.debug("change stream: dropped a subscriber: {}", gone.toString());
        }
    }

    @PreDestroy
    void close() {
        heartbeat.shutdownNow();
        emitters.forEach(SseEmitter::complete);
        sender.shutdown();
    }
}
