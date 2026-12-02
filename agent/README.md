# agent/

Go 1.25+ · `warrantd`. 노드 에이전트.
cilium/ebpf v0.22 · bpf2go · grpc-go · bbolt · x/sys/unix.

Rust(aya) 가 아니라 Go 인 이유는 성능이 아니라 **막혔을 때 검색으로 풀리는가**다.

## 구조

```
cmd/warrantd/       main. 플래그 · 시그널 · 종료
internal/loader/    BPF 오브젝트 로드 · bpffs pin · 훅 attach
internal/bpfmap/    맵 R/W 래퍼 (warrants · task_warrant · allow/deny · config)
internal/pamsock/   PAM 유닉스 소켓 수신 → cgroup id 태깅
internal/policy/    경로 → (dev, ino) 컴파일. fanotify 로 재컴파일 감시
internal/ringbuf/   ringbuf consumer → 감사 이벤트 · dropped 카운터
internal/upstream/  중앙 gRPC 클라이언트 (발급 push 수신 · 감사 업로드)
internal/store/     bbolt. 중앙이 끊긴 동안의 영장·감사 로컬 보관
internal/pb/        proto/*.proto 생성물 (커밋한다)
bpf/                bpf2go 생성물 (커밋한다)
```

## 소유 (2026-09-23 재배치)

| 패키지 | 담당 |
|---|---|
| `loader` · `bpfmap` · `ringbuf` · `policy` | A · 김강민 (커널) |
| `upstream` · `store` | B · 장지은 (서버·계약) |
| `pamsock` · `cmd/warrantd` | C · 김종혁 (노드 통합) |

**A ↔ B 의 경계는 gRPC 가 아니라 `bpfmap` 의 맵 레이아웃 하나다.** `upstream` 은 맵을 직접
열지 않고 `bpfmap` 함수만 부른다. 값 구조체는 `proto/warrant.proto` 에서 나온다.

## 상태 (2026-10-24)

| 패키지 | 상태 |
|---|---|
| `loader` · `bpfmap` · `ringbuf` · `policy` | 구현 · 테스트 있음 (A) |
| `pamsock` | 구현 · 테스트 있음 (C) |
| `cmd/warrantd` | BPF 로드 · 훅 부착 · 맵 · PAM 소켓 · ringbuf(로그만) · `-upstream` 으로 무영장 세션 업로드(bbolt 큐) · 허용된 쓰기 집계(10초마다 `WriteCounts` → 큐) · 영장 `registry`(로컬 파일 + 중앙 push → 맵 · 세션 태그) |
| `store` | 메모리 `AuditQueue` 와 그걸 bbolt 에 비추는 `Store`(감사 영속 · 영장 캐시, 2026-11-24). `Store` 는 `AuditQueue` 와 같은 메서드라 그 자리에 그대로 들어간다. 200ms 마다 모아 쓰므로 비정상 종료면 그 뒤의 기록을 잃는다 — 대신 다음 기동이 그 구간을 `AGENT_DOWN` 으로 남기고 번호를 다시 쓰지 않는다. seq_epoch 는 파일과 함께 산다. **허용된 쓰기 집계**(2026-12-02) — `RecordWriteTotals` 가 커널 누적값(`bpfmap.WriteCounts`)을 1분 칸으로 나눠, 바뀐 칸만 감사 스트림에 싣는다. 칸 상태(마지막 누적값)도 파일에 남겨 재시작해도 이미 센 쓰기를 다시 세지 않고, 누적값이 줄면 카운터가 새로 시작된 것으로 본다. warrantd 는 `-state`(기본 `/var/lib/warrantd/state.db`)를 `store.Open` 으로 연다(2026-12-02). 못 열면 메모리 큐로 돌고 로그에 남긴다. 영장 캐시는 아직 쓰지 않는다 |
| `upstream` | `Dial`(mTLS · 로컬 개발용 평문) · `StreamAudit`(소스가 `WriteSource` 면 쓰기 집계도 — 집계엔 node_seq 가 없어서, 서버가 배치마다 순서대로 주는 ack 의 n 번째로 n 번째 배치의 집계를 확정한다) · `Subscribe` · `Verify`(Ed25519) · `LoadTrustKeys` · `Heartbeat` · `HeartbeatLoop`(서버가 기대하는 영장 수와 어긋나면 콜백) · `LookupActiveWarrant` · `RequestExtension`(2026-11-24). warrantd 에서 부르는 건(생존 신호 주기 · 캐시가 빌 때 조회 · T-5분 연장 요청) `cmd/warrantd`(C). 시각 변환 · 맵 쓰기는 여기서 하지 않는다 — `cmd/warrantd` 의 `registry` 가 한다 |

리눅스 전용 상수 때문에 맥에서는 `cmd/warrantd` · `bpfmap` 이 빌드되지 않는다.
`GOOS=linux go vet ./...` 로 확인하고, 테스트는 Lima VM `sw` 에서 `go test -race ./...` 로 돌린다.
`store` · `pamsock` · `pb` · `upstream` 은 맥에서도 테스트된다.

## 규칙

- **중앙이 끊겨도 이미 발급된 영장의 집행은 계속된다.** warrantd 가 죽어도 마찬가지다 —
  판정은 커널이 혼자 한다. warrantd 는 발급·감사 수집만 담당한다 (§10, §17).
- **시간 좌표 변환은 여기서만 한다.** 중앙은 절대시각을 주고, 커널 `expires_ns` 는 boot 기준이다.
  노드 boot time 을 읽어 변환한다. 이 변환이 다른 계층에 새면 안 된다.
- **경로 → inode 컴파일도 여기서만 한다.** 커널은 `(dev, ino)` 만 안다.
  금지 규칙이 파일 inode 로 컴파일되면 **거부**한다 — 디렉터리 inode 여야 한다 (§15).
- 재시작 중 태깅 공백이 생기면 안 된다. 맵·프로그램은 bpffs pin, systemd 유닛에 `Before=sshd.service`.
- 감사 유실은 숨기지 않는다. `dropped` 카운터를 그대로 올려보내고 유실 구간을 명시한다 (§13).
  `AuditQueue` 가 넘쳐 버린 구간도 `LOCAL_STORE_FULL` gap 으로 올린다.
- **seq_epoch 는 0 이면 안 된다.** 서버가 "안 채웠다"로 보고 연결을 끊는다. 다른 세대의 ack 로는 지우지 않는다.
- bpf2go 생성물은 **커밋한다.** 빌드 머신에 clang 이 없어도 `go build` 가 서야 한다.
