# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Session Warrant

SSH 세션에 범위·유효기간을 가진 **영장(warrant)** 을 붙이고, 그 영장을 셸이 아니라 **커널(eBPF LSM)** 이 집행하는 서버 접근통제 제품.
기존 게이트웨이/프록시형 SSH 접근제어(Teleport, StrongDM 등)가 못 하는 "문을 통과한 다음"을 통제한다.

- `docs/session-warrant-plan.html` — 개념·기획·아키텍처 통합본 (r09, 2026-08-15). 절 번호(§01~§19)로 참조된다.
- `docs/session-warrant-tech-stack.html` — 기술 스택 선택과 근거 (2026-08-19).
- `docs/session-warrant-ebpf-fields.html` — BPF가 뽑아내는 값 전체 목록 (§01~§14).
- `docs/session-warrant-qa.html` — 심사 질의 대응 30문항. 짧은 답 + 절 번호·실측 근거 (2026-09-10).
- `docs/session-warrant-progress.html` — 지도교수 진행 보고서, 경어체. 스파이크 3/4 통과 · 계층별 상태 · 정정 사항 · 4주 계획 (2026-09-10).
- `docs/session-warrant-pitch.html` — 10분 발표용 기획 의도·목표. 분 단위 시간 배분, 화살표 키 이동, T 키 타이머 (2026-09-10).
- `docs/flows.md` — **핵심 흐름 11개** (기동 · 영장 설치 · 세션 결속 · 커널 판정 · fork 전파 · 만료/취소 · 자기보호 · 감사 업로드 · ringbuf · 정책 감시 · 실패). 그림 · 단계 · 이유 · 코드 위치. 흐름을 바꾸면 같이 고친다 (2026-11-07).
- `docs/experiments.md` — **S0~S4 실험 기록.** 결론만이 아니라 틀렸던 중간 결론과 그걸 알아낸 방법까지. 아래 「~에서 실측된 것」 절들의 원본이다.

문서들은 서로를 절 번호로 상호 참조한다. 설계 관련 판단이 필요하면 추측하지 말고 해당 절을 먼저 읽을 것.

## 이번 학기 산출물의 범위 (먼저 읽을 것)

**졸업프로젝트 산출물은 「감사 모드까지」다. 강제 모드(`-EPERM`)는 범위 밖이다.**

기획서 §09의 MVP는 감사 2개월 → 무영장 탐지 +1개월 → 강제 +2개월, **총 5개월을
3인 분업**으로 잡은 일정이다. 지금은 1인이고 스파이크도 진행 중이다. 한 학기에
강제 모드까지 가려다 어느 것도 못 끝내는 쪽이 훨씬 큰 위험이다.

| | 이번 학기 | 범위 밖 |
|---|---|---|
| LSM 훅 | 붙이고 **`return 0`** — 기록만 | `-EPERM` 반환 |
| 태그 두 겹 | cgroup + fork 전파, §04 표 검증 | D-Bus 승계(Phase 2) |
| 오버헤드 | 훅별 실측, p99까지 | — |
| 발급 경로 | 중앙 → warrantd → 맵 | 콘솔 자체 신청 · 승인 |
| 자기보호 6종 | 설계·문서화 | 구현 |

**이건 축소가 아니라 §09가 이미 승인한 선이다.** 기획서: *"감사 모드에서 멈춰도
제품이 미완성이 아니라는 게 이 계획의 성질이다."* 감사 모드만으로도
"영장 없는 접속 탐지"와 "조직 전체 SSH 접속 현황 리포트"가 나온다.

범위를 **말하지 않으면** "강제 모드 못 했네요"가 되고, **먼저 말하면**
"설계 단계에서 범위를 잘랐네요"가 된다. 같은 결과물이다.

강제 모드로 넘어가는 조건은 하나다 — **자기보호 6종(§16)이 전부 붙은 뒤.**
하나라도 빠진 채 `-EPERM`을 켜면 verifier를 통과한 버그 하나로 자기 박스에서
잠긴다. 이 순서는 일정과 무관하게 지킨다.

## 현재 상태 (2026-10-24)

**S0 · S1 · S2 · S3 · S4 전부 통과.** S4(inode 안정성)는 2026-11-15 Lima VM 에서 돌았다 — 아래 「S4에서 실측된 것」.
BPF LSM이 붙고 돌고, 쓰기 포화 조건에서 오버헤드가 **1% 미만**이며, 태그 두 겹이 §04 표대로 동작하고,
PAM session 단계에서 `session-N.scope` 가 이미 확정돼 있다(태깅 공백 없음).
실험 경위 전체는 `docs/experiments.md` 에 있다.

**4주 차 마일스톤 「무영장 세션 한 건이 뜬다」 — 끝에서 끝까지 돈다 (2026-10-24).** 이 경로는 커널 ringbuf 를 거치지 않는다 — 무영장 판정은 PAM 쪽 binder 가 한다:
SSH/PAM 세션 → `pam_warrant.so` ✔ → warrantd binder ✔ → `store.AuditQueue` ✔ → `upstream.StreamAudit` ✔ → 서버 gRPC ✔ → DB ✔ → 대시보드 ✔ (당시는 Grafana, 2026-12-08 걷어냈다)
Lima VM 의 warrantd 가 맥에서 띄운 서버로 보내 `unwarranted_session` 행이 생기고, 서버를 `kill -9` 한 동안 생긴
세션이 재시작 뒤 재전송으로 들어오는 것까지 확인했다. **커널 판정 기록도 올라간다(2026-11-09)** — ringbuf 레코드를
warrantd 가 벽시계로 바꿔(`cmd/warrantd/audit.go`) 같은 감사 스트림에 싣는다. 영장 세션 하나에서 실행 · 쓰기 ·
rename · 접속 · 자기보호 기록이 `audit_event` 와 대시보드 감사 검색에 떴다(LSM 91건 = DB 와 일치, 미전송 0건). BPF 는 warrantd 가 `loader` 로 직접 올린다(2026-11-01). **영장은 로컬 파일(`/etc/warrantd/warrants.json`)로 붙는다(W1, 2026-11-03)** — 계정 + 키 지문이 맞는 세션의 cgroup 에 태그하고, 영장이 하나라도 있으면 `active_flag` 를 켠다. **warrantd 는 중앙 push 도 받는다(2026-11-07)** — `upstream.Subscribe` → Ed25519 검증 → 같은 경로로 맵 · 세션 태그, 취소는 열린 세션에도 먹는다. 서버에서 curl 로 발급 → VM warrantd 설치 → 세션 태그 → REST 회수 → 같은 세션 DRY-DENY 까지 확인했다(2026-11-08).

| 계층 | 상태 |
|---|---|
| `bpf/` | 제품 판정 코드 `warrant.bpf.{c,h}` — **프로그램 19개** — LSM 14(행위 판정 9 + 자기보호 5) + `tp_btf/sched_process_fork` + **kprobe 감사 미러 4종**(`file_open` · `bprm_check` · `socket_connect` · `inode_unlink`). `wtest.sh` 로 **38/38 통과**(11 네트워크 규칙 8케이스 · 12 만료 지연 — 만료 발효가 폴링 간격 200µs 안, 실측 47µs) · `vsession.sh` 로 **진짜 `session-N.scope` 에서 통과**(커널 7.0 VM). `-EPERM` 은 영장 `mode=ENFORCE` 로만 열린다 — 발급 안 하면 감사 모드. `socket_sendmsg` 는 `inspect_udp` 가 켜진 영장만 판정한다 (§18 「connect 없는 UDP」). 미러는 인자 배치가 커널 버전에 안 흔들리는 훅만 건다 — `inode_create` 류는 6.3 부터 `mnt_idmap` 이 앞에 붙어서 엉뚱한 레지스터를 읽으면 거짓 판정을 보고한다. 미러가 안 붙어도 집행은 계속된다(`loader` 가 목록으로 보고). `/dev/null` · 로그인 셸 · `clear_console`(Ubuntu `~/.bash_logout` 이 로그아웃마다 부른다, 2026-12-13) 기본 허용은 `policy` 가 넣는다. **허용된 쓰기는 기록하지 않고 센다**(`write_count`, PERCPU_HASH, 영장별 누적, 2026-12-02) — 차단은 전건 기록이고 허용까지 남기면 ringbuf 가 넘친다(§13). 시간 칸으로 나누는 건 유저 공간 몫이고, 커널은 숫자만 올린다. LSM 에서만 센다 — 미러도 같은 판정 함수를 부르므로 조건이 없으면 두 배가 된다. `bpfmap.WriteCounts()` 가 CPU 합을 내고, 읽어도 지우지 않는다 |
| `proto/` | **확정** (2026-09-23) — `warrant` · `agent` · `audit` 3파일 |
| `pam/` | `pam_warrant.c` 141줄 — **실제 sshd 로그인으로 끝에서 끝까지 확인(2026-10-24)**: 맥 → Lima VM ssh 로그인 한 건이 `NO_WARRANT` · 키 지문(`SHA256:lraty…`, 접속에 쓴 키와 일치) · 출발지 · cgroup(= `session-N.scope` inode)으로 DB 와 대시보드에 뜬다. `ExposeAuthInfo` 는 필요 없다(꺼진 채로 지문이 남는다). **노드에는 상시로 넣는다**(2026-12-08) — `deploy/systemd/install.sh --pam` 이 원복 타이머와 함께 넣고 `--confirm-pam` 으로 확정한다. 시험용으로 넣고 빼는 건 여전히 `pam/Makefile` |
| `agent/` | 구현: `loader` · `bpfmap` · `ringbuf` · `policy`(A) · `pamsock`(C) · `cmd/warrantd`(C, BPF 로드 · 맵 · PAM · ringbuf → 감사 업로드 · `-upstream` · `-warrants` 로컬 영장 · `-trust-keys` 중앙 영장 push → `registry` → 정책 컴파일 · 세션 태그 · KEY_MISMATCH · 영장 세션 · 무영장 세션 기록). `store` 는 메모리 `AuditQueue` 와 bbolt `Store`(2026-11-24, 재시작을 넘는 감사 큐 · 영장 캐시 · 2026-12-02 허용된 쓰기 집계 — 커널 누적값을 1분 칸으로 나눠 감사 스트림에 싣는다. warrantd 가 `-state` 로 연다(2026-12-02), 못 열면 메모리 큐 · 10초마다 `WriteCounts` 를 읽어 넘긴다. 영장 캐시는 아직 안 쓴다) · 일부: `upstream` 은 `Dial`(mTLS, 2026-11-14 · 로컬 개발용 평문) · `StreamAudit` · `Subscribe` · `Verify` · `Heartbeat` · `LookupActiveWarrant` · `RequestExtension`(2026-11-24, warrantd 에서 부르는 건 C). 리눅스 전용 상수 때문에 **맥에서는 빌드 안 된다** — `GOOS=linux go vet` 로 확인하고, 테스트는 Lima VM `sw` 에서 돌린다 |
| `server/` | Java 78파일. **감사 수집 경로가 끝까지 돈다**(2026-10-24) — `AuditIngestGrpcService`(감사 스트림 → 저장 → ack) · `AuditProtoMapper` · `AuditIngestService.ingest`(멱등) · `NodeRegistry`, 엔티티 4개(`Node` · `AuditEvent` · `UnwarrantedSession` · `EventGap`), Flyway V1 ~ V9. 테스트는 Testcontainers. 감사 행에 훅 번호 · 프로세스 이름(`comm`)이 남는다(V3). **영장 세션 `warranted_session`(V5, 2026-11-14)** — 무영장 세션과 합친 뷰 `ssh_session` 이 「조직 전체 SSH 접속 현황」이다. 받은 순번 `received_seq`(V4) — 적재를 advisory lock 으로 직렬화해 순번 순서 = 커밋 순서. **허용된 쓰기 집계 `write_aggregate`(V6, 2026-11-27)** — 영장 · 막대별 누적 건수, 같은 칸이 다시 오면 큰 값을 남겨 재전송에도 안 부푼다. 읽기는 `GET /api/audit/writes`. warrantd 가 커널 `write_count` 를 10초마다 읽어 1분 칸으로 보낸다(2026-12-02). **영장 신청 → 다른 사람의 승인 → 서명 · push → 회수가 돈다**(2026-11-08, 계보 포함, 자기 승인은 서버가 403) — `POST/GET/DELETE /api/warrants` · `/api/approvals` · `/api/subjects` · `/api/policies` · `GET /api/signing-key`, 대시보드용 읽기 `GET /api/nodes` · `/api/audit/unwarranted` · `/api/audit/gaps` · `/api/audit/events`(커널 판정 기록, 기본 24시간 · `?after=` 받은 순번 뒤 이어 받기) · `/api/audit/stream`(SSE 「새 기록 있음」, 2026-11-09) · `/api/audit/summary`(구간 막대 집계, `date_bin`, 2026-11-11), Ed25519 서명, `WarrantPushGrpcService`(구독 → 활성 집합 → ResyncComplete → 실시간 push). 기간은 승인 시각부터. **로그인은 OIDC(Keycloak)**(2026-11-09) — `oidc` 프로필, compose 의 Keycloak(`127.0.0.1:8180`, realm `warrant`), 콘솔은 코드 흐름 + PKCE → 세션, curl 은 Bearer. Keycloak 그룹이 역할(신청 · 승인 · 감사), 「나」는 `sub`. Keycloak 없이 개발할 때는 `dev` 프로필(설정 파일 계정 · Basic). 패키지는 도메인별(`warrant` · `warrant.push` · `identity` · `policy` · `node` · `audit` · `signing`). 테스트 249개. **정책 lint**(2026-11-24) — ERROR(자기보호 · 위임 바이너리 + 그 설정 쓰기 조합)면 정책 등록 · 영장 신청이 400, WARN(전면 허용 네트워크 · 셸/인터프리터 실행 · 그 자체로 위험한 쓰기 · 쓰기 가능한 곳의 실행 파일)은 정책 응답의 `warnings` · 승인 큐의 `policyWarnings` 로 내린다. 조합 표는 `agent/internal/policy` 의 `comboRules` · `alwaysRisky` 와 짝. 금지 규칙이 파일인지는 서버가 판단하지 않는다(노드가 거부). **같은 inode 에 허용과 금지가 겹치는 것도 노드가 거부한다**(2026-11-26) — 경로가 둘이어도 심링크 · 바인드 마운트로 같은 파일이면 맵 키가 하나라 뒤엣것이 앞엣것을 덮었다. 자기보호 금지를 정책이 덮으려 하면 `ErrSelfProtectOverride`, 정책끼리 부딪치면 `ErrWriteConflict`. 기본 **허용**을 정책이 덮는 건 그대로 통과한다 — 바닥을 깔아주는 것이지 정책을 이기는 것이 아니다. **연장**(2026-11-24) — 콘솔 `POST /api/warrants/{id}/extensions` · gRPC `RequestExtension` → 같은 승인 큐 → 다른 사람 승인이면 만료만 미룬 새 revision push(세션 안 끊김). 쓰기 규칙 없는 정책의 warrantd 요청만 2회 · 원 기간 2배까지 자동 승인, 누적 상한 3배는 예외 없음(넘으면 새 신청), 계보에서 열린 요청을 센다. **노드 Heartbeat · LookupActiveWarrant 응답**(같은 날). **승인자 자격 = 정책별 승인 그룹**(V7, 2026-11-27) — 정책에 `approverGroup`(Keycloak 그룹)을 적으면 그 정책의 발급 · 연장은 그 그룹의 승인자만 결정한다(아니면 403). 팀 · 상급자 모델은 두지 않았다. **노드 신원은 mTLS 인증서**(2026-11-14) — `mtls` 프로필이 gRPC 를 TLS 로 바꾸고 사내 CA(`deploy/pki/pki.sh`) 인증서를 필수로 한다. 신원은 `sha256:<지문>`, NodeHello 의 hostname 이 인증서 CN 과 다르면 거부. 프로필 없이 띄우면 평문 · `"dev:" + hostname`(로컬 개발 전용). **노드 등록 토큰**(V9, 2026-12-11) — 승인자가 1회용 토큰을 발급하고, 인증서 없는 노드가 gRPC `NodeEnrollmentService`(`GetCa` → `Join`)로 CSR 을 보내 서버 CA 가 서명한 노드 인증서를 받는다. 서버가 CA 키를 갖는다(`warrant.node-ca`, 없으면 등록만 꺼짐). 그래서 `mtls` 의 `client-auth` 는 `optional` 이고, 인증서 없는 호출은 등록 말고 전부 `GrpcConfig` 가 `UNAUTHENTICATED` 로 끊는다. CSR · 인증서는 BouncyCastle `bcpkix`(JDK 에 X.509 생성 API 가 없다 — Ed25519 서명에는 여전히 안 쓴다). **인증서 폐기 = 노드 폐기**(V8, 2026-11-27) — CRL 대신 `POST /api/nodes/{id}/revoke` 로 그 지문의 모든 gRPC 호출을 거부하고 열린 감사 · 구독 스트림을 끊는다(되돌리지 않음, 다시 붙이려면 새 인증서) |
| `deploy/` | `bootstrap.sh` · `enable-bpf-lsm.sh` — 동작. `systemd/` — `warrantd.service`(`Type=notify` · `Before=ssh.service` · `/run/warrantd` 0700) · `install.sh`(2026-12-08 — `--check` 상태 표 · lsm 사전 검사 · 인증서 · 서명 키 복사 · `--pam` 원복 타이머 + `--confirm-pam` 까지 한 명령. 빌드 · 인증서 서명 · 서명 키 받아 오기는 넣지 않았다. PAM 삽입 자리는 Debian `common-session` · RHEL 계열 `session include password-auth`, 2026-12-11 — 그 아래 `pam_motd` 가 있으면 그 뒤, 2026-12-13: 로그인 MOTD 스크립트가 영장 판정에 안 섞이게). **노드 설치는 등록 토큰 한 줄이다**(2026-12-11) — 승인자 `POST /api/nodes/join-tokens` → 노드 `curl …/releases/latest/download/get.sh | sudo sh -s -- -join <중앙:9090> -token … -ca-pin …`. `warrantd join` 이 노드에서 키 · CSR 을 만들고, CA 지문을 핀과 맞춘 뒤에만 토큰을 보낸다(개인키는 노드를 안 떠난다). 서버에 CA 키를 두지 않을 때는 맥 `pki.sh bundle` 꾸러미 → `get.sh <꾸러미>`. Release 묶음은 `.github/workflows/release.yml`(태그 `v*` → x86_64 · aarch64 + `get.sh` + `SHA256SUMS`)이 만든다. 설치 뒤엔 `warrantd-setup --check · --confirm-pam · --uninstall`. VM 에서 `file://` 로 끝에서 끝까지 확인. 첫 Release 는 `v0.1.1`(`v0.1.0` 은 러너에 `libbpf-dev` 가 없어 실패 — Release 없이 태그만). BPF 는 warrantd 가 올린다. VM 에서 설치 · 세션 업로드 · 재시작 뒤 pin 유지 · 훅 중복 없음 · **재부팅 순서**(warrantd READY → sshd, 순환 경고 0줄) · BPF 실패해도 ssh 가능 확인(2026-11-01). 유닛에 `PrivateTmp` · `ProtectHome` 을 넣지 않는다 — 정책 경로가 warrantd 전용 tmpfs 의 inode 로 컴파일된다(2026-11-03). `Before=ssh.socket` 은 순서 순환을 만들어 sshd 가 안 뜬 적이 있다 — `deploy/README.md`. `ansible/` 비어 있다 |
| `bench/overhead/` | S1 하네스 — 6차까지(읽기 감시 R · I · I2 포함). **최악 조건 1% 미만 — S1 통과** |
| `bench/bypass/` | S2 §04 표 = bats 13케이스 + §18 4구멍(skip). **8 통과 · 0 실패**(출력은 서브 PC 의 `out/`). 진짜 세션으로 재확인 남음 |
| `bench/pamtiming/` | S3 하네스 — **통과**. sshd 11/11, 태깅 공백 없음 |
| `bench/inode/` | S4 하네스 — fanotify 감시자 + 변형 카탈로그. **아직 안 돌렸다** |
| `bench/serverload/` | 중앙 서버 부하 — k6(2026-11-16). gRPC 감사 스트림 · 대시보드 읽기 API, 맥에서 돈다. **노드 1 → 8 로 늘려도 처리량이 ~15,000건/s 에 평평하고 ack 지연만 정비례**(25 → 209ms) — 적재가 받은 순번을 advisory lock 으로 직렬화하는 대가다. 읽기를 겹치면 쓰기가 4배 느려진다(3,720건/s). 처리량은 k6 가 보낸 수가 아니라 **DB 행수 증가분**으로 잰다 — 적재가 멱등이라 epoch 를 새로 안 뽑으면 전건 중복으로 걸러지고도 빨랐다고 보고한다. `server/Dockerfile` + compose `--profile t3micro`(`server-t3micro`) 가 **서버를 2 vCPU · 1 GiB(t3.micro)로 묶어** 8081 · 9091 에 띄운다(`bootRun` 과 공존) — 쓰기는 13,440건/s 로 거의 안 떨어지고 읽기를 겹치면 무너진다. 버스트 크레딧 · x86 · 외부 DB 는 흉내 못 낸다. 커널 판정만 보내면 대시보드가 비어 보이므로(세션 테이블을 읽는다) `SESSION_EVERY` 로 영장 · 무영장 세션 기록을 같은 스트림에 섞는다 |
| Grafana | **폐기**(2026-12-08) — 보기 어렵고 화면이 React 대시보드와 겹쳤다. `deploy/grafana` · compose 의 `grafana` · `alert-sink` 를 지웠다. **경보(무영장 접속 · 감사 기록 유실 → 웹훅)는 Grafana 에만 있었으므로 지금은 없다** — 다시 넣으면 서버가 웹훅을 보낸다. V5 마이그레이션 주석의 Grafana 언급은 Flyway 체크섬 때문에 그대로 둔다 |
| 대시보드 | 별도 저장소 `session-warrant/session-warrant-web`(비공개, 2026-11-01 분리). React 19 + shadcn, 6화면. **서버가 떠 있으면 실데이터로 뜬다**(2026-11-08, `src/live.ts` — Vite 가 `/api` 를 :8080 으로 넘긴다). 영장 · 주체 · 노드 · 무영장 세션 · 유실 구간은 서버 값이고, 승인하면 서버에 실제로 발급된다(승인 단계는 화면에만 있다). 감사 검색 · 판정 추이도 서버의 커널 판정 기록이다(2026-11-09, `GET /api/audit/events` — kprobe 미러 · fork 는 화면에서 뺀다). **새로고침 없이 따라간다**(2026-11-09) — SSE 알림 → 받은 순번 뒤 차분 조회, 5초마다 시계가 움직인다. **기간은 「실시간」(최근 5분 · 5초 막대) 과 「구간」(시작 · 끝 직접 선택) 두 가지뿐이다**(2026-11-11) — 구간의 숫자 · 차트는 서버 집계, 막대는 72개 안팎이 되게 사다리(5초 ~ 1일)에서 고른다. 실제 VM 로그인 한 건이 새로고침 없이 떴다. 서버가 없으면 목 데이터. **macOS 앱**은 또 다른 별도 저장소 `session-warrant-desktop`(Electron, 2026-11-11) — 웹 저장소의 빌드를 감싸 같은 화면을 앱 안 서버 `127.0.0.1:5180` 으로 띄우고 `/api` 등은 중앙 서버로 넘긴다. Keycloak 에 그 주소가 등록돼 있어야 한다. **주 화면이다**(Grafana 폐기, 2026-12-08). 접속 현황은 `GET /api/audit/sessions`(뷰 `ssh_session`) |

각 디렉터리의 `README.md` 에 그 계층이 지켜야 할 제약이 적혀 있다. 작업 전에 해당 README를 먼저 읽을 것.

## S0에서 실측된 것 (추측으로 덮어쓰지 말 것)

`bpf/smoke` 를 유휴 상태 개발 노트북에서 71초 돌린 결과다.

- **`file_open` 호출 빈도: 유휴 초당 5~15건, 명령 실행 버스트 시 초당 400~1,200건.**
  사전 추정치(초당 수천)보다 두 자릿수 낮다. 다만 **유휴 노트북 숫자다** — S1은 반드시 부하 구간(`apt install`·커널 빌드·대형 리포 `git status`)에서 재야 한다.
- **쓰기 의도는 전체 `file_open` 의 4.7%** (123 / 2,598).
  → **`f_mode & FMODE_WRITE` 비트 테스트 하나가 95%를 걸러낸다.** 판정 함수의 앞문은 이 한 줄이어야 한다. 훅은 100% 불리지만 맵 조회까지 가는 건 5%다.
- **`dev` major 0(procfs·sysfs·tmpfs·cgroupfs·pipefs)이 트래픽의 대부분.** 실디스크(`259:x`)는 소수다.
  그렇다고 **superblock 필터로 건너뛰지 않는다** — `/proc/sys/kernel/*` 쓰기와 `/sys/fs/cgroup` 조작은 정확히 통제 대상이다. 쓰기 게이트 하나로 충분하다.
- **`sched_process_fork` 는 71초에 51건.** 2차 방어선은 사실상 공짜다.
- **cgroup id가 세션·서비스마다 다르게 찍힌다** (systemd 자신은 `pid=1`). §04의 1차 태그가 실물로 성립한다.

## S1에서 실측된 것 (2026-09-07, 커널 6.8.0 · i7-1165G7 8코어)

`bench/overhead` 3차 실행(`out/20260907-200813`), 10회 × 6패스 교차, **티어 E 포함.**
전체 실험 경위는 `docs/experiments.md` 에 있다.

**S1 통과. 최악 조건에서 1% 미만이다.** 기준은 "한 자릿수 %" 였다.

- **근거는 마이크로다. 매크로가 아니다.** 쓰기 포화 워크로드(`w_untar`, 98.6%)에서
  훅 1회당 판정 비용 **77ns**(B 차감), 호출 40,851건 → 3.16ms → A(875ms) 대비
  **0.36%**. LSM 부착 비용을 얹어도 **0.4~0.5%** 다.
- **매크로는 상한으로만 읽는다.** 3차에서 네 워크로드 모두 「노이즈 이하」다
  (|Δ| < 1.5%). 기계 sd 가 3~4% 인데 찾는 신호가 0.4% 라 **분해될 수 없다.**
  0.4% 를 유의하게 잡으려면 n≈900 런이 필요하다 — 재실행으로 풀 문제가 아니다.
- **~~"+2.0% 최악조건"(2차) 은 철회한다. 물리적으로 불가능한 값이었다.**
  +2.0% of 1.090s = 22ms ÷ 40,851 = **539ns/call** 인데, **같은 실행의** 커널 안
  실측은 **177ns/call** 이다 — 3.0배 어긋난다. (3차의 77ns 와 비교하면 안 된다.
  2차는 기계가 베이스 클럭이라 훅 자체도 느렸다. **실행을 섞어 비교하지 말 것.**)
  2차의 +2.0% 도 3차의 -0.5% 도 둘 다 훅을 잰 값이 아니다.
  실행별 예상 Δ 는 2차 0.66% · 3차 0.36% — **클럭 상태에 따라 0.4~0.7%,
  어느 쪽이든 1% 미만이다.**
- **§13 의 비용 주장은 거짓이다 — E ≈ D.** `w_untar` 에서 E 가 D 비용의 **92%**
  (71 / 77ns) 를 낸다. 빠져나가는 건 맞다(`tag_hit=0 tag_miss=40,239`) —
  **그게 싸지 않을 뿐이다.** 비용 분해: 쓰기 확인 21ns → **cgroup id + 1차 조회
  +51ns** → 2차 조회 + 만료 비교 +6ns. `bpf_get_current_cgroup_id()` 가
  `task→cgroups→dfl_cgrp→kn→id` 를 타야 하고, **영장이 있든 없든 거기까진 똑같이 간다.**
  → **"무영장 세션이 많으니 실서버는 더 싸다"는 논거를 쓰지 말 것.** 최악값(D)으로 잡는다.
  방향이 보수적이라 기존 추정치가 나빠지지는 않는다. 꼬리에서는 D 가 더 비싸다
  (p99.9 E 128-255 vs D 256-511) — 2차 조회 비용은 p50 이 아니라 tail 에만 나타난다.
- **앞문 설계는 유지된다.** 읽기 지배 워크로드(`w_find`, 쓰기 0.0%, 초당 27만 open)
  에서 C·E·D 가 전부 같다(6~12ns). cgroup 조회가 공짜인 게 아니라
  **거기까지 가는 호출이 없다.** `f_mode & FMODE_WRITE` 앞문의 직접 증거다.
- **태그 조회가 정확하다.** D 는 `tag_miss=0`, `tag_hit` 이 쓰기 건수와 일치
  (`w_untar`: 40,237). E 는 `tag_hit=0`, 전건 miss.
- **dev major 는 워크로드의 성질이지 훅의 성질이 아니다.** 여기서는 259(nvme)가
  98~99%, major 0 은 1% 남짓 — **S0 의 유휴 프로파일(major 0 우세)과 정반대다.**
  둘 다 참이고, 그래서 superblock 필터는 여전히 넣지 않는다 (§15).
- **`w_git` 은 3차에서도 측정 무효다.** 프로세스 기동 시간이 지배적이라 훅 비용을
  잴 그릇이 못 된다. 마이크로로만 읽는다.
- **기계가 실행 중 주파수를 오르내렸다.** `w_find` 패스별 평균이 0.53 / 0.85 두
  모드로 갈린다(모든 티어에서 동일). 비율 1.60 ≈ 터보 4.7GHz / 베이스 2.8GHz.
  앞으로의 실행은 `cpupower frequency-set -g performance` 로 고정한다.
  **단, 그것만으로는 부족하다(6차)** — 고정해도 두 모드가 남았다. 노트북 CPU 의
  터보 예산 · 발열 제한은 거버너와 별개다.

**읽기 감시(`read_watch_paths`, §15) — 4~6차 (2026-09-22~23, 커널 -139). 닫힘.**
D 위에 읽기 감시를 얹는 티어 R · I · I2 를 쟀다. 읽기 지배 `w_find` 에서
**R > I > I2 순위가 두 실행 모두 같다** → I2(inode 먼저 + 직접 load)로 넣는다.
크기는 기계 상태에 따라 흔들린다 — I2 는 D 대비 +0.57~1.78%, D 를 합친 최악
**≈ 0.9~2.0%**. 한 자릿수 % 는 넉넉히 통과한다. ~~1% 미만~~(5차 한 번으로 적었다가 6차에서 정정).
**이 하네스의 ns 는 같은 실행 안의 순위로만 읽는다** — 마이크로 단계가 셔플되지 않아
슬롯마다 기계 속도가 다르다(알려진 한계, `docs/experiments.md` S1 6차).
- **`BPF_CORE_READ` 는 포인터 한 단계마다 헬퍼를 부른다.** I 비용의 70%(58/82ns)가
  그것이었다. **제품 판정 함수는 BTF 포인터를 직접 따라간다.** 앞문 `f_mode` 도 같은
  방식으로 싸질 수 있으나 **미측정이다.**
- 4차의 "조회 순서는 무관"은 **철회** — 노이즈(±32ns)에 묻힌 판정이었다. 5 · 6차 모두
  R > I. 같은 I 가 4차 147 · 5차 82 · 6차 154ns — **실행을 섞지 말 것.**
- **B 를 빼면 검산이 빈다.** 4차는 B 없이 돌아 매크로 인공물이 "유의"로 남았고, 5차는
  같은 종류(D +27.5%)를 검산이 "77배, 훅이 낼 수 없는 값"으로 잡았다.

**방법론 — 이게 S1 이 남긴 가장 중요한 것이다.**
µs 이하 훅의 비용은 벽시계로 재는 게 아니다. **커널 안에서 1회 비용을 재고
호출수를 곱한다.** 매크로는 그 계산이 자릿수로 어긋나지 않는지 확인하는 용도로만
남는다. `report.py` 의 「검산: 마이크로 → 매크로」 절이 이걸 자동으로 대조하고,
훅이 낼 수 없는 매크로 값이 나오면 경고한다 — 사람이 매번 눈치채야 하는 상태로
두지 않는다.

## S3에서 실측된 것 (2026-09-08, 커널 6.8.0 · OpenSSH 9.6p1) — 통과

`bench/pamtiming` 3단계, **`/etc/pam.d/sshd` 에서 `ssh localhost` 11회**
(`out/20260908-230244`). 세션 14~24. **§11 T1 의 가정이 참이다.**

- **`present_t0` 11/11 · `match` 11/11 · `waited_us=0` 전건.**
  session 단계에 들어온 순간 `session-N.scope` 가 **이미 확정돼 있다.**
  폴링이 한 번도 안 돌았다 — **태깅 공백이 없다.**
- **설계가 안 바뀐다.** `pam_warrant.so` 는 `XDG_SESSION_ID` → 경로 조립 →
  `stat` 로 끝난다. **warrantd 의 cgroup 트리 순회도, logind D-Bus 구독도
  필요 없다.** 실패했으면 `pam/` 와 `agent/internal/pamsock` 이 뒤집혔을 자리다.
- **`/proc/self/cgroup` 도 같은 값을 준다** (`match=yes` 전건). 호출 시점에
  scope 이관까지 끝나 있다. 그래도 제품은 §11 T1 대로 `XDG_SESSION_ID` 경로를
  쓴다 — 두 값이 같은 건 확인된 사실이지 보장이 아니다.
- **(§11 T4) `close_session` 에서 scope 가 아직 살아 있다 (11/11).**
  `cgroup_warrant` 엔트리 정리를 `close_session` 에 걸 수 있다. 다만 `nohup`
  으로 살아남은 프로세스가 있으므로 정리 정책은 별도 판단이다.
- **★ `XDG_SESSION_ID` 는 재사용된다. cgroup id 는 아니다.**
  앞선 `test-detached` 실행에서 3회 모두 `session-4.scope` 인데 cgid 가
  **13299 · 13408 · 13517** 로 전부 달랐다. 같은 세션 번호가 서로 다른 cgroup 을
  가리켰다 — **영장을 세션 번호에 걸면 다음 세션이 남의 영장을 물려받는다.**
  §11 T1 이 cgroup id 를 키로 쓰는 설계의 직접 증거다. 재려던 게 아니라
  로그에 딸려 나온 수확이다.
- **여기까지 오는 데 두 번 헛돌았다.** `pam_systemd.so` 는 **호출자가 이미
  사용자 세션 안이면 세션 생성을 건너뛴다.** 데스크톱 터미널에서 돌린 1·2단계
  (`pamtester`·`su`)는 8건 전부 `xdg_session_id=-` 로 판정 불가였다.
  **`pam_systemd.so` 가 스택에 있는 것과 그게 실제로 세션을 만드는 것은 다르다.**
  `systemd-run --slice=system.slice` 로 세션 밖에서 부르면 만들어진다.
- **부수 확인:** 기존 세션 안에서 `su` 를 하면 새 세션이 안 생기고 cgroup 이
  그대로다. §04 가 원하는 동작이고, **S2 의 `su` → `cg_tag=1` 을 PAM 층에서
  독립적으로 본 것**이다.

## S2에서 실측된 것 (2026-09-03, 커널 6.8.0)

`bench/bypass` 17케이스 — **8 통과 · 9 skip · 0 실패.** §04 표가 이 커널에서 참이다.

- **표식이 `sudo`·`su`·`nohup`·`setsid`·`&` 를 전부 통과한다** (`cg_tag=1 task_tag=1`).
  uid가 65534로 바뀌어도 유지된다. 기획서 §04: *"떨어지면 그냥 또 하나의 셸 래퍼다."*
  안 떨어졌다. **제품의 성립 조건이 실물로 확인됐다.**
- **`systemd-run --scope` 가 `cg_tag=0 task_tag=1` 로 나온다.**
  cgroup은 갈아탔는데 fork 체인이 살아 표식이 남았다 — **2차 방어선의 존재 이유가
  실측으로 증명된 것**이고, 이게 S2에서 가장 값진 한 줄이다.
  1차만 있었으면 여기서 뚫렸다.
- **`systemd-run`(기본)·`docker exec` 는 `cg_tag=0 task_tag=0`.**
  문서가 인정한 위임 경로가 문서대로 끊긴다. 예상된 결과이고, 이것도 검증된 사실이다.
- **아직 진짜 세션이 아니다.** bats 자신의 cgroup을 태그했다. `session-N.scope` 와
  성질은 같지만, **S3(PAM 타이밍) 뒤에 진짜 세션으로 재확인해야 한다.**
  그때 `helpers.bash` 만 갈아끼우고 케이스는 손대지 않는다.
- 위임 경로의 진짜 방어선(실행 화이트리스트 · AF_UNIX 차단 · spool 차단)은
  셋 다 미구현이라 skip이다. **"끊긴다"는 검증했고 "막는다"는 아직이다** — 이 구분을
  흐리지 말 것.

## S4에서 실측된 것 (2026-11-15, Lima VM · 커널 6.8.0-147 · aarch64 · ext4) — 통과

`bench/inode`, `out/20261115-214107`. 조작 16개(랩 15 + `apt --reinstall jq`).

- **inode 가 바뀌는 조작 9개를 fanotify 가 전부 잡았다.** vim 저장 · `sed -i` · `mv` ·
  `install(1)` · unlink 후 재생성 · 심링크 교체 · logrotate `create` · `apt --reinstall` ·
  디렉터리 자체 교체. 제자리 덮어쓰기 · `cp` 덮어쓰기 · `chmod` · truncate · `copytruncate` 는 그대로다.
- **첫 실행은 「틀린 실패」였다.** 디렉터리 마크는 바로 아래 자식만 봐서 거의 전부 0건이었다.
  **fanotify 마크는 언제나 `FAN_MARK_FILESYSTEM`** — 제품에 넣을 때도 같다.
- **★ `(dev, ino)` 가 같아도 새 파일일 수 있다.** ext4 는 지운 번호를 바로 다음 파일에 준다.
  `install(1)` · unlink 후 재생성은 번호가 그대로고 generation 만 다르다.
  **같은 디렉터리의 다른 이름도 옛 번호를 받는다** — 지운 파일의 규칙이 새 파일에 걸린다.
  재`stat` Watcher 는 같은 자리 재사용을 원리적으로 못 보고, fanotify 는 이벤트를 준다.
  그래도 다시 컴파일하면 같은 키가 나온다 — **구분하려면 키에 `i_generation` 이 들어가야 한다.**
- **디렉터리 교체는 금지를 푼다.** fanotify 는 잡지만 다시 컴파일할 때까지 금지가 비어 있다.
- **`dpkg` 는 `X.dpkg-new` 를 써서 rename 한다** — 패키지 교체는 새 번호다.
- 큐 넘침(`FAN_Q_OVERFLOW`)은 안 쟀다. 제품에 넣으면 넘침 = 전체 재`stat` 이 필요하다.

## 아키텍처 — 세 평면 (§10)

판정 시점에 유저 공간으로 올라오는 왕복이 **하나도 없다**는 게 설계의 핵심이다.
중앙은 발급하고, 노드 유저 공간은 맵에 옮겨 적고, **커널은 그 맵만 보고 판정한다.**

```
중앙 (server/)                 노드 유저 공간 (agent/ pam/)        커널 (bpf/)
─────────────────              ──────────────────────────        ─────────────
발급 · 승인 · 신원                warrantd                          BPF 맵
Ed25519 서명                      · 정책 → (dev,ino) 컴파일           cgroup_warrant
      │                          · 절대시각 → boot 기준 변환          task_warrant
      │  gRPC push               · ringbuf 소비                      warrants
      └─────────────────────▶    · bbolt 로컬 캐시                    rule_{exec,write,net}
                                      │                                   ▲
      ◀─────────────────────         맵 쓰기 ──────────────────────────────┘
         감사 이벤트 스트림             ▲                                   │
                                       │ 유닉스 소켓                      판정
                                  pam_warrant.so                          │
                                  (세션 → cgroup id)              세션 프로세스
```

**계층 경계에서 무엇이 변환되는가** — 이게 세 계층을 같이 안 보면 안 보이는 부분이다.

| 경계 | 들어가는 것 | 나오는 것 | 변환 주체 |
|---|---|---|---|
| 중앙 → warrantd | 경로 문자열 · CIDR | `(dev, ino)` · LPM 엔트리 | warrantd `internal/policy` |
| 중앙 → warrantd | 절대시각 (Unix ns) | `expires_ns` (노드 boot 기준) | warrantd. **여기서만 한다** |
| PAM → warrantd | `XDG_SESSION_ID` | cgroup id | `pam_warrant.so` (S3 에서 방법 확정) |
| warrantd → 커널 | `Warrant` 메시지 | `struct warrant` 맵 값 | `internal/bpfmap` |

세 계층의 구조체가 전부 `proto/warrant.proto` 에서 나온다. 커널 구조체와 서버
엔티티가 어긋나면 디버깅이 지옥이 되므로 **필드는 예외 없이 거기부터 고친다.**

## 핵심 개념 (여기서 벗어나면 제품이 아니다)

- **영장은 cgroup에 붙는다.** systemd-logind가 만드는 `session-N.scope` 의 cgroup id에 걸어서 `sudo`·`su` 로 uid가 바뀌어도 표식이 유지된다. 2차 방어선으로 `sched_process_fork` 에서 부모 태그를 자식 task_storage에 복사한다. 이 두 겹이 성립하지 않으면 제품 전체가 성립하지 않는다 (§04).
- **만료가 세션 안에서 발효된다.** LSM 훅이 매 판정마다 `bpf_ktime_get_boot_ns()` 와 `expires_ns` 를 비교한다. 유저 공간 왕복도, 타이머도, 프로세스 순회도 없다. 취소는 `revoked` 1바이트 (§05, §12).
- **판정 시점에 유저 공간으로 올라가지 않는다.** 중앙 → warrantd → BPF 맵에서 흐름이 끝나고, 그 뒤로는 커널이 혼자 판정한다. 중앙이 끊겨도, warrantd가 죽어도 이미 발급된 영장의 집행은 계속된다 (§10, §17).
- **읽기는 통제하지 않는다.** `file_open` 오버헤드 때문에 쓰기·삭제·이름변경만 판정하고, 그 대가는 아웃바운드 전면 차단으로 메운다 (§15).
- **경로가 아니라 `(dev, ino)` 쌍으로 식별한다.** 허용 목록은 파일 inode로 충분하지만 **금지 목록은 반드시 디렉터리 inode** 로 걸어야 한다 — 파일 inode 금지는 `mv` 후 재생성으로 뚫린다 (§15).
- **감사 모드와 강제 모드가 판정 함수를 공유한다.** `static __always_inline` 판정 함수 하나를 `lsm/*` 과 `kprobe/security_*` 이 각각 호출한다. "감사에서는 안 걸렸는데 강제로 켜니 막히더라"가 구조적으로 생기지 않아야 한다 (§15).
- **fail 방향이 비대칭이다.** 강제 경로(커널)는 단단하게 실패하고, 발급 경로(PAM·중앙)는 느슨하게 실패한다. PAM이 warrantd에 못 붙으면 **로그인을 허용**하고 무영장 세션으로 기록한다(경보는 Grafana 폐기 뒤 없다). 여기서 fail-close를 택하면 장애 때 아무도 못 들어간다 (§17).

## 기술 스택 (버전 고정 — 임의로 올리지 말 것)

| 계층 | 언어 | 핵심 의존성 |
|---|---|---|
| BPF 프로그램 | C | libbpf · vmlinux.h · clang/LLVM 18+ · CO-RE |
| 노드 에이전트 `warrantd` | Go 1.25+ | cilium/ebpf v0.22 · go:embed(bpf2go 는 쓰지 않는다 — agent/bpf/README.md) · grpc-go v1.81 · protobuf-go v1.36.12 · bbolt · x/sys/unix |
| PAM 모듈 | C | libpam-dev |
| 중앙 서버 | Java 25 (LTS) | Spring Boot 4.1.1 · Security(OIDC) · Data JPA · Flyway · `spring-boot-starter-grpc-server` |
| DB | — | PostgreSQL 18 (감사 이벤트는 선언적 파티셔닝) |
| 대시보드 | TypeScript | React 19 · Vite (별도 저장소) |

중앙 서버는 Spring Web MVC + 가상 스레드(WebFlux 불필요) · Testcontainers + JUnit 5 · Ed25519는 JDK 내장 · Lombok(Boot BOM 관리, 1.18.46 — Java 25 지원 버전이어야 한다).

**`server/` 빌드는 2026-09-01 에 실증됐다.** 52클래스가 Java 25(class major 69)로
컴파일되고 `bootJar` 가 나온다. 고정한 버전이 실제 산출물과 일치한다 —
protobuf-java 4.35.1 · grpc 1.83.1 · spring-webmvc 7.0.9 · flyway 12.4.0 ·
spring-security-oauth2 7.1.1 · hibernate 7.4.5. **Boot 버전을 올릴 때 이 목록을
다시 확인할 것** (`build.gradle` 의 `ext` 두 줄이 BOM 과 어긋나면 조용히 깨진다).

`settings.gradle` 의 **foojay toolchain 리졸버를 지우지 말 것.** 없으면 JDK 25 가
설치되지 않은 기계에서 `No matching toolchains found` 로 빌드가 시작조차 못 한다.
맥북(편집)과 서브 PC(빌드)의 JDK 를 손으로 맞추지 않기 위한 장치다.

Gradle 9 는 발견된 테스트가 0개면 빌드를 실패시킨다. 테스트가 없던 동안 `failOnNoDiscoveredTests = false`
로 꺼 뒀다가 2026-10-24 에 지웠다 — 그래서 `--tests` 필터를 잘못 주면 「0개 실행인데 초록」이 아니라
`No tests found` 로 실패한다. 되살리지 말 것.
`WarrantServerApplicationTests` 주석에 적힌 케이스 8개 중 채워진 건 「감사 이벤트 재전송이
멱등하다」 하나뿐이고(`AuditIngestServiceTest` · `AuditIngestGrpcServiceTest`), 나머지 7개는
발급 · 승인 쪽이라 아직이다. 가짜 통과 테스트로 초록을 만들지 말 것.

**Spring Boot 4는 스타터 이름이 Boot 3과 다르다.** `spring-boot-starter-web` → `-webmvc`, oauth2 스타터 → `spring-boot-starter-security-oauth2-*`, Flyway는 전용 스타터, gRPC는 Boot가 spring-grpc를 흡수해 `spring-boot-starter-grpc-server`가 됐다 (`org.springframework.grpc` 스타터는 1.0.3에서 멈췄으니 그 BOM을 import하지 말 것). Boot 3 예제를 그대로 옮기면 "Could not find ..."로 실패한다.

언어가 넷인 것은 제약이다: BPF는 C만 되고, PAM은 sshd 주소 공간에 dlopen되므로 Go 런타임을 넣을 수 없고, 중앙은 Java로 정해져 있다. Rust(aya)가 아니라 Go인 이유는 성능이 아니라 **막혔을 때 검색으로 풀리는가**다.

## 개발 환경

**물리 서브 PC 한 대**에서 개발한다. Vagrant VM이 아니다 — BPF LSM은 부팅 파라미터와 커널 BTF에 묶여 있어서, VM 층을 끼우면 "안 되는 게 커널 문제인지 가상화 문제인지"를 매번 의심하게 된다.

| | |
|---|---|
| 서브 PC | Ubuntu 24.04.4 LTS · 커널 6.8.0 — 기획서 §02의 개발 기준과 일치 |
| 편집 | macOS (이 리포) |
| 빌드·실행·측정 | 서브 PC |
| 동기화 | GitHub `session-warrant/session-warrant` · 브랜치 `main` |

검증 대상: 커널 7.0(Ubuntu 26.04) · Rocky 9 호환. 3노드 구성은 중앙 서버가 붙는 시점에 꺼낸다.

명령은 아래 「명령」 절에 모아 뒀다.

`cat /sys/kernel/security/lsm` 출력에 `bpf` 가 없으면 강제 모드는 한 줄도 못 짠다. `enable-bpf-lsm.sh` 는 **지금 떠 있는 목록을 읽어 거기에 `,bpf` 만 덧붙인다** — `lsm=bpf` 만 단독으로 넣으면 AppArmor가 빠지면서 부팅이 깨질 수 있다.

## 명령

계층마다 도구가 다르다. **BPF·bench 는 서브 PC(Linux, root)에서만 돈다.**
`server/` 는 맥북에서도 된다.

### 환경 확인 — 막히면 여기부터

```sh
./deploy/bootstrap.sh              # 커널·BTF·lsm=bpf·툴체인. 표로 찍는다
./deploy/bootstrap.sh --install    # 부족한 것 설치 (22.04/24.04 양쪽)
sudo ./deploy/enable-bpf-lsm.sh    # lsm= 에 bpf 추가. 재부팅 필요
```

`make check` 가 `bpf/` 와 `bench/*` 전부에 있다. **BPF 쪽이 안 되면 그 디렉터리의
`make check` 를 먼저 돌린다** — 없는 도구와 설치 명령을 같이 찍어준다.

### BPF

```sh
make -C bpf                 # smoke.bpf.o + 로더. vmlinux.h 는 여기서 생성(gitignore)
sudo ./bpf/smoke            # S0 스모크
make -C bpf check           # BTF · lsm · clang · bpftool
```

### 벤치 — 훅을 붙일 때마다 돌린다

```sh
# S1 오버헤드 (8티어 × 워크로드 4종. R·I·I2 는 읽기 감시)
cd bench/overhead && make && ./fixture.sh
sudo ./run.sh                                  # 기본 5회 × 4패스
sudo ./run.sh --passes 6 --runs 10             # 정식
sudo ./run.sh --workloads w_untar,w_find       # 일부만
sudo ./run.sh --tiers a,b,d,r,i,i2             # 읽기 감시 티어만. B 는 검산 기준이라 빼지 말 것
python3 report.py out/<타임스탬프>              # 재집계

# S2 §04 우회 표 (bats)
cd bench/bypass && make && sudo make test      # 17케이스 → out/<ts>.txt
sudo bats -f '§04-3' tag_propagation.bats      # ← 케이스 하나만
sudo bats tag_propagation.bats                 # 한 파일만

# S3 PAM 타이밍 — 3단계 사다리를 건너뛰지 말 것
cd bench/pamtiming && make && sudo make install
sudo make test                                 # 1단계. 위험 0
sudo make test-detached                        # 1.5단계. 여기서 판정이 나온다
sudo I_HAVE_CONSOLE=1 make enable-sshd         # 3단계. 콘솔 확보 후에만
sudo make collect && sudo make disable         # 결과 수집 + 원복

# S4 inode 안정성
cd bench/inode && make && sudo make test
sudo make test-apt                             # 실제 패키지 재설치 포함

# 서버 부하 (k6). 맥에서 돈다 — sudo 불필요. 서버 · compose 가 떠 있어야 한다
cd bench/serverload && make check
make certs NODES=8                             # mtls 프로필일 때만. 노드마다 인증서 CN 이 달라야 한다
k6 run -e NODES=4 ingest.js                    # 부하는 k6 가 직접 돌린다 (환경 변수는 파일 머리)
k6 run -e BASIC=<계정>:<암호> read.js            # 읽기
./run.sh --scale 1,2,4,8                       # 숫자를 남길 때. DB 행수로 검산하고 out/ 에 적는다
./run.sh --both --nodes 4 --token "$T"         # 읽기까지 겹쳐서
make clean-rows CONFIRM=1                      # 가짜 노드(k6-node-*) 행 정리
```

측정 결과는 각 `out/` 에 들어가고 **커밋하지 않는다**(2026-11-24, `.gitignore` 의 `bench/*/out/`).
원본은 잰 기계의 `out/` 에 남긴다. **판정에 쓴 숫자는 PR 본문에 요약한다** — 기계 · 커널 · 서버 실행 방식
(`bootRun` 은 C1 만이다 — `java -jar` 로 잰다) · 반복 횟수 · 전후 수치 · `out/` 디렉터리 이름. 서브 PC 의
원본을 맥북에서 봐야 하면 `scp -r <서브PC>:~/SessionWarrant/bench/<하네스>/out/<타임스탬프> .` 로 가져온다.
문서에 남은 `out/<타임스탬프>` 경로는 그 실행을 한 기계의 로컬 디렉터리를 가리킨다.

### 서버

```sh
cd server
docker compose -f compose.yaml up -d --wait   # 로컬 PostgreSQL 18(호스트 5433)
docker compose -f compose.yaml --profile server up -d --build --wait    # 서버 컨테이너 8080 · 9090 (클라우드 · 시연). bootRun 과 동시에 못 띄운다
docker compose -f compose.yaml --profile t3micro up -d --build --wait   # 2 vCPU · 1 GiB 로 묶어 8081 · 9091 에. 부하 측정용
./gradlew bootRun                  # :8080 (health 만 공개) · Flyway 적용. OIDC · 노드 mTLS 는 SPRING_PROFILES_ACTIVE=oidc,mtls
./gradlew build                    # 컴파일 + 테스트 + bootJar
./gradlew generateProto            # proto/*.proto → Java (protobuf + grpc)
./gradlew test --tests '*AuditIngestGrpcServiceTest'    # ← 테스트 클래스 하나만
```

**`bootRun` 하면 :8080 과 gRPC :9090 이 같이 열린다**(2026-10-24 확인). 9090 에 붙는 우리
서비스는 감사 스트림(`AuditIngestService`) 하나뿐이고, `grpc.health.v1.Health` · `grpc.reflection.v1.ServerReflection`
은 Spring gRPC 가 자동으로 붙인다. 영장 push 쪽 `WarrantPushGrpcService` 는 아직 빈이 아니다(`@Service` 주석).
테스트는 Testcontainers 라 **Docker 가 떠 있어야 한다** — 꺼져 있으면 `initializationError` 로 실패한다.

- **V1 은 한 번 적용되면 고치지 않는다.** 스키마 변경은 V2 부터. 로컬에서 V1 을 고쳤다면
  `docker compose -f compose.yaml down -v` 로 볼륨째 지운다.
- `compose.yaml` 의 `name: session-warrant` 를 지우지 말 것 — 폴더 이름 `server` 가 프로젝트
  이름이 되어 다른 리포의 `server/` compose 를 멈추거나 교체한다(2026-10-20 실제로 일어났다).
- gRPC 설정 키는 `spring.grpc.server.*` 다. Boot 3 시절 `grpc.server.port` 는 조용히 무시된다.

`proto/` 를 고치면 `server/build.gradle` 의 `srcDir '../proto'` 를 통해 자동으로
다시 생성된다 — **`.proto` 수정 뒤 `./gradlew generateProto compileJava` 로
세 언어 중 최소한 Java 쪽은 깨지지 않았는지 확인한다.** Go 는 `make -C agent proto`
로 다시 뽑아 `agent/internal/pb` 를 커밋한다 — protoc 36.2 · 플러그인은 `agent/go.mod` 의 `tool`
이 고정한다. C 생성물은 없다.

### warrantd → 서버 (끝에서 끝까지)

맥에서 서버(`bootRun`)를 띄우고, Lima VM `sw` 의 warrantd 를 붙인다. VM 에서 맥은 `host.lima.internal` 이다.
노드에 설치해서 시험한다(`deploy/README.md`). warrantd 가 BPF 를 직접 올리고, 부팅 때도 뜬다.

```sh
# VM 안
make -C bpf warrant.bpf.o && (cd agent && go build -o ../.cache/bin/warrantd ./cmd/warrantd)
sudo deploy/systemd/install.sh -upstream host.lima.internal:9090 -tls-cert … -tls-key … -tls-ca … -trust-key … --pam   # deploy/README.md
ssh -F ~/.lima/sw/ssh.config -o ControlPath=none -o ControlMaster=no lima-sw true   # 맥에서 새 로그인 → unwarranted_session 행
sudo deploy/systemd/install.sh --confirm-pam                      # 로그인이 되면. 안 하면 10분 뒤 PAM 줄이 빠진다
sudo deploy/systemd/install.sh --check                            # 상태 표
sudo journalctl -u warrantd -o cat                                # 훅 · binder · upstream 로그
sudo deploy/systemd/install.sh --uninstall                        # 정리. 훅은 재부팅해야 떨어진다
```

- **keepalive 는 한 쌍이다.** warrantd 는 30초마다 핑한다(`upstream.keepaliveParams`). 서버
  `spring.grpc.server.keepalive.permit.time`(20s)이 그보다 길면 서버가 `too_many_pings` 로 끊는다. 기본값은 5m 이다.
- 서버를 SIGTERM 으로 내리면 Spring graceful shutdown 이 기존 스트림을 30초 살려 둔다 — 그 사이에도 저장 · ack 된다.
  끊김 · 재전송을 시험하려면 `kill -9` 로 죽인다.
- VM 안에서 `pkill -f warrantd` 를 `limactl shell ... bash -lc` 로 부르지 말 것 — 그 셸 자신의 명령줄과도 맞아서 셸이 죽는다(종료 코드 255).
  systemd 유닛으로 띄우고 `systemctl stop` 한다.

## 리포지토리 구조 (모노레포)

```
proto/    protobuf 스키마 — 팀 간 계약. 스파이크 뒤에 확정한다
bpf/      C · BPF 프로그램 (vmlinux.h는 gitignore, 커밋하지 않는다)
agent/    Go · warrantd
          cmd/warrantd/ · internal/{loader,bpfmap,pamsock,policy,ringbuf,upstream,store}/ · bpf/(임베드되는 warrant.bpf.o, 커밋한다 — bpf2go 아님: agent/bpf/README.md)
pam/      C · pam_warrant.so (200줄 이내로 유지)
server/   Java · Spring Boot  ← 골격 있음
deploy/   bootstrap.sh · enable-bpf-lsm.sh · systemd/ · ansible/
bench/    bypass/(§04 우회) · overhead/(훅별 실측) · pamtiming/(PAM 타이밍) · inode/(inode 안정성)
```

## 3인 분담 (2026-09-09 확정 → 2026-09-23 재배치)

기술 스택 문서 §10 의 A·B·C 틀을 따르되, **프론트(`session-warrant-web` 저장소)는 범위에서 뺀다.**
화면은 Grafana 가 PostgreSQL 을 직접 읽는 걸로 대체하고, React 화면 4개는 목 데이터
상태로 동결한다. C 가 화면 대신 warrantd 의 유저 공간 절반을 가져간다.

| | 이름 | 담당 | 소유 디렉터리 |
|---|---|---|---|
| **A** | 김강민 | 커널 | `bpf/` · `agent/internal/{loader,bpfmap,ringbuf,policy}` |
| **B** | 장지은 | 서버·계약 | `proto/` · `server/` · `agent/internal/{upstream,store}` |
| **C** | 김종혁 | 노드 통합·검증·운영 | `pam/` · `agent/internal/pamsock` · `agent/cmd/warrantd` · `bench/` · `deploy/` |

**경계는 언어가 아니라 계약이다.** 사람 경계가 계약 경계와 겹치도록 잘랐다.

- **A ↔ B 의 경계는 BPF 맵 레이아웃 하나다.** gRPC 가 아니다. `bpfmap` 패키지는 A 소유이고,
  B 의 `upstream` 은 그 패키지의 함수만 부른다. 맵 값 구조체는 `proto/warrant.proto` 에서 나온다.
- **PAM 과 `pamsock` 은 유닉스 소켓 한 쌍이고 양 끝을 C 가 쓴다.** 와이어 포맷을 문서로
  합의할 필요가 없다. 검증 하네스 `bench/pamtiming` 도 같은 사람 것이다.
- **gRPC 양 끝(서버 · warrantd 클라이언트)을 B 가 쓴다.** B 가 Go 를 못 하면
  `upstream`·`store` 는 C 로 넘기고, 그때는 proto 확정이 더 급해진다.
- **벤치는 커널 담당이 짜지 않는다.** 자기 코드를 자기가 재면 유리한 조건만 재게 된다.

**기계.** BPF 는 서브 PC 한 대에서만 돈다. A 가 기계를 소유한다. C 는 PAM 작업과 `bench/`
실행에 물리 콘솔이 필요하므로 시간대를 나누거나 두 번째 박스를 둔다. B 는 기계가 필요 없다.

**인수인계.** 스파이크 S0~S3 와 proto 는 김종혁이 혼자 진행했고, 2026-09-23 재배치로
김종혁이 C 를 맡는다. `bench/` 가 C 소유라 **측정 경험은 담당과 함께 남는다** —
넘길 것은 두 가지다: proto 확정 내용과 `server/` 맥락을 **B(장지은)** 에게,
커널 실측 맥락(`docs/experiments.md` · S1 방법론)을 **A(김강민)** 에게.

**통합 마일스톤은 하나다.** 훅 하나(`sched_process_fork` 또는 `bprm_check_security`)
→ warrantd → 서버 → Grafana 패널까지 **"무영장 세션 한 건이 뜬다"를 4주 차에** 만든다.
그 뒤로는 A 가 훅을 하나씩 늘릴 때마다 C 가 bench 로, B 가 서버 테스트로 검증만 한다.
강제 모드는 누구 담당에도 넣지 않는다.

## 작업 규칙

- **답변은 항상 한국어로 한다.** 영어로 답한 것을 알아채거나 지적받으면 그 답을 한국어로 다시 쓴다. 코드 · 명령 · 식별자 · 오류 메시지 원문 · 코드 주석(영어 한두 줄 규칙)은 그대로 둔다 — 설명하는 문장만 한국어다.
- **BPF 타입 이름에는 예외 없이 접두사를 붙인다** (`warrant_*`). `vmlinux.h` 는 커널의 전체 타입을 통째로 들여오므로 `struct sample` · `event` · `task` · `config` 는 전부 이미 존재한다. 증상은 `error: redefinition of ...` 한 줄 뒤에 따라오는 "no member named" 무더기다 — 첫 줄만 보면 된다.
- **스파이크 전 구간은 감사 모드다.** LSM 훅은 `return 0` 만 한다. 자기보호 6종을 붙이기 전에 `-EPERM` 을 켜면 verifier를 통과한 버그 하나로 자기 박스에서 잠긴다.
- **`proto/warrant.proto` 가 단일 진실 원본이다.** `struct warrant` 의 필드, 서버 엔티티, BPF 맵 값이 모두 같은 `.proto` 에서 나와야 한다. 커널 구조체와 서버 엔티티가 어긋나면 디버깅이 지옥이 된다. 단, **확정은 스파이크 뒤에** — 커널이 뭘 필요로 하는지 모르는 상태에서 확정하면 세 계층이 다 그 위에 붙은 뒤에 고치게 된다.
- **훅은 한 번에 하나씩 붙인다.** 순서: `sched_process_fork` → `bprm_check_security` → `socket_connect` → `file_open` → `inode_{create,unlink,rename,link,symlink}`(5개 한 세트) → 자기보호 6종 → `socket_sendmsg` → `kprobe/security_*` 미러. 훅 하나마다 verifier 통과와 오버헤드를 같이 확인한다.
- **자기 보호 6종은 정책이 아니라 제품이 강제 삽입하는 기본 규칙이다** (`lsm/bpf`, `task_kill`, `sb_umount`, `ptrace_access_check`, `kernel_module_request`, warrantd 자기 파일 쓰기 금지). 영장 작성자가 실수로 열 수 없어야 하고, 하나라도 빠지면 나머지가 무의미하다 (§16).
- **BPF 프로그램과 맵은 bpffs에 pin한다.** warrantd 재시작 중에도 태깅 공백이 생기면 안 된다. systemd 유닛에 `Before=sshd.service` 는 필수다 — 없으면 부팅 직후 세션이 태그 없이 시작된다.
- **PAM 스택에서 `pam_warrant.so` 는 `pam_systemd.so` 뒤에 온다.** 그 전에는 `session-N.scope` 가 아직 없다 — **이건 아직 가정이고 S3 이 그걸 잰다.** `/etc/pam.d/sshd` 를 건드리는 작업은 **물리 콘솔 접근이 가능한 상태에서만** 하고, `bench/pamtiming` 의 3단계(pamtester → su → sshd)를 건너뛰지 않는다.
- **서명은 protobuf 직렬화 바이트에 한다.** JSON 서명은 키 순서·공백 정규화 문제를 만든다. Ed25519는 JDK 내장을 쓴다(BouncyCastle 불필요).
- **`bench/` 는 초기 구조에 넣는다.** §04의 우회 경로 표가 그대로 bats 테스트 케이스다. §18이 인정한 4가지 구멍(만료 전 열어둔 fd, connect 없는 UDP, 데몬 위임, `kubectl exec`)도 **skip 사유를 명시해 실패 테스트로 커밋**한다 — "알고 있으나 막지 못한다"와 "모른다"는 다르게 취급된다.
- **감사 기록은 절제한다.** 차단은 전건 기록, 허용은 `exec`·`connect` 처럼 빈도 낮은 것만. 쓰기 허용까지 다 남기면 ringbuf가 넘친다. 유실 구간은 반드시 명시적으로 기록해 "빈 구간"을 숨기지 않는다 (§13, §14).
- **정책 컴파일러는 실행 허용 목록과 쓰기 허용 목록의 조합을 경고해야 한다.** 예: `systemctl` 실행 허용 + `/etc/systemd/system` 쓰기 허용 = 임의 코드 실행 경로 (§04).
- **`.gitignore` 의 전역 무력화 블록을 지우지 말 것.** 사용자 전역 `~/.gitignore_global` 이 `docs` 와 `*.md` 를 제외한다. 이 리포에서는 그 둘이 1급 산출물이라 리포 `.gitignore` 에서 되살려놨다.

## 표현 주의

- ✗ "모든 명령을 기록합니다" — `cd` 한 번이면 반증된다(셸 빌트인은 exec이 없다).
- ✓ "실행된 모든 프로세스를 사람에게 귀속시켜 기록합니다."
- argv는 1급 증거가 아니다(`exec -a` 로 위조 가능 + BPF 스택 제약으로 잘림). 신뢰 근거는 커널이 실제로 연 바이너리의 inode다 (§14).
- 이 제품은 "root를 없애는 제품"이 아니라 "root가 하는 일에 사유와 기한을 붙이는 제품"이다. 커널 익스플로잇·부팅 경로 장악 앞에서는 무의미하다 (§06).

## 다음 단계 — 스파이크가 먼저다

기획서 §09가 선행 검증 셋을 지목했다: PAM에서 session scope가 확정되는 타이밍 · **`file_open` 훅의 실측 오버헤드** · inode 갱신 추적의 안정성. **이 중 둘째가 가장 위험하므로 PoC는 여기서 시작한다.**

스파이크는 던져버리는 코드다. 남기는 건 `bench/` 의 측정 하네스와 bats 케이스뿐이다.

| | 스파이크 | 판정 기준 | 실패하면 |
|---|---|---|---|
| **S0** ✅ | 환경 — `bootstrap.sh` · `enable-bpf-lsm.sh` · `bpf/smoke` | attach·동작 확인 | — |
| **S1** ✅ | **`file_open` 오버헤드** — 5티어 비교, p99까지 | 한 자릿수 % | — (통과, **1% 미만**) |
| S2 ✅ | 태그 두 겹 — cgroup + fork 전파, §04 표 = bats | 앞 3줄(6건) 초록, 뒤 4줄 '끊김'이 확인됨 | — (통과) |
| S3 ✅ | PAM 타이밍 — `bench/pamtiming` (sshd 11/11) | `present_t0` 전건 yes | — (통과, 태깅 공백 없음) |
| S4 ✅ | inode 안정성 — `bench/inode` (9/9 검출) | inode 가 바뀌는 조작을 fanotify 가 **전부** 잡는다 | — (통과, 번호 재사용은 남음) |

### S1은 3단이 아니라 4단이다

S0에서 쓰기 비중이 4.7%로 나왔으므로, **쓰기 게이트가 독립된 측정 층**이 된다. 3단으로 재면 "훅이 비싼가 판정이 비싼가"가 뭉개진다.

| | 훅 내용 | 재는 것 |
|---|---|---|
| A | 훅 없음 | 기준선 |
| B | `return 0` 만 | LSM 훅 부착 자체의 비용 |
| C | `+ f_mode & FMODE_WRITE` 앞문 | 95%가 여기서 끝난다 |
| D | `+ cgroup 조회 · 맵 2회 · 시간 비교` | 나머지 5%가 내는 비용 |

워크로드는 **부하 구간**이어야 한다 — `apt install --reinstall` · 커널 헤더 빌드 · 대형 리포 `git status` · `find /usr -type f \| xargs -P8 head -c1`. **평균이 아니라 p99를 본다.** 평균 2%인데 p99가 30%면 못 쓴다. dev major 분포도 같이 찍어 "왜 안 걸렀나"를 나중에 설명할 수 있게 남긴다.

### 스파이크 다음 — §09 MVP

감사 모드 2개월 → 영장 없는 접속 탐지 +1개월 → 강제 +2개월. 승인 흐름(콘솔 자체 신청 → 승인 → 발급)은 병행하며, **이 흐름이 없으면 아무도 안 쓴다.** Slack 연동은 하지 않는다 (2026-10-16 결정).

감사 모드에서 멈춰도 제품이 미완성이 아니라는 게 이 계획의 성질이다. 제품 검증과 영업 자료가 같은 데이터에서 나온다.
