# warrant-server

Session Warrant 의 컨트롤 플레인. 영장 발급 · 승인 · 서명 · push · 취소 · 감사 조회를 담당한다.

**현재 상태:** 감사 수집 경로와 **영장 신청 → 다른 사람의 승인 → 서명 · push → 회수** 가 돈다(계보 포함).
**연장**(2026-11-24)도 돈다 — 콘솔 요청 · warrantd 의 gRPC 요청이 같은 승인 큐로 가고, 승인되면 만료만 미룬 새 revision 이 push 된다.
승인자 자격(팀 · 상급자)은 아직 없다 — 지금은 APPROVER 역할 + 자기 승인 금지뿐이다.
정책 lint 는 돈다 — ERROR 는 정책 등록(`POST /api/policies`)과 영장 신청에서 400, WARN 은 정책 응답의 `warnings` 와 승인 큐의 `policyWarnings` 로 승인자에게 보인다. 규칙 목록은 `policy/PolicyLinter` 주석.
설계 원본은 `docs/session-warrant-plan.html`(§ 번호) 과 `docs/session-warrant-tech-stack.html` 이다.

## 이 서버가 지는 책임과 지지 않는 책임

| 하는 일 | 하지 않는 일 |
|---|---|
| 영장 발급 · 승인 워크플로 · 서명(Ed25519) | 집행 판정 — 커널이 한다. 판정 시점에 여기로 올라오는 왕복은 없다 |
| 만료 시각 · 취소 플래그를 노드에 push | 만료 감시 타이머 — 훅이 매 판정마다 시각을 직접 비교한다 |
| 정책을 표현 형태로 보관 · lint | 경로 → inode 컴파일 — warrantd가 노드에서 한다 |
| 감사 이벤트 수집 · 조회 · 리포트 | 세션 녹화 · 터미널 입력 수집 |

중앙이 끊겨도 이미 발급된 영장의 만료와 강제는 노드에서 정확히 계속된다(§17).
**이 서버는 느슨하게 실패해야 한다.** 여기가 죽었다고 로그인이 막히면 안 된다.

## 패키지 배치

도메인별로 나눈다. 파일이 열 개를 넘는 도메인(`warrant` · `audit`)은 그 안에서 **역할별로** 한 겹 더 나눈다 —
`store/` 는 저장(엔티티 · 리포지터리 · 질의 클래스 · 변환기 · 열거형), `api/` 는 바깥 입구(REST · gRPC · 뷰/커맨드),
도메인 루트에는 서비스와 매퍼가 남는다. 나머지 도메인은 파일이 적어 한 겹으로 둔다.

```
io.seswar.warrant
├── warrant/      영장 — 발급 · 회수 · 연장, 서명 굳히기(WarrantSealer), proto 변환
│   ├── store/    엔티티 · 계보 · 상태 · 모드 · 만료 동작, 리포지터리
│   ├── api/      REST 컨트롤러 · 뷰 · 신청 커맨드
│   └── push/     영장 전달 — 노드 구독 gRPC(서버 스트리밍), 열린 스트림 보관(NodeStreamRegistry), push
├── identity/     로그인 · 신원 — 주체(사람 + SSH 키 지문), REST, SecurityConfig(OIDC · dev 프로필)
├── approval/     승인 — 신청 · 승인 큐 (골격)
├── policy/       정책 — 정책 · 실행/쓰기/네트워크 규칙 · lint, REST
├── node/         노드 — 등록 · 하트비트 (NodeRegistry), REST
├── audit/        감사 — 멱등 저장(AuditIngestService) · proto 변환 · 무영장 탐지 · 새 기록 알림(AuditStream)
│   ├── store/    감사 이벤트 · 영장 세션 · 무영장 세션 · 유실 구간, 리포지터리, 구간 집계 · 접속 현황 질의
│   └── api/      조회 REST · 수집 gRPC(클라이언트 스트리밍)
├── signing/      서명 키 — Ed25519 키 관리 · 서명기, 공개키 REST. protobuf 바이트에 서명한다
├── common/       REST 오류 응답
└── config/       시계 · gRPC · 가상 스레드
```

방향: `warrant` → `identity` · `policy` · `signing`, `audit` → `warrant`(모드 enum) · `node`. `warrant` 와 `warrant.push` 는 서로 부른다(REST 가 커밋 뒤 push). 그 밖의 반대 방향 참조를 만들지 말 것 —
예전에 `Warrant` 가 `audit` 의 모드 변환기를 빌려 쓰던 것을 `WarrantMode.Converter` 로 옮겼다.
JPQL 의 `select new …` 는 클래스 전체 이름이 문자열에 들어간다 — 패키지를 옮기면 컴파일러가 못 잡고 기동 때 깨진다.
**2026-11-17 에 실제로 밟았다**: `SeqKey` 를 `audit.store` 로 옮겼는데 세 리포지터리의 JPQL 문자열이 옛 이름을 가리켜,
컴파일은 통과하고 테스트가 기동에서 무더기로 깨졌다. 패키지를 옮긴 뒤에는 **문자열 안의 클래스 이름**을 따로 찾는다 —
`grep -rn 'io\.seswar\.warrant\.[a-z]*\.[A-Z]' --include='*.java'`.

## 신청 · 승인 — 콘솔 자체 경로

영장 신청과 승인은 **콘솔(웹)에서 한다.** 외부 메신저 연동은 두지 않는다 (2026-10-16 결정).
신청 · 승인 · 반려 · 연장이 동작한다(아래 「영장 발급」 · 「연장」).

| 메서드 · 경로 | 누가 | 하는 일 |
|---|---|---|
| `POST /api/warrants` | REQUESTER | 발급 신청. lint ERROR 면 큐에 올리지도 않는다 |
| `POST /api/warrants/{id}/extensions` | 영장 주체 | 연장 요청. warrantd 의 T-5분 자동 요청(gRPC `RequestExtension`)과 같은 큐로 간다 |
| `GET /api/approvals?kind=` | APPROVER | 승인 큐 — 발급 대기 + 열린 연장 요청. `kind=ISSUE` · `EXTENSION` 으로 거른다(없으면 둘 다). 연장 칸은 `extension.requestLineageId` 를 싣는다 |
| `POST /api/approvals/{warrantId}/approve` | APPROVER | 발급 대기면 발급 · 서명 · push, 연장 요청이면 새 revision push |
| `POST /api/approvals/{warrantId}/reject` | APPROVER | 반려. 사유 필수 |

- **자기 승인 금지는 서버가 집행한다.** 승인자는 본문이 아니라 OIDC 로그인 주체에서 온다.
  요청자 == 승인자면 `ApprovalService` 가 거부하고, 연장 요청은 영장 주체 본인이 승인할 수 없다.
  콘솔의 비활성 버튼은 표시일 뿐이다.
- **승인자 자격 = 정책별 승인 그룹**(V7, `approval/ApproverEligibility`). 정책에 `approverGroup`(Keycloak 그룹 이름)을 적으면
  그 정책의 영장은 **발급 · 연장, 승인 · 반려 모두** 그 그룹에 든 승인자만 결정한다 — 아니면 403. 비워 두면 예전처럼
  승인 역할이 있는 다른 사람 누구나. 그룹은 로그인(토큰의 `groups` claim)에서 오고 본문에서 받지 않는다.
  큐에서는 그룹 밖 승인자에게도 보이되 `approvable: false`, 칸마다 `approverGroup` 을 싣는다.
  조직도(팀 · 상급자)가 아니라 「이 접근을 판단할 줄 아는 사람」으로 고른다 — 상급자 규칙은 두지 않았다.
  정책 행은 불변이라 신청 뒤에 그룹이 바뀌지 않는다. 앞의 `/` 와 공백은 떼고 저장한다.
- **승인은 멱등이다.** 연장은 본문의 `requestLineageId` 가 지금 열린 요청과 다르면 409(없으면 확인하지 않는다) —
  이중 클릭이나 두 승인자의 동시 클릭이 두 번 연장하지 않는다. 영장 행을 잠그고 결정한다. 발급은 상태가 이미 ISSUED 라 409.
- **연장 요청은 계보 한 줄(`EXTENSION_REQUESTED`)이다.** 별도 테이블을 두지 않는다 — 영장당
  열린 요청은 하나뿐이고, 상태가 계보에서 파생된다는 원칙과 맞는다. 발급 반려는 `REJECTED`.
- **CSRF 보호를 끄지 않는다.** 콘솔은 세션 쿠키로 붙으므로, 끄면 승인자가 연 다른 탭이 승인을 대신 보낼 수 있다.
- **서버는 알림을 보내지 않는다.** "승인 대기 N분 초과" · 유예 진입 · break-glass · 자기보호 훅 히트 경보는 아직 없다.
  Grafana 경보 규칙이 맡던 자리였는데 Grafana 를 걷어냈다(2026-12-08). 다시 넣는다면 서버가 웹훅을 보낸다.
- **대가:** 승인자에게 푸시가 가지 않으므로 승인 지연이 늘 수 있다. 짧은 기본 기간(§03)이 굴러가려면
  연장이 싸야 한다 — 그래서 read-only 영장의 정책 자동 승인(`warrant.extension.auto-approve`)을 유지한다.

## 영장 발급 — 신청 · 승인

**신청자와 승인자는 다른 사람이어야 한다.** 둘 다 로그인에서 정해진다 — 요청 본문의 이름은 믿지 않는다.

```
POST /api/warrants (신청자 로그인)          WarrantIssuanceService.request — REQUESTED 로 저장, 계보 REQUESTED(신청자 · 기간)
                                            서명도 push 도 없다. 노드 활성 집합에도 안 들어간다
POST /api/approvals/{id}/approve (다른 사람)  ApprovalService.approve — 본인이면 403, REQUESTED 가 아니면 409
                                            기간은 지금부터 → WarrantSealer(proto · 목록 정렬 · Ed25519) → 계보 ISSUED(승인자)
                                            (커밋 뒤) WarrantPushService.push → 대상 호스트의 열린 스트림
POST /api/approvals/{id}/reject {reason}    REJECTED, 계보 REJECTED(승인자 · 사유). 사유 없으면 400
DELETE /api/warrants/{id}                   ISSUED 만. revoked=true · revision+1 → 다시 서명 → push, 계보 REVOKED(회수한 사람)

warrantd Subscribe → WarrantPushGrpcService 스트림 등록 → 그 호스트의 ISSUED 영장 전부 → ResyncComplete
warrantd Heartbeat → 노드 lastSeenAt 갱신 → 그 호스트의 활성 영장 수로 답. 노드는 자기 맵과 다르면 다시 구독한다
warrantd LookupActiveWarrant → 호스트 · 계정 · 키 지문 셋 다 맞는 활성 영장(캐시가 빈 노드용). 하나라도 비면 빈 응답
```

| 메서드 · 경로 | 하는 일 |
|---|---|
| `POST /api/subjects` · `GET` | 주체(사람) 등록. `sshKeyFingerprints` 가 비면 영장이 어떤 세션에도 안 붙는다 |
| `POST /api/policies` · `GET` | 정책 등록. 한 행 = 한 버전, 고치지 않는다. lint ERROR 면 400, WARN 은 `warnings`. `approverGroup` 을 적으면 그 그룹만 이 정책의 영장을 결정한다 |
| `POST /api/warrants` · `GET` · `GET /{id}` | 신청 · 목록 · 단건(계보 포함). `duration` 생략 시 `warrant.default-duration`(30분), `mode` 생략 시 OBSERVE |
| `GET /api/approvals` | 승인 큐(REQUESTED). 본인 신청 · 승인 그룹 밖이면 `approvable: false`, 정책 lint WARN 은 `policyWarnings`, 정책의 승인 그룹은 `approverGroup` |
| `POST /api/approvals/{id}/approve` · `/reject` | 승인 · 반려(`{"reason": …}` 필수) |
| `DELETE /api/warrants/{id}` | 회수 |
| `GET /api/signing-key` | 노드에 심을 공개키 PEM. 헤더 `X-Key-Id` 가 파일 이름 |
| `GET /api/audit/sessions?since=&until=&node=&limit=` | **조직 전체 SSH 접속 현황.** 영장 세션 + 무영장 세션(뷰 `ssh_session`), 접속 한 번이 한 행이고 최신 순. 기본 최근 24시간 · 1000건(최대 5000). 영장 세션은 `reason` 이 null, 무영장은 `warrantId` 가 0 이고 `mode` 가 null |
| `POST /api/nodes/{id}/revoke` | 노드 폐기(APPROVER). `{"reason": …}` 필수, 이미 폐기됐으면 409. 열린 스트림을 끊는다. 「인증서 폐기」 참고 |
| `GET /api/nodes` · `/api/audit/unwarranted` · `/api/audit/gaps` | 대시보드용 읽기. 감사 스트림으로 들어온 노드 · 무영장 세션 · 유실 구간, 최신 순. 기간 필터 · 페이지는 아직 없다 |
| `GET /api/audit/events?since=&until=&limit=` | 커널 판정 기록, 최신 순. 기본 최근 24시간 · 1000건(최대 5000). `until` 은 그 시각 전까지. 헤더 `X-Audit-Total` 이 한도 없이 센 건수다. 훅은 proto 이름(`HOOK_FILE_OPEN`) |
| `…&kind=verdict` · `…&node=<호스트>` | 두 형태 모두에 붙는다. `kind=verdict` 는 LSM 판정만(kprobe 미러 · fork 를 빼서 한도를 판정에 쓴다), `node` 는 호스트 이름 |
| `GET /api/audit/events?after=<순번>&limit=` | 이어 받기. 서버가 그 순번 뒤에 **받은** 것, 받은 순(발생 시각은 과거일 수 있다). 두 형태 모두 헤더 `X-Audit-Cursor` 가 다음 `after` 다 |
| `GET /api/audit/summary?from=&to=&bucketSeconds=&origin=&node=` | 「구간 선택」 막대 집계. `[from, to)` 를 막대로 나눠 막대 · 훅 · 판정 · 영장 여부(`warranted`)별 건수. LSM 판정만 센다. 막대 경계는 `origin` + k · bucket(대시보드는 지역 자정을 보낸다). 막대가 5000개를 넘거나 `from ≥ to` 면 400 |
| `GET /api/audit/writes?since=&until=&node=&warrant=&limit=` | 허용된 쓰기 집계(V6) — 영장 · 막대별 누적 건수, 막대 시작 최신 순. 기본 최근 24시간 · 1000건(최대 5000). `warrant` 는 커널 영장 번호 |
| `GET /api/audit/stream` | SSE. 처음에 `ready`, 새 행이 저장되면 `audit`(data 는 새 행 수 `{"events","gaps","unwarrantedSessions","warrantedSessions"}` 뿐 — 기록은 위 조회로). 25초마다 빈 주석, 30분이면 끊고 브라우저가 다시 붙는다. 서버 한 대 안에서만 퍼진다 |

- **로그인은 두 가지다. 둘 다 `/api/**` 는 로그인해야 열리고(공개키만 예외), 역할 규칙 · CSRF 가 같다**(`identity/SecurityConfig`).
  - **`oidc` 프로필 — 기본으로 쓸 것.** 콘솔은 Keycloak 로그인(코드 흐름 + PKCE) → 세션, curl 은 Keycloak 액세스 토큰(Bearer).
    `docker compose -f compose.yaml --profile oidc up -d` → `../deploy/keycloak/seed-users.sh` → `SPRING_PROFILES_ACTIVE=oidc ./gradlew bootRun`.
    Keycloak 은 `127.0.0.1:8180`, realm `warrant`(`deploy/keycloak/warrant-realm.json`), 클라이언트 `warrant-server`.
    사용자는 git 밖 `server/.cache/dev-accounts.txt`(`<이메일> <비밀번호> <그룹,그룹>`)에서 넣는다. 서버는 기동할 때 Keycloak 에 묻지 않는다.
  - **역할 = Keycloak 그룹** (`groups` claim): `warrant-requesters` 신청 · `warrant-approvers` 승인 · 반려 · 회수 · `warrant-auditors` 조회만.
    자기 승인 금지는 역할과 별개로 서버가 막는다. 모든 그룹은 역할과 따로 `GROUP_<이름>` 권한으로도 남는다 — 정책별 승인 그룹이
    이걸 본다(예: `warrant-approvers` 와 `warrant-approvers-db` 둘 다 든 사람이 DB 정책을 승인한다). 그룹은 Keycloak 에서 만든다.
  - **「나」= `sub`.** 처음 보는 sub 면 주체를 만들고, 검증된 같은 이메일의 주체가 있으면 거기에 sub 를 잇는다(dev 시절 주체).
  - 로그아웃은 서버 세션과 Keycloak 세션을 둘 다 끝낸다(`GET /api/auth/config` 의 `logoutUrl`).
  - **`dev` 프로필** — Keycloak 없이 개발할 때. `application-dev.yml` 의 계정(이메일 + `{bcrypt}` 해시), 콘솔은 `POST /api/auth/login`,
    curl 은 `-u <이메일>:<비밀번호>`(Basic). dev 계정은 역할을 전부 가지고, 계정의 `groups:` 목록이 Keycloak 그룹 대역이다. 해시: `htpasswd -nbBC 10 "" '<비밀번호>' | cut -d: -f2`.
- 서명 키는 `warrant.signing.key-path`(기본 `.cache/signing.key`). 없으면 만들고 공개키를 `.pub` 로 옆에 둔다.
  **키를 지우면 새 키가 생긴다** — 노드는 그 뒤 push 를 전부 거부한다(`RESYNC SKIPPED`).
- **노드 신원은 mTLS 클라이언트 인증서다**(`mtls` 프로필, 2026-11-14). `SPRING_PROFILES_ACTIVE=oidc,mtls` 로 띄우면 gRPC(:9090)가 TLS 가 되고
  사내 CA(`deploy/pki/pki.sh`)가 서명한 인증서 없이는 붙지 못한다. 신원은 `sha256:<인증서 지문>`, 노드가 말하는 hostname 은 인증서 CN 과
  같아야 한다(다르면 `PERMISSION_DENIED`). `mtls` 없이 띄우면 평문이고 신원은 `dev:<hostname>` — 로컬 개발 전용.
  인증서 경로는 `WARRANT_TLS_DIR`(기본 `../.cache/pki`). 영장의 `targetHosts` 는 그 CN 과 같은 이름으로 맞춘다.
- **인증서 폐기 = 노드 폐기**(V8, `node/NodeRevocationService`). CRL 을 두지 않는다 — 노드 인증서를 믿는 곳이 이 서버 하나뿐이라,
  서버가 그 지문을 거부하면 같은 효과다. 발급 스크립트 · TLS 설정은 그대로다.
  `POST /api/nodes/{id}/revoke`(APPROVER, 사유 필수) 뒤로 그 신원의 **모든 gRPC 호출**이 `PERMISSION_DENIED` 다 —
  인증서면 `GrpcConfig` 인터셉터가 호출마다, 평문 `dev:` 신원이면 각 gRPC 서비스가 본다. 인증서 확인은 연결할 때만 하므로
  **이미 열린 감사 스트림 · 영장 구독은 폐기하는 순간 서버가 끊는다**(`NodeConnections`). 되돌리지 않는다 — 다시 붙이려면
  새 인증서를 발급한다(새 지문 = 새 노드 행). 그 호스트의 영장은 회수하지 않는다(영장은 호스트 이름을 가리킨다).
  warrantd 는 거부당하면 지금처럼 재연결을 되풀이하며 로그를 남긴다 — 노드 쪽에서 고칠 것은 없다.
- 계보(`warrant_lineage`)는 append-only — 저장소에 `save` 와 조회만 연다. 상태는 `warrant` 에 비정규화해 둔다.
- 같은 클래스 안에서 `@Transactional` 메서드를 부르면 프록시를 안 거쳐 트랜잭션이 없다 — 바깥 메서드에도 붙인다
  (`WarrantRevocationService.revoke(id)` 가 그래서 취소를 저장하지 못한 적이 있다).
- Jackson 3 은 요청에 없는 primitive 필드를 오류로 본다 — 요청 본문 레코드는 박싱 타입으로 받는다.
  응답에 도메인 레코드를 그대로 싣지 않는다 — `is*()` 메서드를 속성으로 읽어 부른다.

로컬에서 해 보기:

```sh
docker compose -f compose.yaml up -d --wait
SPRING_PROFILES_ACTIVE=dev ./gradlew bootRun
ME='<신청자 이메일>:<비밀번호>'; OK='<승인자 이메일>:<비밀번호>'    # application-dev.yml 의 계정 둘
curl -s localhost:8080/api/signing-key > central.pem          # 노드의 /etc/warrantd/keys/central.pem
curl -s -u "$ME" -H 'Content-Type: application/json' localhost:8080/api/subjects \
  -d '{"oidcSubject":"oidc|alice","principal":"alice@example.com","loginAccount":"ec2-user","sshKeyFingerprints":["SHA256:..."]}'
curl -s -u "$ME" -H 'Content-Type: application/json' localhost:8080/api/policies \
  -d '{"name":"ops","execRules":["/usr/bin/bash","/usr/bin/ls"],"writeRules":[{"path":"/tmp","recursive":true,"effect":"ALLOW"}]}'
curl -s -u "$ME" -H 'Content-Type: application/json' localhost:8080/api/warrants \
  -d '{"loginAccount":"ec2-user","reason":"INC-1","targetHosts":["<노드 hostname>"],"policyId":"<id>","duration":"PT20M","mode":"DRYRUN"}'
curl -s -u "$OK" -X POST localhost:8080/api/approvals/<id>/approve       # 다른 사람이 승인 → 서명 · push
curl -s -u "$OK" -X DELETE localhost:8080/api/warrants/<id>
```


## 연장

```
POST /api/warrants/{id}/extensions {duration, reason}   영장 주체만(아니면 403). 계보 EXTENSION_REQUESTED → 승인 큐
warrantd RequestExtension {warrant_id, workload, ns}    인증서의 노드가 대상 호스트여야 한다. 0 이면 원 기간만큼
    쓰기 규칙 없는 정책 · 자동 2회 · 총량 원 기간 2배 안   → AUTO_APPROVED: 바로 연장 · 서명 · push, 계보 AUTO_EXTENDED(근거)
    그 밖                                             → PENDING_APPROVAL: 계보 EXTENSION_REQUESTED(근거 = 감지한 작업)
POST /api/approvals/{id}/approve {requestLineageId}     다른 사람만. expiresAt += 요청 기간 · revision+1 → 다시 서명 → push, 계보 EXTENDED
POST /api/approvals/{id}/reject {reason}                계보 EXTENSION_DENIED. revision 은 그대로
```

- **누적 상한은 예외가 없다.** 연장 총량이 원 기간의 3배(`warrant.extension.cumulative-cap-multiplier`)를 넘으면
  연장이 아니라 새 신청이다 — REST 409, gRPC `CAP_EXCEEDED`. 승인할 때 한 번 더 잰다.
- **끝났거나 회수된 영장은 연장하지 않는다.** 요청 뒤에 끝나면 승인도 409 이고 큐에서 빠진다.
- **열린 요청은 영장당 하나.** 계보에서 센다 — 요청 수 > 결정(EXTENDED · EXTENSION_DENIED) 수면 열려 있다.
  자동 승인은 요청 줄 없이 AUTO_EXTENDED 한 줄이다. 두 번째 요청은 409 · `DUPLICATE`.
- **원 기간은 계보의 ISSUED(없으면 REQUESTED) 기간이다.** 지금의 expiresAt 은 연장으로 밀려 있다.
- warrantd 가 T-5분에 요청을 보내는 건 `cmd/warrantd`(C) 의 몫이다. 클라이언트는 `upstream.RequestExtension`.

## 감사 수집 — 재전송 멱등

warrantd → `AuditIngestGrpcService`(gRPC 스트림) → `AuditIngestService.ingest` → PostgreSQL.
**`AuditBatch` 하나 = `ingest` 호출 하나 = 트랜잭션 하나 = ack 하나.**

- **중복 수신을 전제로 한다.** warrantd 는 ack 를 못 받으면 마지막 ack 이후를 다시 보낸다. 보내는 쪽에서
  중복을 막는 대신 받는 쪽이 멱등하게 받는다.
- **멱등 키.** 감사 이벤트 · 영장 세션 · 무영장 세션은 `(node_id, seq_epoch, node_seq)`, 유실 구간은 구간 자체
  `(node_id, from_at, to_at, cause)`, 허용된 쓰기 집계는 칸 `(node_id, warrant_id, bucket_start, bucket_ns)` —
  같은 칸이 다시 오면 큰 건수를 남긴다(V6). 모두 DB UNIQUE · PK 로 걸려 있다(V1 · V2 · V5 · V6). `seq_epoch` 가 키에 없으면
  bbolt 초기화 뒤 1 로 돌아간 `node_seq` 의 새 이벤트가 중복으로 버려진다.
- **저장 순서.** 이미 있는 키를 배치의 seq 범위로 한 번에 조회해 빼고(같은 배치 안의 중복도 뺀다),
  남은 것만 `saveAllAndFlush`. 조회와 저장 사이에 같은 키가 끼어들면 UNIQUE 가 막고 배치 전체가 롤백된다 —
  ack 가 안 나가니 재전송 때 건너뛴다.
- **flush 는 `ingest` 안에서 한다.** 커밋 때로 미루면 UNIQUE 위반이 이 메서드 밖에서 터진다.
  ack 를 보내기 전에, `ingest` 가 예외로 끝나야 한다.
- **다섯 테이블을 한 트랜잭션으로 묶는다.** 반쯤 저장된 배치가 남으면 그 뒤의 ack 가 거짓이 된다.
- **ack 는 `ingest` 가 정상 반환한 뒤에만.** 저장 전에 ack 하면 서버가 죽었을 때 warrantd 는 이미 지운 기록을
  다시 보낼 수 없다.
- **배치 안의 행은 전부 그 스트림의 노드 것이어야 한다.** 섞이면 거부한다 — 남의 노드 이름으로 기록된다.
- **수집 경로에서 조인하지 않는다.** `kernelSubjectId` → 주체 이름은 조회 시점에 붙인다. 수집 경로에 넣으면
  처리량이 주체 테이블 락에 묶인다.
- **경보는 보내지 않는다.** 무영장 세션 · 자기보호 히트 경보는 아직 없다(Grafana 와 함께 걷어냈다, 2026-12-08).
- **적재는 Hibernate JDBC 배치**(`hibernate.jdbc.batch_size: 100`). 쿼리가 "조회 1 + INSERT" 라 예전
  `INSERT … ON CONFLICT` 한 번보다 많다. 수집량이 병목이 되면 `audit_event` 하나만 `ON CONFLICT` 로 되돌린다.

## 노드 (`node/Node`)

영장을 집행하는 호스트. warrantd 한 대가 한 노드다. 테이블은 `node`(V1).

| 필드 | 뜻 · 제약 |
|---|---|
| `clientCertFingerprint` | mTLS 클라이언트 인증서 지문. **노드 신원은 이것이다.** 감사 멱등 키 `(node_id, seq_epoch, node_seq)` 의 `node_id` 는 이 값으로 찾은 `id` 다. UNIQUE |
| `hostname` | 노드가 신고한 이름(`NodeHello.hostname`). 자기 신고라 **키로 쓰지 않는다.** 인증서의 것과 다르면 경보한다 |
| `kernelVersion` · `agentVersion` | 노드 신고값. 진단용 |
| `bpfLsmEnabled` | `/sys/kernel/security/lsm` 에 `bpf` 가 있는가. **false 면 그 노드에 ENFORCE 영장을 발급해도 강제되지 않는다** — 발급 시점에 거부하거나 최소한 승인자에게 알려야 한다. 조용히 통과시키면 "막고 있다고 믿는데 안 막히는" 최악의 상태가 된다 |
| `attachedHooks` | 지금 붙어 있는 훅(`NodeHello.attached_hooks`), `TEXT[]`. 훅을 하나씩 붙이는 동안 "이 노드는 `file_open` 을 아직 안 본다"를 알아야 빈 데이터를 "아무 일 없음"으로 오해하지 않는다 |
| `currentSeqEpoch` | 지금 감사 `seq_epoch`. warrantd 의 bbolt 가 초기화되면 바뀐다 — **바뀐 사실 자체가 조사 대상이다** |
| `lastSeenAt` | 마지막 하트비트. gRPC 스트림이 살아 있는지와는 별개로 기록한다 |
| `revokedAt` · `revokedBy` · `revokeReason` | 노드 폐기(V8). `revokedAt` 이 있으면 그 신원으로는 어떤 gRPC 호출도 받지 않는다. 되돌리지 않는다 |
| `bootedAt` | 노드 부팅 시각. 절대시각 → `bpf_ktime_get_boot_ns` 변환의 기준이지만 **변환은 warrantd 가 한다.** 여기 값은 시계 스큐 진단용 참고 정보일 뿐이다 |

### 노드 등록 (`node/enroll`, V9, 2026-12-11)

인증서가 아직 없는 노드가 **1회용 등록 토큰**으로 노드 인증서를 받는다. 맥에서 `pki.sh node` 로 하던 서명을 서버가 한다.

| | |
|---|---|
| 발급 | `POST /api/nodes/join-tokens` (APPROVER) — 본문 `{hostname?, upstream?}` 은 생략 가능. 응답 `token`(이때 한 번만) · `caPin` · `expiresAt` · `command`(설치 한 줄, `upstream` 또는 `WARRANT_PUBLIC_GRPC` 가 있을 때). CA 키가 없으면 409 |
| 등록 | gRPC `NodeEnrollmentService` — `GetCa`(노드가 `caPin` 과 대조) → `Join(token, csr)` → 인증서 · CA · 영장 서명 공개키. 거부는 `PERMISSION_DENIED`(모르는 · 만료 · 쓴 토큰, 다른 호스트용), 잘못된 CSR 은 `INVALID_ARGUMENT` |
| 인증서 | `pki.sh node` 와 같다 — `O=Session Warrant, CN=<hostname>`, clientAuth, SAN DNS, 825일(`warrant.node-join.cert-validity`). CSR 에서 쓰는 건 CN 과 공개키(EC)뿐 |
| 토큰 | `node_join_token` — 원문 없이 sha256, 발급자, 쓴 시각 · 호스트 · **발급한 인증서 지문**(= `node.client_cert_fingerprint`). 서명과 소모가 한 트랜잭션이라 실패한 시도는 토큰을 쓰지 않는다 |
| 켜는 법 | `mtls` 프로필이 `warrant.node-ca.{certificate,private-key}` 를 `WARRANT_TLS_DIR` 의 `ca.pem` · `ca.key` 로 잡는다. 키 파일이 없으면 등록만 꺼진다 |

`mtls` 의 `client-auth` 는 `optional` 이다 — 인증서 없는 노드가 등록하러 와야 해서다. 대신 `GrpcConfig` 가 인증서 없는 호출을
등록 서비스 말고 전부 `UNAUTHENTICATED` 로 끊는다. 예전에는 TLS 핸드셰이크에서 끊겼다(`UNAVAILABLE`).
**서버가 CA 키를 갖는다** — 서버가 털리면 노드 인증서도 마음대로 나간다. 영장 서명 키와 같은 급이다.
CSR · 인증서는 BouncyCastle(`bcpkix`)로 다룬다 — JDK 에는 X.509 를 만드는 공개 API 가 없다.

## 감사 엔티티 (`audit/`)

공통 규칙:
- **enum 칼럼은 순서(ordinal)가 아니라 proto 번호를 `SMALLINT` 로 저장한다** (`AuditEnumConverters`). Java enum 순서를
  바꿔도 과거 행의 뜻이 바뀌지 않고, DB 를 직접 읽어도 proto 문서 하나로 해석된다.
  `Origin` 은 proto 의 0 이 UNSPECIFIED 라 LSM=1 부터다 — 순서로 저장하면 여기서 어긋난다.
  서버에만 있는 분류(`AuditEventType`, 각종 reason · cause)는 이름을 `TEXT` 로 저장한다.
- **훅에 따라 비는 칸은 래퍼 타입**(`Long` · `Integer`). 기본형은 NULL 을 못 담아 읽을 때 터진다.
- 만드는 방법: `AuditEvent.builder()`, `WarrantedSession.of(...)`, `UnwarrantedSession.of(...)`, `EventGap.of(...)`. gRPC 층이 proto 에서 만든다.

### `AuditEvent` — 감사 레코드 한 건 (`audit_event`)

커널 ringbuf → warrantd → gRPC 로 도착한다. 일 단위 range 파티션(`occurred_at`)이라 DB 의 PK 는 `(id, occurred_at)` 이다.
**남는 것**(§14): 실행된 모든 프로세스, 자원에 손댄 순간. **안 남는 것**: 셸 빌트인(`cd`), 인터프리터 내부 로직,
파일 읽기, 터미널 입력.

| 필드 | 뜻 · 제약 |
|---|---|
| `nodeId` | mTLS 인증서로 찾은 노드. 노드가 신고한 hostname 이 아니다 |
| `seqEpoch` · `nodeSeq` | `(nodeId, seqEpoch, nodeSeq)` 가 재전송 멱등 키(「감사 수집」). `seqEpoch` 가 없으면 bbolt 초기화 뒤 1 로 돌아간 `nodeSeq` 의 새 이벤트가 중복으로 버려진다 |
| `warrantId` | 커널이 들고 있던 u64(proto `warrant_id`). `Warrant.warrantId` 와 조인한다. **0 이면 영장 없는 프로세스** — 그 자체가 조사 대상이다 |
| `kernelSubjectId` | 커널이 들고 있던 u32. 조회 시점에 사람 이름으로 조인한다 |
| `mode` | `WOULD_DENY` 가 OBSERVE 인지 DRYRUN 인지 가른다 |
| `tagSource` | `TASK` 면 cgroup 을 벗어난 프로세스를 2차 방어선(fork 전파)이 잡은 것이다 |
| `origin` | lsm 과 kprobe 미러가 같은 입력에 다른 verdict 를 내면 버그다(§15). warrantd 발은 `AGENT` |
| `uid` | sudo 뒤의 uid. **신원이 아니라 정황 정보다** — 신원은 `warrantId` 쪽에 있다 |
| `deviceId` · `inode` | 커널이 실제로 연 파일의 `(dev, ino)`. **신뢰의 근거는 이것이다** |
| `resolvedPath` | 해석된 경로. 리포트 가독성용 참고 정보이며 증거로 쓰지 않는다 |
| `argvTruncated` | 명령줄 인자. **1급 증거가 아니다**(§14) — BPF 스택 제약으로 잘리고 `exec -a` 한 줄이면 argv[0] 이 위조된다 |
| `destination` | `CONNECT` · `UDP_SEND` 의 목적지. AF_UNIX 면 `sun_path` |

### `UnwarrantedSession` — 영장 없이 성립한 SSH 세션 (`unwarranted_session`, §07 STEP 2)

| 필드 | 뜻 · 제약 |
|---|---|
| `seqEpoch` · `nodeSeq` | 이 세션을 실어 온 감사 이벤트의 키. `(nodeId, seqEpoch, nodeSeq)` 가 재전송 멱등 키다(V2) |
| `sshKeyFingerprint` | 공개키 지문(`SHA256:...`). 비어 있으면 `NO_KEY`. **이 값으로 사람을 역추적한다** — 공유 계정에서 사람을 가르는 유일한 값 |
| `reason` | proto `UnwarrantedSessionEvent.Reason`: `NO_WARRANT` · `NO_KEY` · `KEY_MISMATCH` · `AGENT_UNREACHED` · `CENTRAL_STALE` · `PAM_ABSENT` |
| `observedEventCount` | 이 세션이 실제로 한 일 — 연결된 감사 이벤트 수. "무영장 세션이 몇 건"보다 "무영장 세션이 무엇을 했다"가 훨씬 강한 자료다. **아직 0 으로만 들어간다** |

### `WarrantedSession` — 영장이 맞아 태그된 SSH 세션 (`warranted_session`, V5)

warrantd binder 가 영장을 찾아 세션 cgroup 에 태그한 순간 올린다(`WarrantedSessionEvent`). 무영장 세션과 합치면
**「조직 전체 SSH 접속 현황」** 이 된다 — 뷰 `ssh_session` 이 둘을 한 줄씩 합치고, `GET /api/audit/sessions` 가 그걸 읽는다.

| 필드 | 뜻 · 제약 |
|---|---|
| `seqEpoch` · `nodeSeq` | 이 세션을 실어 온 감사 이벤트의 키. 재전송 멱등 키(V5 UNIQUE) |
| `warrantId` | 커널 영장 번호(`warrant.warrant_id` 와 조인). **0 이면 매퍼가 거부한다** — 누구 영장인지 모르는 줄이 현황에 섞인다 |
| `kernelSubjectId` · `mode` | 그 영장의 주체 · 모드(`OBSERVE` · `DRYRUN` · `ENFORCE`) |
| `sshKeyFingerprint` · `sourceAddress` · `cgroupId` | 영장을 맞춘 키 · 출발지 · 세션 cgroup. cgroup 으로 그 세션의 커널 판정 기록과 맞춘다 |

뷰 `ssh_session`: `observed_at · node_id · warranted · warrant_id(무영장은 0) · mode · reason · login_account · ssh_key_fingerprint · source_address · cgroup_id`.

**2026-11-14 실서버로 확인:** 영장 #12(OBSERVE)를 받은 키로 VM 에 ssh 로그인 한 건 → binder 가 cgroup 26824 에 태그 →
`warranted_session` 한 행(계정 · 출발지 · 키 지문 · 영장 #12) → 같은 cgroup 의 커널 판정 기록과 이어지고, Grafana 「SSH 접속 현황」에 떴다.

**배포 순서: 서버를 먼저 올린다.** 옛 서버는 이 payload 를 모르고 「payload 없음」으로 배치를 거부한다 — 그 배치가 ack 되지 않아
노드의 뒤따르는 감사 기록까지 막힌다.

### `EventGap` — 유실 구간 (`audit_gap`)

**빈 구간을 숨기지 않고 명시적으로 기록한다**(§14). 감추면 조사자가 "이 시간대에는 아무 일도 없었다"로 잘못 읽는다.

| 필드 | 뜻 · 제약 |
|---|---|
| `from` · `to` | 빠진 구간. 칼럼 이름은 `from_at` · `to_at` — `from` · `to` 가 SQL 예약어라서 |
| `droppedCount` | 커널 ringbuf 가 보고한 드롭 수. **모르면 NULL** — 0 과 구분한다 |
| `cause` | proto `GapReport.Cause`: `RINGBUF_OVERFLOW` · `AGENT_DOWN` · `LOCAL_STORE_FULL` · `CPU_SEQ_SKIP` |

### `WriteAggregate` — 허용된 쓰기 집계 (`write_aggregate`, V6)

차단된 쓰기는 `audit_event` 에 전건이 남는다. **허용된 쓰기는 전건을 남기지 않고 영장 · 막대별 건수만 받는다**(§14) —
다 남기면 ringbuf 가 넘쳐 정작 차단 기록이 밀린다. JPA 엔티티가 아니라 레코드이고, `AuditIngestService` 가 JDBC upsert 로 쓴다.

| 칸 | 뜻 · 제약 |
|---|---|
| `node_id` · `warrant_id` · `bucket_start` · `bucket_ns` | 기본 키 = 칸 하나. `warrant_id` 0 · `bucket_ns` 0 · `bucket_start` 0 이면 매퍼가 거부한다 |
| `allowed_count` | 그 막대의 **누적** 건수(증분이 아니다). 같은 칸이 다시 오면 **큰 값을 남긴다** — 합산하면 재전송이 부풀리고, 덮어쓰면 늦게 온 옛 배치가 줄인다. 그래서 노드는 막대가 닫히기 전에 중간값을 보내도 된다 |
| `updated_at` | 마지막으로 건수가 커진 시각 |

- 한 배치 안의 같은 칸은 미리 하나로 합친다. pgjdbc 가 배치를 다중 행 INSERT 하나로 묶으면 PostgreSQL 이 같은 행을 두 번 고치는
  `ON CONFLICT` 를 거부해 배치 전체가 실패한다.
- 화면 알림(SSE)에는 세지 않는다. 읽기는 `GET /api/audit/writes`(기본 최근 24시간, `node` · `warrant`=커널 영장 번호로 거른다).
- **warrantd 는 아직 보내지 않는다.** 노드 쪽에서 막대를 세는 건 A · C 의 몫이다.

## 더미 감사 데이터 (`dev/dummy-audit.sh`)

대시보드 「구간」을 큰 데이터로 시험할 때 로컬 DB 에 지난 30일치를 넣는다. 실제 기록과 섞이지 않는다.

```sh
dev/dummy-audit.sh seed 2     # audit_event 가 약 2GB 늘 때까지 50만 건씩
dev/dummy-audit.sh size       # 더미 건수 · 크기
dev/dummy-audit.sh clean      # 더미 노드에 딸린 것만 지우고 VACUUM FULL
```

- 노드 4대(`dummy-web-01` · `dummy-web-02` · `dummy-db-01` · `dummy-app-01`), `client_cert_fingerprint` 가 `dummy:` 로 시작한다.
  `dummy-app-01` 은 ENFORCE(차단 = DENY), 나머지는 DRYRUN(WOULD_DENY).
- 영장 번호 9001~9060 은 서버에 없는 번호라 화면에 `#9001` 로 보인다. 무영장 세션 400건 · 유실 구간 40건도 같이 넣는다.
- **`received_seq` 가 음수다.** 대시보드는 「받은 순번 N 뒤」로 이어 받으므로, 양수로 넣으면 열려 있던 화면이 수백만 건을
  따라잡는다. 음수면 발생 시각으로 고르는 구간 조회 · 집계에만 잡힌다.

## 컨테이너 (`Dockerfile` · compose `server` · `server-t3micro`)

평소 개발은 `./gradlew bootRun` 이다. 컨테이너는 둘이고, 둘 다 프로필을 줘야 뜬다 — `docker compose up` 은 여전히 DB 만 띄운다.

```sh
docker compose -f server/compose.yaml --profile server up -d --build --wait    # 클라우드 · 시연용. 8080 · 9090
docker compose -f server/compose.yaml --profile t3micro up -d --build --wait   # 부하 측정용. 2 vCPU · 1 GiB, 8081 · 9091
docker compose -f server/compose.yaml --profile server down                    # DB 볼륨은 남는다
```

| | `server` | `server-t3micro` |
|---|---|---|
| 용도 | 클라우드 배포 · 시연 | `bench/serverload` — 운영 인스턴스 스펙으로 묶어 잰다 |
| 포트 | **8080 · 9090** (`SERVER_PORT` · `SERVER_GRPC_PORT`). `bootRun` 과 같은 포트라 **동시에 못 띄운다** | **8081 · 9091** — `bootRun` 과 같이 떠 있을 수 있다 |
| 제한 | 없음 · `restart: unless-stopped` | **2 vCPU · 1 GiB** — AWS t3.micro (`deploy.resources.limits`) |

둘이 같이 쓰는 것:

| | |
|---|---|
| 빌드 | **이미지 안에서 한다**(멀티 스테이지, JDK 25) — 호스트에 JDK 가 없어도 된다. 컨텍스트는 리포 최상단(`../proto` 를 읽는다), 들어가는 파일은 `Dockerfile.dockerignore` 의 허용 목록 — `.cache`(인증서 · CA 키 · 서명키)는 안 들어간다. Gradle 캐시는 BuildKit 캐시 마운트라 두 번째부터 빠르다 |
| DB | compose 의 `postgres`. 제한을 걸지 않는다 |
| 프로필 | 기본 `dev`(설정 파일 계정 · Basic). `SERVER_PROFILES=dev,mtls` 처럼 바꾼다 |
| 인증서 | `../.cache/pki`(`WARRANT_PKI_DIR`)를 `/pki` 로 읽기 전용 마운트(`WARRANT_TLS_DIR`) |
| 서명키 | 볼륨 `warrant-server-state` 의 `/state/signing.key`. **컨테이너를 다시 만들어도 key id 가 그대로다.** `bootRun` 의 키(`server/.cache`)와는 **다른 키**라, 노드를 컨테이너 서버로 옮기면 `/etc/warrantd/keys` 를 `GET /api/signing-key` 로 다시 받아야 한다 |
| health | 이미지의 `HEALTHCHECK`. JRE 이미지(Ubuntu 26.04)에 curl 이 없어 bash `/dev/tcp` 로 `/actuator/health` 를 읽는다 |

- **JVM 에 1 GiB 를 다 주면 죽는다.** gRPC(Netty)가 힙 밖 직접 버퍼를 쓰고 그 기본값이
  최대 힙과 같아서, 묶지 않으면 힙 + 직접 버퍼가 한도를 넘는다. Dockerfile 이
  `-XX:MaxRAMPercentage=60 -XX:MaxDirectMemorySize=128m -XX:+ExitOnOutOfMemoryError` 로
  고정한다. 2026-11-16 노드 4대 부하에서 **394 MiB / 1 GiB · OOM 0** 였다.
- **`oidc` 는 이 컨테이너에서 그대로 안 된다.** 토큰의 발급자가 `localhost:8180` 인데
  컨테이너 안의 `localhost` 는 자기 자신이라 JWKS 를 못 가져온다. 고치려면 `issuer-uri` 와
  `jwk-set-uri` 를 따로 주거나 호스트 주소를 넣어야 한다 — 미구현.
- **`dev` 프로필의 Basic 인증은 요청당 ~75ms 다**(bcrypt, 유휴 컨테이너 실측). 세션 쿠키가
  없는 curl · k6 는 매 요청 다시 인증한다. 2 vCPU 에서는 이게 읽기 지연을 지배하므로
  **Bearer(oidc) 로 잰 숫자와 섞어 비교하면 안 된다.**

## 의존성에서 한 번 걸리는 지점

Spring Boot 4 는 Boot 3 과 스타터 좌표가 다르고, gRPC 는 아예 소속이 바뀌었다.

| Boot 3 에서 쓰던 것 | Boot 4 에서 | 
|---|---|
| `spring-boot-starter-web` | `spring-boot-starter-webmvc` |
| `spring-boot-starter-oauth2-client` | `spring-boot-starter-security-oauth2-client` |
| `flyway-core` 직접 | `spring-boot-starter-flyway` |
| `org.springframework.grpc:spring-grpc-spring-boot-starter` | `org.springframework.boot:spring-boot-starter-grpc-server` |
| `org.testcontainers:junit-jupiter` | `org.testcontainers:testcontainers-junit-jupiter` |

**spring-grpc 의 자체 스타터는 1.0.3 에서 멈췄다.** 1.1.x 에는 `spring-grpc-core` 만 배포되고
스타터는 Spring Boot 쪽으로 옮겨갔다. 그래서 `spring-grpc-dependencies` BOM 을 import 해도
스타터 버전이 채워지지 않고 `Could not find org.springframework.grpc:spring-grpc-spring-boot-starter:.`
로 실패한다 — 빈 버전이 그 증상이다. Boot BOM 하나에 맡기면 된다
(Boot 4.1.1 이 spring-grpc 1.1.1 · grpc-java 1.83.1 · protobuf-java 4.35.1 을 관리한다).

protobuf-gradle-plugin 은 BOM 을 읽지 못하므로 `ext.protobufVersion` · `ext.grpcVersion` 을
직접 적어 뒀다. **Boot 버전을 올릴 때 이 두 값을 같이 확인할 것** — 어긋나면
생성 코드와 런타임 라이브러리가 다른 버전이 되어 진단하기 어려운 오류가 난다.

## 구현 순서

1. `../proto/warrant.proto` 확정 — 이게 늦어지면 커널 담당과 검증 담당이 서로를 기다린다
2. `Warrant` · `Policy` 엔티티 + Flyway V1
3. 발급 → 서명 → push 경로 (`WarrantIssuanceService` → `WarrantSigner` → `WarrantPushService`) — 단순 CRUD 로 돈다(2026-11-08)
4. 감사 수집 (`AuditIngestService`) 및 무영장 세션 탐지
5. 콘솔 신청 · 승인 큐 · 연장 정책
