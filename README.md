# Session Warrant

**한국어** | [English](README.en.md)

**eBPF를 이용한 SSH 접근 통제**

## 목차

- [프로젝트 개요](#프로젝트-개요)
- [목적](#목적)
- [기술 상세](#기술-상세)
- [기술 스택](#기술-스택)
- [요구사항](#요구사항)
- [설치방법](#설치방법)

---

## 프로젝트 개요

기존의 SSH 접근제어 솔루션(Teleport · StrongDM · Boundary 등)은 게이트웨이 통제 방식입니다.
이에 이 프로젝트에서는 커널 내부에서 SSH 세션을 통제하여 기존 솔루션을 보완하는 시스템을 설계합니다.

이 프로젝트에서는 SSH 세션에 영장을 붙임으로써 주체, 사유, 기한, 허용 가능 동작을 통제합니다. 
**eBPF LSM 훅**을 통해 `sudo` · `su` · `nohup` · 백그라운드 작업을 거쳐도 세션을 따라가고, 세션이 열려 있는
동안에도 기한이 되면 바로 만료됩니다.

### 핵심 특징

- **커널 집행 방식** DAC 권한 검사 뒤에 LSM 훅이 판정하므로 uid 0 도 영장 밖으로 나가지 못합니다.
- **세션 추적** 세션 cgroup 과 fork 체인 두 겹에 붙어 `sudo` · `su` · `nohup` 을 거쳐도 영장이 세션에서 분리되지 않습니다.
- **세션 내 만료 발효.** 타이머 없이 매 판정마다 시각을 비교합니다. 취소는 한 바이트다.
- **판정 중에 유저 공간으로 올라가지 않는다.** 중앙 서버나 노드 에이전트가 죽어도 이미 발급된 영장의 집행은 계속된다.
- **무영장 세션 추적** 게이트웨이를 우회한 로그인을 기록합니다.
- **감사 → 드라이런 → 강제 모드 분리** 강제모드를 기동하기 위해서는 os를 재기동 해야 합니다. 단 감사모드는 재기동 없이 이벤트를 기록할 수 있습니다.
- **낮은 오버헤드.** 읽기는 통제하지 않고 쓰기 비트 한 줄로 거르므로, 쓰기 포화 조건에서도 `file_open` 비용이 1% 미만입니다.

---

## 목적

게이트 웨이 방식의 세가지 한계점을 해결합니다.

| 게이트웨이의 한계 | 호스트에서 |
|---|---|
| **우회.** `authorized_keys` 에 직접 넣은 키 하나, 비상 경로 하나면 게이트웨이를 거치지 않습니다 | 영장 없는 세션을 호스트가 잡아냅니다 |
| **세션 추적 미흡.** 셸을 넘긴 뒤의 `scp` · 포트 포워딩 · 비대화형 명령은 프로토콜 층 밖입니다 | `exec` · `connect` · 파일 쓰기를 시스템 호출마다 판정합니다 |
| **행위자 추적 미흡** 모두 `ec2-user` 로 들어와 `sudo` 하면 커널에는 uid 0 만 남습니다 | 컨테이너 안 까지 모든 행위에 행위자 이름이 붙습니다. |

**주의**
해당 프로젝트는 root를 *없애지*는 않습니다. 단 **root가 하는 일에 사유와 기한을 붙입니다.**
정상 경로로 들어온 사람이 승인된 범위를 벗어난 행동을 하는 것을 방지하고, 그 기록을 위조하기 어렵게 만듭니다.

### 영장 구조

```
Session Warrant  W-4821-3F
  주체      alice@example.com  (로그인 계정: ec2-user, 키 SHA256:jboF…)
  사유      INC-4821 결제 지연 장애
  대상      prod-payment-{03,04}
  유효      14:00 → 14:30  (30분, 자동 만료)
  실행      git, less, tail, journalctl, ps, ss
  쓰기      금지. /tmp/w-4821 만 허용
  아웃바운드 금지
```

같은 내용을 `rbash` 나 `sudoers` 로 흉내 낼 수 있지만, 이는 세션 안에서 우회될 수 있습니다.
영장은 LSM 훅이 집행하므로 세션 안에서 우회할 수 없습니다.

---

## 기술 상세

흐름별 상세(그림 · 단계 · 사유 · 코드 위치)는 [`docs/flows.md`](docs/flows.md) 에서 볼 수 있습니다.

### 아키텍처

중앙 서버에서 영장을 발급하고, 노드의 `warrantd` 는 그것을 커널 맵에 옮겨 적고 SSH 세션에 붙입니다.
**영장이 붙은 세션은 커널 레벨에서 동작을 판별할 수 있습니다.**
중앙 서버나 `warrantd` 가 죽어도 이미 맵에 있는 영장은 계속 집행되고 만료됩니다.

![Session Warrant 목표 아키텍처](docs/architecture.ko.png)

*원본: [`docs/architecture.drawio`](docs/architecture.drawio)*

```
 중앙 (server/)             노드 · 유저 공간                    노드 · 커널 (bpf/)
 ┌──────────────────┐       ┌──────────────────┐              ┌──────────────────────────┐
 │ 발급 · 승인       │ push  │ warrantd         │  맵 쓰기      │ BPF 맵                    │
 │ 신원 (OIDC)       │ ────▶ │  서명 검증        │ ───────────▶ │  cgroup_warrant          │
 │ Ed25519 서명      │ gRPC  │  정책 컴파일      │              │  task_warrant            │
 │                  │       │  세션 결속        │              │  warrants (만료·취소·모드) │
 │ 감사 저장소        │ ◀──── │  ringbuf 소비     │ ◀─────────── │  rule_exec/write/net     │
 │ (PostgreSQL)     │ 감사   │                  │  ringbuf     │  events                  │
 └──────────────────┘       └──────────────────┘              ├──────────────────────────┤
          │                          ▲ 유닉스 소켓              │ BPF 프로그램              │
          ▼                 ┌──────────────────┐              │  lsm/bprm_check_security │
 ┌──────────────────┐       │ sshd             │              │  lsm/file_open · inode_* │
 │ 대시보드           │       │  pam_warrant.so  │  시스템 호출   │  lsm/socket_connect      │
 │ (React)          │       │  bash·sudo·vim   │ ───────────▶ │  tp/sched_process_fork   │
 └──────────────────┘       └──────────────────┘              └──────────────────────────┘
```



### 커널 맵

| 맵 | 종류 | 키 → 값 | 역할 |
|---|---|---|---|
| `active_flag` | `PERCPU_ARRAY` | `0 → u8` | 영장이 없으면 모든 훅이 즉시 통과 |
| `cgroup_warrant` | `HASH` | `cgroup_id → warrant_id` | 1차 결속 |
| `task_warrant` | `TASK_STORAGE` | `task → warrant_id` | 2차 결속, fork 시점에서 복사 |
| `warrants` | `HASH` | `warrant_id → struct warrant` | 만료 · 주체 · 정책 · 취소 · 모드 · 만료 시 동작 |
| `rule_exec` | `HASH` | `(policy, dev, ino) → u8` | 실행 허용 바이너리 |
| `rule_write` | `HASH` | `(policy, dev, ino) → {effect, recursive}` | 쓰기 규칙. 최장 일치, 금지 우선 |
| `rule_net` | `LPM_TRIE` | `(policy, CIDR) → {proto, port}` | 허용 아웃바운드 |
| `events` | `RINGBUF` | → 감사 레코드 | `(cpu, cpu_seq)` 가 건너뛰면 유실 구간으로 판별 |

```c
struct warrant {            // 32바이트. proto/warrant.proto 에서 나온다
    __u64 expires_ns;       // bpf_ktime_get_boot_ns() 기준. warrantd 가 절대시각에서 변환
    __u64 grace_ns;
    __u32 subject_id;
    __u32 policy_id;        // 모든 rule_* 키의 앞부분
    __u8  revoked;          // 한 바이트로 즉시 취소
    __u8  mode;             // 0 감사 · 1 드라이런 · 2 강제
    __u8  on_expiry;        // 0 강등 · 1 종료 · 2 유예
    __u8  break_glass;      // 자기보호를 통과하는 유일한 영장
    __u8  inspect_udp;      // connect 없는 UDP 까지 볼 것인가
};
```


### 리포지토리 구조

```
proto/    protobuf 스키마 — 커널 구조체 · 서버 엔티티 · 맵 값의 단일 원본
bpf/      C · BPF 프로그램 (vmlinux.h 는 생성물, 커밋 안 함). wtest.sh · vsession.sh 하네스
agent/    Go · warrantd (cmd/warrantd · internal/{loader,bpfmap,pamsock,policy,ringbuf,upstream,store})
pam/      C · pam_warrant.so (200줄 이내)
server/   Java · Spring Boot 중앙 서버
deploy/   bootstrap.sh · enable-bpf-lsm.sh · systemd/ · pki/ · keycloak/
bench/    overhead/(훅 오버헤드) · bypass/(우회 경로) · pamtiming/(PAM 타이밍) · inode/(inode 안정성) 측정 하네스
docs/     기획 문서 · 실험 기록 · 흐름 문서 · 아키텍처 그림
```
---

## 기술 스택

| 계층 | 언어 | 핵심 의존성 |
|---|---|---|
| BPF 프로그램 | C | libbpf · vmlinux.h · clang/LLVM 18+ · CO-RE |
| `warrantd` | Go 1.25+ | cilium/ebpf v0.22 · go:embed (BPF 오브젝트를 바이너리에 넣는다) · grpc-go v1.81 · protobuf-go v1.36 · x/sys/unix |
| PAM 모듈 | C | libpam |
| 중앙 서버 | Java 25 (LTS) | Spring Boot 4.1.1 · Web MVC + 가상 스레드 · Security (OIDC) · Data JPA · Flyway · `spring-boot-starter-grpc-server` · Lombok |
| 계약 | protobuf | `proto/` 3파일 — `warrant` · `agent` · `audit`. Java · Go 생성물 |
| DB | — | PostgreSQL 18 (감사 이벤트 선언적 파티셔닝) |
| 대시보드 | TypeScript | React 19 · Vite (별도 저장소) |
| 테스트 | — | Go `testing` + bufconn · JUnit 5 + Testcontainers · bats · 셸 하네스(`wtest.sh` · `vsession.sh`) |

---

## 요구사항

### 노드 (warrantd 구동 서버)

| 항목 | 요구 | 확인 |
|---|---|---|
| 커널 | Linux 5.15+ · BTF · BPF LSM. 기준 플랫폼은 Ubuntu 24.04 (6.8) · Ubuntu 26.04 (7.0) · Rocky 9 | `ls /sys/kernel/btf/vmlinux` |
| LSM 목록 | 부팅 파라미터 `lsm=` 에 `bpf` 포함 | `cat /sys/kernel/security/lsm` |
| cgroup | v2 (unified) | `stat -fc %T /sys/fs/cgroup` → `cgroup2fs` |
| 세션 | systemd-logind + `pam_systemd.so` (SSH 로그인마다 `session-N.scope`) | `systemctl status systemd-logind` |
| SSH | OpenSSH sshd, PAM 사용 (`UsePAM yes`) | |
| 권한 | root (BPF 로드 · bpffs pin · PAM 설정) | |

### 빌드

| 도구 | 버전 | 위치 |
|---|---|---|
| clang / LLVM | 18+ | `bpf/` |
| libbpf-dev · bpftool | 배포판 패키지 | `bpf/`, 하네스 |
| Go | 1.25+ | `agent/` |
| libpam0g-dev · gcc · make | 배포판 패키지 | `pam/` |
| JDK | 25 | `server/` |
| Docker | Compose v2 | 로컬 PostgreSQL, 서버 테스트(Testcontainers) |
| bats | | `bench/bypass` |

---

## 설치방법

배포본으로 설치하는 방법(평소)과 소스에서 빌드하는 방법(개발)이 있습니다. **노드에는 리포지토리도 빌드 도구도 필요 없습니다.**

```
① 중앙 서버 (Docker)  ──  ② 대시보드 (S3 + CloudFront)  ──  ③ 노드 (get.sh 한 줄)  ──  ④ 영장 (대시보드)
```

### 1. 중앙 서버

서버와 PostgreSQL 을 Docker Compose 로 띄웁니다. EC2 전체 절차(GitHub Actions · SSM 연결 포함)는 [`deploy/ec2/README.md`](deploy/ec2/README.md) 에 있습니다.

- **기계**: 메모리 2 GiB 이상이 필요합니다. t3.micro(1 GiB)는 `.env` 에 `SERVER_MEMORY=640m` 을 넣고 스왑 2 GiB 를 둡니다. 공인 주소는 고정(Elastic IP)합니다.
- **포트**: `9090`(gRPC — 노드) · `8080`(HTTP — 대시보드). 22 는 필요 없습니다.

```sh
# 맥 — 사내 CA(처음 한 번)와 서버 인증서. 인자는 노드가 서버에 붙는 이름 · 주소 (결과는 .cache/pki)
deploy/pki/pki.sh ca
deploy/pki/pki.sh server <서버 공인 DNS 또는 IP>

# 서버 — /opt/session-warrant 에 세 가지를 두고 띄운다
#   compose.yaml  ← deploy/ec2/compose.yaml
#   .env          ← deploy/ec2/env.example 를 채워서 (0600)
#   pki/          ← ca.pem · ca.key · server.pem · server.key (키는 0600)
cd /opt/session-warrant && sudo docker compose up -d --wait
curl -s localhost:8080/actuator/health        # {"status":"UP"}
```

- `ca.key` 를 서버에 두는 이유: 등록 토큰으로 들어오는 노드의 인증서를 서버가 서명하기 때문입니다. 영장 서명 키와 같은 수준으로 관리합니다.
- **계정**: 대시보드 회원가입(이메일 · 비밀번호)으로 만듭니다. 관리자 셀프 가입은 `.env` 의 `WARRANT_DEV_SIGNUP_ADMIN=false` 로 끄고,
  관리자는 설정 계정 `WARRANT_DEV_ACCOUNTS_<n>_{EMAIL,PASSWORD}` 로 둡니다. 역할(`_ROLES_0=REQUESTER` 등)을 적지 않으면 신청 · 승인 · 감사 권한을 모두 받습니다.
  **자기 신청 · 자기 키는 본인이 승인할 수 없으므로 관리자는 둘 이상** 두어야 합니다.
- GitHub Actions 를 한 번 연결해 두면, `main` 에 머지할 때마다 `.github/workflows/server-deploy.yml` 이 테스트 → 이미지(GHCR) → 서버 교체까지 수행합니다.

### 2. 대시보드

대시보드는 별도 저장소 `session-warrant-web`(React)입니다. `main` 머지 → 빌드 → S3 업로드 → CloudFront 무효화 순으로 배포됩니다.
CloudFront 는 기본 경로를 S3 로, **`/api/*` 를 서버 `:8080` 으로** 넘깁니다(캐시 끔 · 쿠키 · 헤더 전달). 화면과 API 가 같은 주소라 로그인 쿠키가 그대로 통합니다.
승인 큐 · 영장 · SSH 키 · 감사 기록은 SSE(`/api/changes/stream` · `/api/audit/stream`)로 **새로고침 없이** 갱신됩니다. 설정 방법은 해당 저장소의 README 에 있습니다.

### 3. 노드 등록 (warrantd)

노드 조건은 위 [요구사항](#노드-warrantd-구동-서버)을 따릅니다(x86_64 · aarch64, Ubuntu 24.04 / 26.04 등). 노드는 서버의 `9090` 에만 접속할 수 있으면 됩니다.

**① 관리자 — 등록 토큰 발급** (30분 · 1회용. `hostname` 을 지정하면 그 노드만 쓸 수 있습니다)

```sh
curl -u <관리자 이메일>:<암호> -X POST http://<서버>:8080/api/nodes/join-tokens
#  → {"token":"swj_…","caPin":"sha256:…","expiresAt":…,"command":"curl … | sudo sh -s -- -join … -token … -ca-pin …"}
```

**② 노드 — 응답의 `command` 를 그대로 실행** (`--ssh-keys` 를 붙이면 대시보드에 등록한 영장 키로 접속할 수 있습니다)

```sh
curl -fsSL https://github.com/session-warrant/session-warrant/releases/latest/download/get.sh \
  | sudo sh -s -- -join <서버>:9090 -token swj_… -ca-pin sha256:… --ssh-keys
```

`get.sh` 가 하는 일:
1. 노드 아키텍처에 맞는 Release 묶음을 받아 `SHA256SUMS` 로 확인하고 `/opt/session-warrant` 에 풉니다.
2. 커널 `lsm=` 에 `bpf` 가 없으면 켜고 멈춥니다 → **`sudo reboot` 후 같은 명령을 다시 실행**합니다. 이때까지 토큰은 쓰이지 않습니다.
3. 노드에서 개인키 · CSR 을 만들고, 서버 CA 지문이 `-ca-pin` 과 일치할 때만 토큰을 보내 노드 인증서를 받습니다. **개인키는 노드 밖으로 나가지 않습니다.**
4. warrantd 를 설치하고 실행합니다(BPF 훅 19개 · bpffs pin · `Before=ssh.service`).
5. `/etc/pam.d/sshd` 에 `pam_warrant.so` 줄을, `--ssh-keys` 를 붙였다면 sshd `AuthorizedKeysCommand` 를 넣습니다. 둘 다 **10분 원복 타이머**가 함께 걸립니다.
6. 상태 표(`warrantd-setup --check`)를 출력합니다.

**③ 확정 — 지금 셸은 닫지 말고, 새 터미널에서 로그인이 되는지 확인한 뒤**

```sh
sudo warrantd-setup --confirm-pam
sudo warrantd-setup --confirm-ssh-keys        # --ssh-keys 를 켰을 때
```

10분 안에 확정하지 않으면 PAM 줄과 ssh 키 설정이 자동으로 빠집니다(warrantd 는 계속 동작합니다). 설정이 잘못되어도 서버에 잠기지 않게 하는 장치입니다.

| 작업 | 명령 (노드) |
|---|---|
| 상태 | `sudo warrantd-setup --check` · `sudo journalctl -u warrantd -o cat` |
| 업데이트 | `curl -fsSL …/releases/latest/download/get.sh \| sudo sh -s -- --no-pam --ssh-keys` — 토큰 없이 실행합니다. 인증서와 PAM 줄은 그대로 유지됩니다 |
| 제거 | `sudo warrantd-setup --uninstall` — PAM 줄과 ssh 키 설정까지 지웁니다. 훅은 재부팅해야 떨어집니다 |

서버에 CA 키를 두지 않는 경우에는 맥에서 `deploy/pki/pki.sh bundle <노드 hostname> --upstream <서버>:9090` 으로 꾸러미를 만들어
`get.sh <꾸러미>.tar.gz` 로 설치합니다. 자세한 내용은 [`deploy/README.md`](deploy/README.md) 에 있습니다.

### 4. 영장 발급 (대시보드)

노드에 `--ssh-keys` 가 켜져 있으면 노드에서 따로 할 일이 없습니다.

1. **신청자** — 「내 SSH 키」에 공개키(`~/.ssh/id_ed25519.pub` 한 줄)를 넣습니다 → **다른 관리자가 승인**해야 쓸 수 있습니다. 한 키는 한 사람에게만 등록됩니다.
2. **신청자** — 「영장 신청」에서 대상 노드 · **로그인 계정**(Ubuntu `ubuntu`, Amazon Linux `ec2-user`) · 사유 · 기간 · 모드 · 실행 / 쓰기 / 네트워크 허용을 고릅니다.
   승인된 키가 없으면 신청할 수 없습니다. 쓰기 경로는 노드에 실제로 있어야 합니다(없으면 「노드 거부」).
3. **다른 관리자** — 「승인 큐」에서 승인하면 서버가 서명해 노드로 보내고 「노드 적용」이 표시됩니다. 자기 신청은 본인이 승인할 수 없습니다.
4. `ssh <로그인 계정>@<노드>` 로 접속합니다. 그 세션의 실행 · 쓰기 · 접속이 영장 번호와 함께 「감사 검색」에 남습니다.
   회수는 열린 세션에도 즉시 적용되고, 연장도 같은 승인 큐를 거칩니다.

세션은 **로그인 계정과 SSH 키 지문**이 모두 맞아야 영장을 받습니다. 영장 없이 들어온 접속(기존 `authorized_keys` · EC2 Instance Connect)은
막지 않고 「접속 현황」에 `NO_WARRANT`(그 계정에 영장 없음) · `KEY_MISMATCH`(영장은 있지만 다른 키)로 기록합니다.
**확인**: 노드에 아무 방법으로나 로그인해 보고 「접속 현황」에 한 줄이 뜨면 전체 경로가 동작하는 것입니다.

---

### 소스에서 빌드 (개발)

#### 환경 확인과 BPF LSM

```sh
./deploy/bootstrap.sh              # 커널 · BTF · lsm=bpf · 툴체인 확인
./deploy/bootstrap.sh --install    # 부족한 것 설치
sudo ./deploy/enable-bpf-lsm.sh    # lsm= 에 ,bpf 추가 → 재부팅
cat /sys/kernel/security/lsm       # bpf 가 보여야 한다
```

`enable-bpf-lsm.sh` 는 **현재 켜져 있는 목록에 `,bpf` 만 덧붙입니다.** `lsm=bpf` 만 단독으로 넣으면 AppArmor 가
빠지면서 부팅이 깨질 수 있습니다.

#### 서버 (로컬)

```sh
cd server
docker compose -f compose.yaml up -d --wait   # PostgreSQL 18 (호스트 5433)
./gradlew bootRun                             # HTTP :8080 · gRPC :9090. Flyway 가 스키마를 만든다
# 또는 서버까지 컨테이너로 — bootRun 과 동시에 띄울 수 없다
docker compose -f compose.yaml --profile server up -d --build --wait
```

`dev` 프로필은 설정 파일 계정 · 회원가입, `mtls` 는 노드 gRPC 를 mTLS 로, `oidc` 는 Keycloak 로그인을 씁니다.
대시보드는 `session-warrant-web` 에서 `npm run dev` 로 띄웁니다. Vite 가 `/api` 를 `:8080` 으로 넘깁니다.

#### warrantd (빌드해서 설치)

```sh
make -C bpf warrant.bpf.o && make -C pam
(cd agent && go build -o ../.cache/bin/warrantd ./cmd/warrantd)
sudo deploy/systemd/install.sh --check        # 커널(lsm=bpf) · 설치 · 중앙 · PAM · 부팅 순서
sudo deploy/systemd/install.sh -upstream <중앙 호스트>:9090 \
  -tls-cert <노드>.pem -tls-key <노드>.key -tls-ca ca.pem -trust-key <key_id>.pem --pam
sudo deploy/systemd/install.sh --confirm-pam  # 새 접속으로 로그인을 확인한 뒤
```

- `warrantd.service` 는 `Type=notify` · `Before=ssh.service` 입니다. PAM 소켓을 연 뒤에 sshd 가 뜨므로 부팅 직후 세션도 태그됩니다.
- 맵과 링크는 `/sys/fs/bpf/warrant` 에 pin 됩니다. warrantd 를 재시작해도 태그가 유지되고 훅이 두 번 붙지 않습니다.
  **새 BPF 오브젝트는 재부팅해야 적용됩니다.**
- 나머지 인자는 `/etc/default/warrantd` 의 `WARRANTD_ARGS` 로 들어갑니다.
- 중앙 서명 공개키는 `/etc/warrantd/keys/<key_id>.pem`(Ed25519 PKIX `PUBLIC KEY` PEM)에 둡니다. 키가 없으면 영장 push 를 구독하지 않습니다.
- **중앙 서버 없이 시험**할 때는 `/etc/warrantd/warrants.json` 에 `proto/warrant.proto` 의 `Warrant` 를 JSON 배열로 적습니다
  ([예시](deploy/systemd/warrants.example.json)). 시작할 때 한 번 읽으므로 고친 뒤 `sudo systemctl restart warrantd` 를 실행합니다. 서명이 없으므로 시험용입니다.

#### PAM 을 직접 넣고 빼기 (시험용)

`install.sh --pam`(그리고 `get.sh` 기본값)은 Debian 계열에서는 `common-session` 의 `pam_motd` 뒤(로그인 MOTD 스크립트가
영장 판정에 섞이지 않도록), RHEL 계열에서는 `session include password-auth` 뒤에 줄을 넣습니다. 로그아웃 때 Ubuntu `~/.bash_logout` 이 실행하는
`clear_console` 은 로그인 셸과 함께 기본으로 실행이 허용됩니다.

> ⚠ `/etc/pam.d/sshd` 를 잘못 건드리면 SSH 로 들어갈 수 없습니다. **콘솔 접근이나 원복 경로를 먼저 확보하세요.**

```sh
sudo systemd-run --unit=pam-deadman --on-active=10min /usr/bin/make -C $PWD/pam disable   # 10분 뒤 자동 원복
sudo I_CAN_RECOVER=1 make -C pam enable-sshd TEST_SOCK=/run/warrantd/pam.sock
sudo systemctl stop pam-deadman.timer          # 다른 터미널에서 새 로그인이 되면
sudo make -C pam test-detached TEST_SOCK=/run/warrantd/pam.sock   # PAM 없이 무영장 세션 한 건 흉내
sudo make -C pam disable                       # 빼기
```

#### 테스트

```sh
cd server && ./gradlew test                    # Docker 필요 (Testcontainers)
cd agent && go test -race ./...                # 리눅스. 맥에서는 GOOS=linux go vet ./...
make -C bpf test                               # 커널 판정 하네스 (BPF LSM 필요, 안에서 sudo)
sudo bpf/vsession.sh                           # 진짜 session-N.scope 에서 세 모드 교차 확인
cd bench/bypass && make && sudo make test      # §04 우회 경로 표 (bats)
```

---
