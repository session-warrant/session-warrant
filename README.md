# Session Warrant [2026 건국대학교 컴퓨터공학부 졸업 프로젝트]

**한국어** | [English](README.en.md)

**eBPF를 이용한 SSH 접근 통제**

대시보드 : https://d1y7dxdg7ui64.cloudfront.net/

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

**노드에는 리포지토리도 빌드 도구도 필요 없습니다.** 중앙 서버와 대시보드가 떠 있다면 노드는 세 단계로 붙습니다.

1. **관리자** — 대시보드 사이드바 「노드 추가」 → 「발급」 → 설치 한 줄을 복사합니다.
2. **노드** — 복사한 줄을 붙여 넣습니다.
   ```sh
   curl -fsSL https://github.com/session-warrant/session-warrant/releases/latest/download/get.sh \
     | sudo sh -s -- -join <서버>:9090 -token swj_… -ca-pin sha256:… --ssh-keys
   ```
   커널에 BPF LSM 이 꺼져 있으면 켜고 멈춥니다. `sudo reboot` 후 같은 줄을 다시 붙여 넣습니다.
3. **노드** — 지금 셸을 닫지 말고, 새 터미널에서 로그인이 되는지 확인한 뒤 확정합니다. 10분 안에 확정하지 않으면 설정이 자동으로 원래대로 돌아갑니다.
   ```sh
   sudo warrantd-setup --confirm-pam && sudo warrantd-setup --confirm-ssh-keys
   ```

그다음은 대시보드에서 진행합니다: 「내 SSH 키」 등록 → 다른 관리자 승인 → 「영장 신청」(대상 노드 · 로그인 계정) → 다른 관리자 승인 → `ssh <로그인 계정>@<노드>`.

| 더 보기 | 문서 |
|---|---|
| 중앙 서버 · 대시보드 배포 (EC2 · Docker · GitHub Actions · S3 + CloudFront) · 계정 | [`deploy/ec2/README.md`](deploy/ec2/README.md) |
| 노드 업데이트 · 제거 · 꾸러미 설치 · `get.sh` 상세 · `--ssh-keys` | [`deploy/README.md`](deploy/README.md) |
| 소스에서 빌드해 설치 · 테스트 · PAM 수동 시험 | [`deploy/README.md`](deploy/README.md) |
