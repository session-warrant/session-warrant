# Session Warrant

**한국어** | [English](README.en.md)

**범위와 기한이 정해진 SSH 접근을, 셸이 아니라 커널이 집행한다.**

## 목차

- [프로젝트 개요](#프로젝트-개요)
- [목적](#목적)
- [기존 연구와의 차이](#기존-연구와의-차이)
- [기술 상세](#기술-상세)
- [기술 스택](#기술-스택)
- [요구사항](#요구사항)
- [설치방법](#설치방법)
- [문서](#문서)

---

## 프로젝트 개요

Session Warrant 는 모든 SSH 세션에 **영장(warrant)** 을 붙인다. 누가, 왜, 언제까지,
무엇을 할 수 있는지가 담긴다. 영장은 리눅스 커널 안의 **eBPF LSM 훅**이 집행하므로
`sudo` · `su` · `nohup` · 백그라운드 작업을 거쳐도 세션을 따라가고, 세션이 열려 있는
동안에도 기한이 되면 바로 만료된다.

게이트웨이형 SSH 접근제어(Teleport · StrongDM · Boundary 등)는 문을 통제한다.
Session Warrant 는 **문을 통과한 다음**을 통제한다. 경쟁이 아니라 보완이다.

### 핵심 특징

- **커널이 집행한다.** DAC 권한 검사 뒤에 LSM 훅이 판정하므로 uid 0 도 영장 밖으로 나가지 못한다.
- **표식이 세션을 따라간다.** 세션 cgroup 과 fork 체인 두 겹에 붙어 `sudo` · `su` · `nohup` 을 거쳐도 떨어지지 않는다.
- **만료가 열린 세션 안에서 발효된다.** 타이머 없이 매 판정마다 시각을 비교한다. 취소는 한 바이트다.
- **판정 중에 유저 공간으로 올라가지 않는다.** 중앙 서버나 노드 에이전트가 죽어도 이미 발급된 영장의 집행은 계속된다.
- **영장 없는 접속을 잡아낸다.** 게이트웨이를 우회한 로그인이 사람 · 키 · 출발지와 함께 기록된다.
- **신청부터 접속까지 대시보드에서 끝난다.** SSH 키 등록 → 관리자 승인 → 영장 신청 → 다른 사람의 승인 → 접속. 노드의 `authorized_keys` 를 손대지 않는다(`--ssh-keys`).
- **감사 → 드라이런 → 강제로 나눠 도입한다.** 감사는 재부팅 없이 시작하고, 쌓인 데이터를 근거로 강제를 켠다.
- **싸다.** 읽기는 통제하지 않고 쓰기 비트 한 줄로 거르므로, 쓰기 포화 조건에서도 `file_open` 비용이 1% 미만이다.

---

## 목적

게이트웨이가 구조적으로 못 하는 세 가지를 호스트에서 한다.

| 게이트웨이의 한계 | 호스트에서 |
|---|---|
| **우회된다.** `authorized_keys` 에 직접 넣은 키 하나, 비상 경로 하나면 게이트웨이를 거치지 않는다 | 영장 없는 세션을 호스트가 잡아낸다 |
| **세션 안이 안 보인다.** 셸을 넘긴 뒤의 `scp` · 포트 포워딩 · 비대화형 명령은 프로토콜 층 밖이다 | `exec` · `connect` · 파일 쓰기를 시스템 호출마다 판정한다 |
| **귀속이 무너진다.** 모두 `ec2-user` 로 들어와 `sudo` 하면 커널에는 uid 0 만 남는다 | 모든 행위에 사람 이름이 붙는다. 컨테이너 안까지 |

정직하게 말하면 이 제품은 root 를 *없애지* 않는다. **root 가 하는 일에 사유와 기한을 붙인다.**
커널 익스플로잇이나 장악된 부팅 경로 앞에서는 무의미하다. 대신 정상 경로로 들어온 사람이
승인받은 범위를 벗어나는 것을 막고, 그 기록을 위조하기 어렵게 만든다.

### 영장의 모습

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

같은 내용을 `rbash` 나 `sudoers` 로 흉내 낼 수 있지만, 그건 세션 안에서 우회된다.
영장은 LSM 훅이 집행하므로 세션 안에서 뒤집을 수 없다.

### 사용자에게 보이는 모습

영장: `/app` 아래 쓰기, 2시간.

```
[14:03] $ vi /app/config.yml        → 저장됨              /app 디렉터리 inode 아래
[14:05] $ sudo vi /etc/nginx.conf   → :w 실패             uid 0 도 소용없다: DAC 다음에 LSM
[14:12] $ curl https://evil.sh      → connect: EPERM      영장에 없는 아웃바운드
[14:20] $ nohup ./deploy.sh &       → 실행됨              표식이 자식을 따라간다
[16:00] 만료                         → 쓰기 · 아웃바운드 거부, 셸은 그대로
```

오류는 평범한 `Permission denied` 다. 만료의 기본값은 종료가 아니라 **강등**이다 —
권한은 죽고 세션과 작업은 산다. 종료 · 유예는 영장마다 고를 수 있다.

영장마다 모드를 고른다. **감사**는 거부를 기록만 하고(`WOULD_DENY`), **드라이런**은 정책을 얹어 차단 여부를
미리 보고, **강제**는 실제로 막는다. 감사 모드만으로도 「영장 없이 들어온 접속이 하루 몇 건인가」와
「조직 전체 SSH 접속 현황」이 나온다 — 재부팅 없이 감사로 시작해, 쌓인 데이터를 근거로 강제를 켠다.

---

## 기존 연구와의 차이

한 줄로: **접속만 통제하던 것을, 접속한 뒤 root 가 하는 일까지 다른 사람의 승인과 기한 안에 묶는다.**

### 이미 있는 것

| 갈래 | 대표 | 하는 일 | 여기서 다른 점 |
|---|---|---|---|
| 게이트웨이형 SSH 접근제어 | Teleport · StrongDM · Boundary | 접속 시점의 인증 · 승인 · 세션 기록. Teleport 의 Enhanced Session Recording 은 BPF 로 세션의 명령 · 네트워크를 **기록**한다 (차단은 하지 않는다. 네트워크만 막던 Restricted Sessions 는 v15 에서 제거됐다) | 접속 뒤의 시스템 호출을 하나씩 판정한다 |
| 런타임 보안 | Falco · Tetragon | eBPF 로 감시 · 차단. 정책 단위는 워크로드(컨테이너 · 바이너리 · pod 레이블) | 정책 단위가 **사람의 세션**이고, 사유 · 기한 · 승인자가 붙는다 |
| 명령 단위 권한 관리 | sudo · BeyondTrust EPM-UL(`pbrun`) | 명령을 실행할 때 허용 여부를 보고 키 입력을 기록한다 | 커널이 판정하므로 허용된 명령 *안에서* 하는 일까지 본다 |
| eBPF LSM 격리 연구 | BPFBox(CCSW'20) · BPFContain(2021) · OAMAC(2026) | 프로세스 · 컨테이너 · 실행 출처 단위로 가둔다 | 사람 · 세션 · 기한 · 승인 개념이 있다 |
| 클라우드 IAM 분석 | PMapper · Cloudsplaining | 권한 둘을 같이 주면 생기는 권한 상승 경로를 찾는다 | 같은 생각을 호스트 정책(실행 × 쓰기)에 적용했다 — 정책 lint |

### 가장 가까운 작업: ssh-probe (Fournier, SSTIC 2021)

SSH 세션을 pid 계보로 따라가며 root 까지 제한하고, OTP 로 세션 · 범위 · 시간을 한정한 임시 권한을 준다.
**세션 단위 eBPF 통제는 이 작업이 먼저 보였다.** Session Warrant 는 그 논문이 한계와 향후 과제로 남긴 것을
구현하고, 그 위에 조직의 승인 모델을 얹는다.

| | ssh-probe | Session Warrant |
|---|---|---|
| 집행 지점 | kprobe + `bpf_override_return` — 커널 빌드 옵션(`CONFIG_BPF_KPROBE_OVERRIDE`)이 있어야 막을 수 있고, 시스템 호출 입구에서 사용자 메모리의 인자를 본다 | eBPF LSM 훅 — 커널이 확정한 객체(inode)로 판정한다. 논문이 향후 과제로 꼽은 KRSI 가 이것이다 |
| 세션 추적 | pid 계보 한 겹 | 세션 cgroup + fork 체인 두 겹 |
| 권한을 넓히는 법 | 본인이 OTP 를 넣어 스스로 연다 | **다른 사람이 승인해야 열린다.** 본인 승인은 서버가 거부하고, 사유 · 기한 · 승인자가 계보로 남는다 |
| 정책이 오는 곳 | 노드의 로컬 YAML, 사용자별 | 중앙이 영장마다 서명해 내려보내고 노드가 서명을 검증한다. 노드에서 고쳐 넓힐 수 없다 |
| 위임(cron · systemd · docker) | 한계로 명시. 임시로 docker 클라이언트 · `/etc/crontab` 을 막으라고 권한다 | 같은 구멍을 규칙으로 만든다 — 커널이 실행 허용 목록 · 위임 소켓(`AF_UNIX` 의 systemd · D-Bus · docker · containerd) · 쓰기 규칙(spool 포함)을 판정하고, 정책 등록 때 lint 가 위임 바이너리 + 그 설정 쓰기 조합을 거부한다. 이번 학기는 감사 모드라 커널은 기록만 하고, D-Bus 승계는 Phase 2 다 ([알려진 구멍](#알려진-구멍)) |
| 통제를 끄려는 root | 다루지 않는다 | 자기보호 — 에이전트 종료 · BPF 내리기 · 모듈 적재 등을 커널이 막는다 |
| 게이트웨이 우회 접속 | 프로필이 있는 사용자만 다룬다 | 영장 없는 접속을 사람 · 키 · 출발지와 함께 기록한다 |
| 성능 근거 | 수치 없음 | 쓰기 포화 조건에서 `file_open` 비용 1% 미만 ([실험 기록](docs/experiments.md)) |

### 새로 주장하지 않는 것

- 세션 단위 eBPF 통제 자체 — ssh-probe 가 먼저다.
- 위임으로 세션 밖으로 새는 문제 — ssh-probe 가 한계로 적었다. 여기서는 그 대응을 자동 검사와 커널 규칙으로 만들었다.
- 권한 조합의 정적 검사 — 클라우드 IAM 쪽에 이미 있다. 호스트 정책에 옮겨 온 것이다.

위 비교는 공개된 문서와 논문을 읽고 정리한 것이다. ssh-probe 를 직접 우회해 보는 실험은 하지 않았다.

<details>
<summary>참고 자료</summary>

- G. Fournier, "Monitoring and protecting SSH sessions with eBPF", SSTIC 2021 — [논문](https://www.sstic.org/media/SSTIC2021/SSTIC-actes/monitoring_and_protecting_ssh_sessions_with_ebpf/SSTIC2021-Article-monitoring_and_protecting_ssh_sessions_with_ebpf-fournier.pdf) · [ssh-probe](https://github.com/Gui774ume/ssh-probe)
- Teleport — [Enhanced Session Recording](https://goteleport.com/docs/enroll-resources/server-access/guides/bpf-session-recording/) · [Restricted Sessions (14.x, 15 에서 제거)](https://goteleport.com/docusaurus/ver/14.x/enroll-resources/server-access/guides/restricted-session)
- Tetragon — [Enforcement](https://tetragon.cilium.io/docs/concepts/enforcement/) · [K8s Policy Filtering](https://tetragon.cilium.io/docs/concepts/tracing-policy/k8s-filtering/)
- W. Findlay et al., [BPFBox (CCSW 2020)](https://people.scs.carleton.ca/~soma/pubs/findlay-ccsw2020.pdf) · [BPFContain (arXiv 2102.06972)](https://arxiv.org/abs/2102.06972)
- [OAMAC (arXiv 2601.14021)](https://arxiv.org/html/2601.14021v1)
- [BeyondTrust EPM-UL](https://docs.beyondtrust.com/epm-ul/docs/epm-ul-overview)
- IAM 권한 상승 경로 — [Unit 42 IAM-Deescalate (PMapper · Cloudsplaining 비교)](https://unit42.paloaltonetworks.com/iam-deescalate/) · [pathfinding.cloud](https://securitylabs.datadoghq.com/articles/introducing-pathfinding.cloud/)

</details>

---

## 기술 상세

흐름별 상세(그림 · 단계 · 이유 · 코드 위치)는 [`docs/flows.md`](docs/flows.md) 에 있다.

### 아키텍처 — 세 평면

중앙은 영장을 발급하고, 노드의 `warrantd` 는 그것을 커널 맵에 옮겨 적고 SSH 세션에 붙인다.
**커널은 그 맵만 보고 판정한다. 판정 시점에 유저 공간으로 올라가는 왕복이 없다.**
중앙이 끊겨도, `warrantd` 가 죽어도 이미 맵에 있는 영장은 계속 집행되고 만료된다.

![Session Warrant 목표 아키텍처](docs/architecture.ko.png)

*목표 아키텍처. 원본: [`docs/architecture.drawio`](docs/architecture.drawio) (draw.io 로 연다).*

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

| 구성 요소 | 언어 | 역할 |
|---|---|---|
| 중앙 서버 (`server/`) | Java / Spring Boot | 승인 · 신원 · 영장 서명 · 감사 저장 · 노드로 gRPC push |
| `warrantd` (`agent/`) | Go | BPF 를 올려 훅에 붙이고 bpffs 에 pin. 영장 서명 검증, 정책 컴파일(경로 → `(dev, ino)`, CIDR → LPM), 세션 결속(계정 + SSH 키 지문), ringbuf 소비, 감사 업로드 |
| `pam_warrant.so` (`pam/`) | C | sshd PAM session 단계, `pam_systemd.so` 뒤. `XDG_SESSION_ID` → `session-N.scope` cgroup id 를 구해 계정 · 출발지 · `SSH_AUTH_INFO_0` 과 함께 warrantd 로 보낸다. 기다리지 않고, 실패해도 로그인을 막지 않는다 |
| BPF 프로그램 (`bpf/`) | C | 실행 · 쓰기 · 아웃바운드 · 자기보호 LSM 훅, fork 전파, 공유 판정 함수 |
| 대시보드 (별도 저장소 `session-warrant-web`) | TypeScript / React | 서버 API 를 읽는다. 영장 · 승인 · 접속 현황 · 무영장 세션 · 유실 구간 · 감사 검색, SSE 로 실시간 |

### 표식 — 두 겹

제품의 성립 여부는 질문 하나에 달려 있다: 표식이 `sudo` · `su` · `nohup` · 백그라운드를 거쳐도 남는가.
그래서 두 번 붙인다.

1. **cgroup.** systemd-logind 가 SSH 로그인마다 `session-N.scope` 를 만든다. 영장을 그 cgroup id 에
   건다. 훅에서 `bpf_get_current_cgroup_id()` 한 번이면 찾고, uid 와 무관하다.
   세션 번호가 아니라 cgroup id 인 이유: `XDG_SESSION_ID` 는 재사용된다 — 세션 번호에 걸면 다음 세션이 남의 영장을 물려받는다.
2. **fork 전파.** `sched_process_fork` 에서 부모의 표식을 자식의 task storage 에 복사한다.
   프로세스가 cgroup 을 벗어나는 경우를 덮는다.

| 세션에서 한 일 | cgroup | fork 체인 | 표식 |
|---|---|---|---|
| `nohup` · `setsid` · `&` · `sudo` · `su` | 유지 | 유지 | **유지** |
| `systemd-run --scope` | 바뀜 | 유지 | **유지 (2차)** |
| `systemd-run` · `systemctl start` · `at` · `cron` · `docker exec` | 바뀜 | 끊김 | 끊김 |

마지막 줄은 다른 데몬에게 일을 넘기는 위임이다. 정책으로 막는다 — 실행 허용 목록이 그 바이너리를
거부하고, `socket_connect` 가 systemd · D-Bus · `docker.sock` 으로 가는 `AF_UNIX` 를 끊는다.
D-Bus 시그널로 영장을 승계하는 완전한 봉쇄는 Phase 2 다.

### 판정 경로

```
시스템 호출 → (DAC 통과 뒤) LSM 훅
① active_flag                     ── 영장이 하나도 없다 ──▶ 통과
② cgroup_warrant[내 cgroup]
③ 없으면 task_warrant[나]          ── 관리 대상 아님 ─────▶ 통과
④ warrants[warrant_id]
⑤ 취소 · 만료                      ── 만료 ──────────────▶ 강등 규칙으로 판정
⑥ rule_exec · rule_write · rule_net
⑦ 감사 레코드 → ringbuf             차단은 전건, 허용은 실행 · 접속만
⑧ mode == ENFORCE && 거부 → -EPERM  감사 · 드라이런은 기록만
```

- **만료는 커널 안에서 발효된다.** 매 판정마다 `bpf_ktime_get_boot_ns()` 와 `expires_ns` 를 비교한다.
  타이머도, 프로세스 순회도 없다. 취소는 한 바이트(`revoked = 1`)다.
- **읽기는 통제하지 않는다.** `file_open` 은 `f_mode & FMODE_WRITE` 한 줄로 읽기를 거른다.
  그 대가는 아웃바운드 기본 차단으로 치른다 — 읽을 수는 있어도 밖으로 내보내지 못한다.
- **감사와 강제가 판정 함수 하나를 공유한다.** 모드는 ⑧ 에서만 갈린다. `kprobe/security_*` 미러가
  같은 함수를 다시 불러 LSM 판정과 대조한다. 「감사에서는 안 걸렸는데 강제로 켜니 막히더라」가
  구조적으로 생기지 않는다.

### 영장이 노드에 붙는 과정

```
중앙 Subscribe 스트림: 활성 영장 전부 → ResyncComplete → 이후 변경분
   ▼
warrantd: Ed25519 서명 검증 (받은 바이트 그대로)
       → 대상 호스트 · 만료 · revision 검사
       → 정책 컴파일 → 규칙 맵 → 영장 맵 → active_flag
   ▼
SSH 로그인 → pam_warrant.so → warrantd: 계정 + 키 지문이 맞는 영장 → cgroup 태그
```

- 같은 영장은 **revision 이 올라갈 때만** 바뀐다. 연장 · 취소는 새 revision 으로 온다.
- 서버 목록에서 빠진 영장은 **지우지 않고 취소**한다. 지우면 이미 붙은 세션이 「관리 대상 아님」으로 풀린다.
- 검증된 영장이 서버가 말한 수보다 적으면(대개 키 불일치) 정리를 건너뛴다. 설정 실수 하나로 멀쩡한 영장이 다 취소되지 않게.
- **노드는 적용 결과를 보고한다.** 커널에 올렸는지, 못 올렸으면 왜인지(예: 정책 경로가 노드에 없음)가 대시보드 승인 큐에 「노드 적용」 · 「노드 거부」로 뜬다.
- **`--ssh-keys` 를 켜면 영장의 키가 곧 접속 허가다.** sshd `AuthorizedKeysCommand` 가 warrantd 에 「이 계정에 이 키로 들어와도 되나」를 묻고, 유효한 영장에 든 키만 허가한다. 회수 · 만료되면 새 접속이 거부된다. 기존 `authorized_keys` 와 EC2 Instance Connect 는 그대로 통한다(무영장 세션으로 기록).

### 커널 맵

| 맵 | 종류 | 키 → 값 | 역할 |
|---|---|---|---|
| `active_flag` | `PERCPU_ARRAY` | `0 → u8` | 영장이 없으면 모든 훅이 즉시 통과 |
| `cgroup_warrant` | `HASH` | `cgroup_id → warrant_id` | 1차 결속 |
| `task_warrant` | `TASK_STORAGE` | `task → warrant_id` | 2차 결속, fork 때 복사 |
| `warrants` | `HASH` | `warrant_id → struct warrant` | 만료 · 주체 · 정책 · 취소 · 모드 · 만료 시 동작 |
| `rule_exec` | `HASH` | `(policy, dev, ino) → u8` | 실행 허용 바이너리 |
| `rule_write` | `HASH` | `(policy, dev, ino) → {effect, recursive}` | 쓰기 규칙. 최장 일치, 금지 우선 |
| `rule_net` | `LPM_TRIE` | `(policy, CIDR) → {proto, port}` | 허용 아웃바운드 |
| `events` | `RINGBUF` | → 감사 레코드 | `(cpu, cpu_seq)` 가 건너뛰면 유실 구간으로 드러낸다 |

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

### 자기보호

「root 보다 강한 경계」는 root 가 그 경계를 끌 수 없어야만 성립한다. 영장 세션 안에서 다음을 막는다.
정책이 아니라 제품이 강제로 넣는 규칙이라 영장 작성자가 실수로도 열 수 없다.

`lsm/bpf` · `task_kill` · `sb_umount` · `ptrace_access_check` · `kernel_module_request` 훅 5개 +
warrantd 자기 디렉터리(`/var/lib/warrantd` · `/run/warrantd` · `/etc/warrantd`) 쓰기 금지.

### 장애 시 동작

집행 경로(커널)는 **단단하게**, 발급 경로(PAM · 중앙)는 **느슨하게** 실패한다. 의도한 비대칭이다.

| 상황 | 동작 |
|---|---|
| 중앙 서버 단절 | 맵에 있는 영장은 계속 집행. 새 발급만 멈춘다. 감사는 쌓였다가 재연결 뒤 재전송 |
| `warrantd` 죽음 | BPF 는 bpffs 에 pin 되어 집행 · 만료 · 취소가 계속된다. systemd 가 1초 뒤 재시작 |
| PAM 이 warrantd 에 못 붙음 | **로그인 허용.** fail-close 면 장애 때 아무도 못 들어간다 |
| `--ssh-keys` 인데 warrantd 죽음 | 영장 키로는 새 접속 불가. `authorized_keys` · 콘솔(EC2 Instance Connect)은 그대로 — 고치러 들어갈 길이 남는다 |
| LSM 훅 하나 부착 실패 | warrantd 가 뜨지 않는다. 자기보호가 빠진 채 도는 게 제일 위험하다 |

### 알려진 구멍

넷 다 감사 모드에서는 기록되고, `bench/bypass/known_holes.bats` 에 skip 사유와 함께 커밋돼 있다.
막지 못할 뿐 보이지 않는 건 아니다.

| 구멍 | 원인 | 답 |
|---|---|---|
| 만료 전에 열어 둔 쓰기 fd | `file_open` 은 열 때만 본다 | `on_expiry=terminate`, 또는 감사만 |
| connect 없는 UDP | `sendto` 는 `socket_connect` 를 안 탄다 | `lsm/socket_sendmsg` — 정책의 `inspect_udp` 로 켠다 |
| 다른 데몬에게 위임 | PID 1 · atd · containerd-shim 이 대신 fork | 실행 허용 목록 + 소켓 차단 + spool 차단. 정책 등록 때 lint 가 위임 바이너리 + 그 설정 쓰기 조합을 거부한다. D-Bus 승계는 Phase 2 |
| `kubectl exec` | 컨테이너 cgroup 에서 태어나 세션 scope 가 없다 | API 서버 감사 웹훅으로 다음 `runc exec` 에 결속. Phase 2 |

넷과 별개로 **멀티콜 바이너리**는 실행 허용의 단위를 뭉갠다. Ubuntu 26.04 는 `ls` · `cat` · `id` · `chmod` 등 coreutils 115개가
파일 하나(같은 inode)라서, `ls` 하나를 허용하면 나머지도 허용된다. 쓰기 · 접속 판정은 영향이 없고, 감사 기록에는 실행된 이름(경로)이 남는다.

### 리포지토리 구조

```
proto/    protobuf 스키마 — 커널 구조체 · 서버 엔티티 · 맵 값의 단일 원본
bpf/      C · BPF 프로그램 (vmlinux.h 는 생성물, 커밋 안 함). wtest.sh · vsession.sh 하네스
agent/    Go · warrantd (cmd/warrantd · internal/{loader,bpfmap,pamsock,policy,ringbuf,upstream,store})
pam/      C · pam_warrant.so (200줄 이내)
server/   Java · Spring Boot 중앙 서버
deploy/   bootstrap.sh · enable-bpf-lsm.sh · get.sh · systemd/ · pki/ · ec2/ · keycloak/
bench/    측정 하네스: overhead/(훅 오버헤드) · bypass/(우회 경로) · pamtiming/(PAM 타이밍) · inode/(inode 안정성) · serverload/(서버 부하)
docs/     기획 문서 · 실험 기록 · 흐름 문서 · 아키텍처 그림
```

각 디렉터리의 `README.md` 에 그 계층이 지켜야 할 제약이 적혀 있다.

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

- **언어가 넷인 것은 제약이다.** BPF 는 C 만 된다. PAM 은 sshd 주소 공간에 `dlopen` 되므로 Go 런타임을 넣을 수
  없다. 중앙은 Java 로 정해져 있다. 에이전트가 Rust 가 아니라 Go 인 이유는 성능이 아니라
  「막혔을 때 검색으로 풀리는가」다.
- **CO-RE.** 같은 `warrant.bpf.o` 가 커널 6.8 과 7.0 에서 그대로 올라간다. 노드에 커널 헤더나 clang 이 필요 없다.
- **서명은 protobuf 직렬화 바이트에 한다.** JSON 은 키 순서 · 공백 정규화 문제가 생긴다. Ed25519 는 JDK 내장.
- 버전은 고정이다. 올릴 때는 `CLAUDE.md` 의 확인 목록을 따른다.

---

## 요구사항

### 노드 (warrantd 가 도는 서버)

| 항목 | 요구 | 확인 |
|---|---|---|
| 커널 | Linux 5.15+ · BTF · BPF LSM. 기준 플랫폼은 Ubuntu 24.04 (6.8) · Ubuntu 26.04 (7.0) · Rocky 9 | `ls /sys/kernel/btf/vmlinux` |
| LSM 목록 | 부팅 파라미터 `lsm=` 에 `bpf` 포함 | `cat /sys/kernel/security/lsm` |
| cgroup | v2 (unified) | `stat -fc %T /sys/fs/cgroup` → `cgroup2fs` |
| 세션 | systemd-logind + `pam_systemd.so` (SSH 로그인마다 `session-N.scope`) | `systemctl status systemd-logind` |
| SSH | OpenSSH sshd, PAM 사용 (`UsePAM yes`) | |
| 권한 | root (BPF 로드 · bpffs pin · PAM 설정) | |

### 중앙 서버

| 항목 | 요구 |
|---|---|
| 메모리 | 2 GiB 이상 (1 GiB 는 `SERVER_MEMORY=640m` + 스왑 2 GiB) |
| 런타임 | Docker + Compose v2 (이미지는 GHCR `session-warrant-server`) |
| 포트 | `9090` 노드 gRPC(mTLS) · `8080` 대시보드 API (CloudFront 를 거쳐서) |

### 빌드 (소스에서 빌드할 때만)

| 도구 | 버전 | 쓰는 곳 |
|---|---|---|
| clang / LLVM | 18+ | `bpf/` |
| libbpf-dev · bpftool | 배포판 패키지 | `bpf/`, 하네스 |
| Go | 1.25+ | `agent/` |
| libpam0g-dev · gcc · make | 배포판 패키지 | `pam/` |
| JDK | 25 — **설치 안 해도 된다**, Gradle(foojay)이 받아 온다 | `server/` |
| Docker | Compose v2 | 로컬 PostgreSQL, 서버 테스트(Testcontainers) |
| bats | | `bench/bypass` |

`./deploy/bootstrap.sh` 가 위 항목을 표로 확인하고, `--install` 이 Ubuntu 22.04 / 24.04 에서 부족한 것을 설치한다.

- **BPF LSM 은 VM 보다 물리 장비에서 개발한다.** 부팅 파라미터와 커널 BTF 에 묶여 있어서, 가상화 층이 끼면
  「안 되는 게 커널 문제인지 가상화 문제인지」를 매번 의심하게 된다. 편집 · 컴파일은 VM 이어도 된다.
- 맥에서는 `server/` 와 `agent/internal/{upstream,store,pamsock,pb}` 만 빌드 · 테스트된다. 나머지는 리눅스 전용이다.

---

## 설치방법

배포본으로 설치하는 길(평소)과 소스에서 빌드하는 길(개발)이 있다. **노드에는 리포도 빌드 도구도 필요 없다.**

```
① 중앙 서버 (Docker)  ──  ② 대시보드 (S3 + CloudFront)  ──  ③ 노드 (get.sh 한 줄)  ──  ④ 영장 (대시보드)
```

### 1. 중앙 서버

서버 + PostgreSQL 을 Docker Compose 로 띄운다. EC2 전체 절차(GitHub Actions · SSM 연결 포함)는 [`deploy/ec2/README.md`](deploy/ec2/README.md).

- **기계**: 메모리 2 GiB 이상. t3.micro(1 GiB)는 `.env` 에 `SERVER_MEMORY=640m` + 스왑 2 GiB. 공인 주소는 고정(Elastic IP).
- **포트**: `9090`(gRPC — 노드) · `8080`(HTTP — 대시보드). 22 는 필요 없다.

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

- `ca.key` 가 서버로 가는 이유: 등록 토큰으로 들어오는 노드의 인증서를 서버가 서명한다. 영장 서명 키와 같은 급으로 다룬다.
- **계정**: 대시보드 회원가입(이메일 · 비밀번호)으로 만든다. 관리자 셀프 가입은 `.env` 의 `WARRANT_DEV_SIGNUP_ADMIN=false` 로 끄고,
  관리자는 설정 계정 `WARRANT_DEV_ACCOUNTS_<n>_{EMAIL,PASSWORD}` 로 둔다. 역할(`_ROLES_0=REQUESTER` 등)을 안 적으면 신청 · 승인 · 감사 셋 다 받는다.
  **자기 신청 · 자기 키는 자기가 승인하지 못하므로 관리자는 둘 이상** 둔다.
- GitHub Actions 를 한 번 연결해 두면 `main` 머지마다 `.github/workflows/server-deploy.yml` 이 테스트 → 이미지(GHCR) → 서버 교체까지 한다.

### 2. 대시보드

별도 저장소 `session-warrant-web`(React)이다. `main` 머지 → 빌드 → S3 업로드 → CloudFront 무효화.
CloudFront 는 기본 경로를 S3 로, **`/api/*` 를 서버 `:8080` 으로** 넘긴다(캐시 끔 · 쿠키 · 헤더 전달). 화면과 API 가 같은 주소라 로그인 쿠키가 그대로 통한다.
승인 큐 · 영장 · SSH 키 · 감사 기록은 SSE(`/api/changes/stream` · `/api/audit/stream`)로 **새로고침 없이** 따라간다. 설정은 그 저장소의 README.

### 3. 노드 등록 (warrantd)

조건은 아래 [요구사항](#노드-warrantd-가-도는-서버) — x86_64 · aarch64, Ubuntu 24.04 / 26.04 등. 노드는 서버 `9090` 에만 붙을 수 있으면 된다.

**① 관리자 — 등록 토큰 발급** (30분 · 한 번만. `hostname` 을 주면 그 노드만 쓸 수 있다)

```sh
curl -u <관리자 이메일>:<암호> -X POST http://<서버>:8080/api/nodes/join-tokens
#  → {"token":"swj_…","caPin":"sha256:…","expiresAt":…,"command":"curl … | sudo sh -s -- -join … -token … -ca-pin …"}
```

**② 노드 — 응답의 `command` 를 그대로** (`--ssh-keys` 를 붙이면 대시보드의 영장 키로 접속할 수 있다)

```sh
curl -fsSL https://github.com/session-warrant/session-warrant/releases/latest/download/get.sh \
  | sudo sh -s -- -join <서버>:9090 -token swj_… -ca-pin sha256:… --ssh-keys
```

`get.sh` 가 하는 일:
1. 노드 아키텍처의 Release 묶음을 받아 `SHA256SUMS` 로 확인하고 `/opt/session-warrant` 에 푼다.
2. 커널 `lsm=` 에 `bpf` 가 없으면 켜고 멈춘다 → **`sudo reboot` 뒤 같은 명령을 다시**. 토큰은 아직 쓰이지 않았다.
3. 노드에서 개인키 · CSR 을 만들고, 서버 CA 지문을 `-ca-pin` 과 맞춘 뒤에만 토큰을 보내 노드 인증서를 받는다. **개인키는 노드를 떠나지 않는다.**
4. warrantd 를 설치해 띄운다(BPF 훅 19개 · bpffs pin · `Before=ssh.service`).
5. `/etc/pam.d/sshd` 에 `pam_warrant.so` 줄을, `--ssh-keys` 면 sshd `AuthorizedKeysCommand` 를 넣는다 — 둘 다 **10분 원복 타이머**와 함께.
6. 상태 표(`warrantd-setup --check`)를 찍는다.

**③ 확정 — 지금 셸은 닫지 말고, 새 터미널로 로그인이 되는지 본 뒤**

```sh
sudo warrantd-setup --confirm-pam
sudo warrantd-setup --confirm-ssh-keys        # --ssh-keys 를 켰을 때
```

10분 안에 확정하지 않으면 PAM 줄 · ssh 키 설정이 저절로 빠진다(warrantd 는 그대로 돈다). 잘못 넣어도 잠기지 않게 하는 장치다.

| 할 일 | 명령 (노드) |
|---|---|
| 상태 | `sudo warrantd-setup --check` · `sudo journalctl -u warrantd -o cat` |
| 업데이트 | `curl -fsSL …/releases/latest/download/get.sh \| sudo sh -s -- --no-pam --ssh-keys` — 토큰 없이. 인증서 · PAM 줄은 그대로 |
| 제거 | `sudo warrantd-setup --uninstall` — PAM 줄 · ssh 키 설정까지. 훅은 재부팅해야 떨어진다 |

서버에 CA 키를 두지 않을 때는 맥에서 `deploy/pki/pki.sh bundle <노드 hostname> --upstream <서버>:9090` 으로 꾸러미를 만들어
`get.sh <꾸러미>.tar.gz` 로 설치한다. 자세한 건 [`deploy/README.md`](deploy/README.md).

### 4. 영장 주기 (대시보드)

노드에 `--ssh-keys` 가 켜져 있으면 노드를 손대지 않는다.

1. **신청자** — 「내 SSH 키」에 공개키(`~/.ssh/id_ed25519.pub` 한 줄)를 넣는다 → **다른 관리자가 승인**해야 쓰인다. 한 키는 한 사람에게만 등록된다.
2. **신청자** — 「영장 신청」: 대상 노드 · **로그인 계정**(Ubuntu `ubuntu`, Amazon Linux `ec2-user`) · 사유 · 기간 · 모드 · 실행 / 쓰기 / 네트워크 허용.
   승인된 키가 없으면 신청할 수 없다. 쓰기 경로는 노드에 실제로 있어야 한다(없으면 「노드 거부」).
3. **다른 관리자** — 「승인 큐」에서 승인 → 서버가 서명해 노드로 push → 「노드 적용」. 자기 신청은 자기가 승인하지 못한다.
4. `ssh <로그인 계정>@<노드>` — 그 세션의 실행 · 쓰기 · 접속이 영장 번호와 함께 「감사 검색」에 남는다.
   회수는 열린 세션에도 바로 먹고, 연장도 같은 승인 큐를 탄다.

세션은 **로그인 계정 + SSH 키 지문**이 둘 다 맞아야 영장을 받는다. 영장 없이 들어온 접속(기존 `authorized_keys` · EC2 Instance Connect)은
막지 않고 「접속 현황」에 `NO_WARRANT`(그 계정에 영장 없음) · `KEY_MISMATCH`(영장은 있는데 다른 키)로 남는다.
**확인**: 노드에 아무 방법으로나 로그인해 보고 「접속 현황」에 한 줄이 뜨면 끝에서 끝까지 도는 것이다.

---

### 소스에서 빌드 (개발)

#### 환경 확인과 BPF LSM

```sh
./deploy/bootstrap.sh              # 커널 · BTF · lsm=bpf · 툴체인 확인
./deploy/bootstrap.sh --install    # 부족한 것 설치
sudo ./deploy/enable-bpf-lsm.sh    # lsm= 에 ,bpf 추가 → 재부팅
cat /sys/kernel/security/lsm       # bpf 가 보여야 한다
```

`enable-bpf-lsm.sh` 는 **지금 켜져 있는 목록에 `,bpf` 만 덧붙인다.** `lsm=bpf` 만 단독으로 넣으면 AppArmor 가
빠지면서 부팅이 깨질 수 있다.

#### 서버 (로컬)

```sh
cd server
docker compose -f compose.yaml up -d --wait   # PostgreSQL 18 (호스트 5433)
./gradlew bootRun                             # HTTP :8080 · gRPC :9090. Flyway 가 스키마를 만든다
# 또는 서버까지 컨테이너로 — bootRun 과 동시에 못 띄운다
docker compose -f compose.yaml --profile server up -d --build --wait
```

`dev` 프로필은 설정 파일 계정 · 회원가입, `mtls` 는 노드 gRPC 를 mTLS 로, `oidc` 는 Keycloak 로그인이다.
대시보드는 `session-warrant-web` 에서 `npm run dev` — Vite 가 `/api` 를 `:8080` 으로 넘긴다.

#### warrantd (빌드해서 설치)

```sh
make -C bpf warrant.bpf.o && make -C pam
(cd agent && go build -o ../.cache/bin/warrantd ./cmd/warrantd)
sudo deploy/systemd/install.sh --check        # 커널(lsm=bpf) · 설치 · 중앙 · PAM · 부팅 순서
sudo deploy/systemd/install.sh -upstream <중앙 호스트>:9090 \
  -tls-cert <노드>.pem -tls-key <노드>.key -tls-ca ca.pem -trust-key <key_id>.pem --pam
sudo deploy/systemd/install.sh --confirm-pam  # 새 접속으로 로그인을 확인한 뒤
```

- `warrantd.service` 는 `Type=notify` · `Before=ssh.service` 다. PAM 소켓을 연 뒤에야 sshd 가 뜬다 — 부팅 직후 세션도 태그된다.
- 맵과 링크는 `/sys/fs/bpf/warrant` 에 pin 된다. warrantd 를 재시작해도 태그가 유지되고 훅이 두 번 붙지 않는다.
  **새 BPF 오브젝트는 재부팅해야 적용된다.**
- 나머지 인자는 `/etc/default/warrantd` 의 `WARRANTD_ARGS` 로 들어간다.
- 중앙 서명 공개키는 `/etc/warrantd/keys/<key_id>.pem`(Ed25519 PKIX `PUBLIC KEY` PEM)이다. 키가 없으면 영장 push 를 구독하지 않는다.
- **중앙 없이 시험**할 때는 `/etc/warrantd/warrants.json` 에 `proto/warrant.proto` 의 `Warrant` 를 JSON 배열로 적는다
  ([예시](deploy/systemd/warrants.example.json)). 시작할 때 한 번 읽으므로 고친 뒤 `sudo systemctl restart warrantd`. 서명이 없어서 시험용이다.

#### PAM 을 손으로 넣고 빼기 (시험용)

`install.sh --pam`(그리고 `get.sh` 기본값)이 넣는 자리: Debian 계열은 `common-session` 과 `pam_motd` 뒤(로그인 MOTD 스크립트가
영장 판정에 안 섞이게), RHEL 계열은 `session include password-auth` 뒤. 로그아웃 때 Ubuntu `~/.bash_logout` 이 부르는
`clear_console` 은 로그인 셸과 함께 기본 실행 허용이다.

> ⚠ `/etc/pam.d/sshd` 를 잘못 건드리면 SSH 로 못 들어간다. **콘솔 접근이나 원복 경로를 먼저 확보한다.**

```sh
sudo systemd-run --unit=pam-deadman --on-active=10min /usr/bin/make -C $PWD/pam disable   # 10분 뒤 저절로 원복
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

## 문서

기획 문서는 한국어다.

| 문서 | 내용 |
|---|---|
| [`docs/session-warrant-plan.html`](docs/session-warrant-plan.html) | 개념 · 기획 · 아키텍처 (§01 ~ §19) |
| [`docs/session-warrant-tech-stack.html`](docs/session-warrant-tech-stack.html) | 기술 선택과 근거 |
| [`docs/session-warrant-ebpf-fields.html`](docs/session-warrant-ebpf-fields.html) | BPF 가 뽑아내는 값 전체 |
| [`docs/flows.md`](docs/flows.md) | 핵심 흐름 11개 — 기동 · 영장 설치 · 세션 결속 · 커널 판정 · 감사 업로드 등 |
| [`docs/experiments.md`](docs/experiments.md) | 선행 검증 실험 기록 — 오버헤드 · 태그 전파 · PAM 타이밍 |
| [`deploy/README.md`](deploy/README.md) | systemd 유닛 · 영장 파일 · 중앙 키 · 노드 인증서 운영 상세 |
| [`docs/architecture.drawio`](docs/architecture.drawio) | 아키텍처 그림 원본 ([English](docs/architecture.en.drawio)) |
