# deploy/

노드 프로비저닝 · 부트 파라미터 · systemd 유닛 · 노드 인증서.

## 개발 환경

**Vagrant VM 이 아니라 물리 서브 PC 한 대**에서 개발한다.
BPF LSM 은 부팅 파라미터(`lsm=bpf`)와 커널 BTF 에 묶여 있어서, VM 층을 하나 끼우면
"안 되는 게 커널 문제인지 가상화 문제인지"를 매번 의심하게 된다.

| | |
|---|---|
| 배포판 | Ubuntu 24.04.4 LTS |
| 커널 | 6.8.0 — 기획서 §02 의 개발 기준과 일치 |
| 편집 | macOS (이 리포) |
| 빌드·실행·측정 | 서브 PC |
| 동기화 | GitHub |

3노드 구성(중앙 + 노드 2대)은 **중앙 서버가 붙는 시점**에 다시 꺼낸다.
스파이크(S0~S4) 는 전부 한 대에서 끝난다.

## 스크립트

```sh
./deploy/bootstrap.sh              # 커널·설정·툴체인 확인만. 표로 찍는다
./deploy/bootstrap.sh --install    # 확인 + 부족한 것 설치
sudo ./deploy/enable-bpf-lsm.sh    # lsm= 에 bpf 추가. 재부팅 필요
```

`bootstrap.sh` 는 22.04 / 24.04 양쪽에서 돈다. 22.04 면 clang 18 을 apt.llvm.org 에서 가져온다.

## `lsm=bpf` — 가장 먼저 확인할 것

```sh
cat /sys/kernel/security/lsm   # 출력에 bpf 가 없으면 강제 모드는 한 줄도 못 짠다
```

`enable-bpf-lsm.sh` 는 **지금 떠 있는 목록을 읽어 거기에 `,bpf` 만 덧붙인다.**
`lsm=bpf` 만 단독으로 넣으면 AppArmor 가 빠지면서 부팅이 깨질 수 있다 — 커널이 스스로
알려준 목록이 가장 안전한 원본이다. 원본 `grub` 은 타임스탬프를 붙여 백업한다.

부팅이 깨지면 GRUB 메뉴에서 `e` 를 눌러 `lsm=...` 을 지우고 부팅한 뒤 백업을 되돌린다.

## systemd (`systemd/`)

```sh
make -C bpf warrant.bpf.o && make -C pam && (cd agent && go build -o ../.cache/bin/warrantd ./cmd/warrantd)
sudo deploy/systemd/install.sh --check                 # 커널(lsm=bpf) · 설치 · 중앙 · PAM · 부팅 순서를 표로. 안 바꾼다
sudo deploy/systemd/install.sh -upstream 중앙:9090 \
  -tls-cert 노드.pem -tls-key 노드.key -tls-ca ca.pem \
  -trust-key <key_id>.pem --pam                        # 설치 · 기동 · 인증서 · 서명 키 · PAM 줄까지 한 번에
# 새 접속으로 로그인이 되는지 확인한 뒤 (10분 안에)
sudo deploy/systemd/install.sh --confirm-pam
sudo deploy/systemd/install.sh --uninstall             # 제거 (PAM 줄 포함). pin · /etc/warrantd 는 남긴다
```

### 노드에 설치하기 — 등록 토큰 (`get.sh -join`)

노드에서 리포를 받거나 빌드하지 않는다. 승인자가 **1회용 등록 토큰**을 받아 노드에 붙여 넣으면 끝이다.
노드가 자기 개인키를 만들고 CSR 만 중앙에 보내 인증서를 받는다 — **개인키가 노드를 떠나지 않는다**.

```sh
# 1. 승인자 — 토큰 발급 (기본 30분 · 한 번만). hostname 을 주면 그 노드만 쓸 수 있다. 대시보드 사이드바 「노드 추가」가 같은 일을 한다
curl -u <계정> -H 'Content-Type: application/json' -d '{"upstream":"<중앙:9090>"}' https://<중앙>/api/nodes/join-tokens
#   → { "token": "swj_…", "caPin": "sha256:…", "expiresAt": …, "command": "curl … | sudo sh -s -- -join … -token … -ca-pin …" }

# 2. 노드 — 응답의 command 를 그대로
curl -fsSL https://github.com/session-warrant/session-warrant/releases/latest/download/get.sh \
  | sudo sh -s -- -join <중앙:9090> -token swj_… -ca-pin sha256:…
sudo warrantd-setup --confirm-pam      # 새 접속으로 로그인이 되면 (10분 안에)
```

- **서버 조건**: `mtls` 프로필 + 서버가 CA 키를 갖고 있을 것(`warrant.node-ca`, 기본 `WARRANT_TLS_DIR` 의 `ca.pem` · `ca.key`).
  키가 없으면 등록만 꺼진다(발급 409, gRPC `FAILED_PRECONDITION`). **서버가 털리면 노드 인증서도 마음대로 나간다** — 영장 서명 키와 같은 급.
  `WARRANT_PUBLIC_GRPC`(compose) 를 주면 요청 본문 없이도 응답에 `command` 가 붙는다.
- **흐름**(`warrantd join`, `install.sh -join` 이 부른다): ① 서버 검증 없이 `GetCa` → **CA 지문을 `-ca-pin` 과 대조**
  ② EC P-256 키 · CSR(CN = `hostname`) ③ 그 CA 로 서버를 검증하는 연결에서 토큰 + CSR → `Join` ④ 결과를 꾸러미와 같은 모양
  (`tls/` · `keys/` · `upstream`)으로 써서 아래 꾸러미 경로로 설치. **핀이 다르면 토큰을 보내지 않는다.**
- 등록은 gRPC(9090)로 간다 — 노드가 원래 붙는 포트 하나만 열면 된다(EC2 역터널 하나). 서버 TLS 는 클라이언트 인증서를
  `optional` 로 받고, 인증서 없는 호출은 등록 서비스 말고 전부 서버가 끊는다(`UNAUTHENTICATED`).
- **토큰**: 원문은 서버에 안 남는다(sha256). 발급자 · 받아 간 인증서 지문이 `node_join_token`(V9)에 남는다 — 「누가 이 노드를 들였나」.
  거부된 시도(핀 불일치 · 잘못된 CSR)는 토큰을 쓰지 않는다. 사전 검사(lsm · 산출물)는 등록보다 먼저 돈다.
- 인증서 CN 은 노드의 `hostname` 이다. 나중에 hostname 이 바뀌면 서버가 거부한다(`NodeImpersonation`) — 새 토큰으로 다시 등록.
- **2026-12-11 확인(Lima VM):** 서버 컨테이너(`dev,mtls`) 에서 발급 → VM `install.sh -join` → 훅 19개 · `resync complete` ·
  새 로그인 `NO_WARRANT` 업로드. 틀린 핀은 토큰을 쓰지 않고 거부, 같은 토큰 두 번째는 `PERMISSION_DENIED`.
  Release 묶음(`v0.1.1`)에는 아직 `join` 이 없다 — 다음 태그부터.

### 노드 상태 · 업데이트 · 제거

| 할 일 | 명령 (노드) |
|---|---|
| 상태 | `sudo warrantd-setup --check` · `sudo journalctl -u warrantd -o cat` |
| 업데이트 | `curl -fsSL https://github.com/session-warrant/session-warrant/releases/latest/download/get.sh \| sudo sh -s -- --no-pam --ssh-keys` — 토큰 없이. 인증서 · PAM 줄은 그대로, 재부팅 불필요 |
| 제거 | `sudo warrantd-setup --uninstall` — PAM 줄 · ssh 키 설정까지. 훅은 재부팅해야 떨어진다 |

`get.sh -join` 이 하는 일: 아키텍처 묶음 받기 · `SHA256SUMS` 대조 → `/opt/session-warrant` → `lsm=` 에 bpf 없으면 켜고 멈춤(재부팅 뒤 같은 줄 다시,
토큰은 아직 안 쓰였다) → 키 · CSR · CA 핀 대조 → 토큰 → 노드 인증서 → warrantd 설치 · 기동 → PAM 줄 · `--ssh-keys`(각각 10분 원복 타이머) → `--check` 표.

### 노드에 설치하기 — 꾸러미 (`pki.sh bundle`, 오프라인 · 수동)

서버에 CA 키를 두지 않을 때. 노드마다 다른 것(인증서 · CA · 서명 키 · 중앙 주소)을 맥에서 **꾸러미 하나**로 묶어 보내고,
노드에서는 **한 줄**로 Release 묶음을 받아 설치한다. 개인키가 맥에서 만들어져 파일로 옮겨진다.

```sh
# 1. 맥 — 꾸러미를 만들어 보낸다. hostname 은 노드가 스스로 알리는 이름이라 노드에 물어본다
H=$(ssh ec2-user@<노드> hostname)
deploy/pki/pki.sh bundle $H --upstream <중앙:9090>       # 서버(:8080)에서 서명 키를 받아 같이 넣는다
scp .cache/pki/bundles/$H.tar.gz ec2-user@<노드>:

# 2. 노드 — 한 줄
curl -fsSL https://github.com/session-warrant/session-warrant/releases/latest/download/get.sh | sudo sh -s -- $H.tar.gz
# 새 접속으로 로그인이 되면 (10분 안에)
sudo warrantd-setup --confirm-pam && rm $H.tar.gz
```

- **`get.sh`**: 아키텍처(`uname -m`) 확인 → `warrantd-linux-<arch>.tar.gz` 받기 → `SHA256SUMS` 대조 → `/opt/session-warrant` 에 풀기 →
  `install.sh -bundle … --pam`. PAM 은 기본으로 넣고(원복 타이머 포함) `--no-pam` 으로 뺀다. 그 밖의 인자는 `install.sh` 로 간다.
  Release 에 붙은 `get.sh` 는 **자기 태그의 묶음**을 받는다(워크플로가 버전을 박는다).
- **`lsm=` 에 bpf 가 없으면** `get.sh` 가 `enable-bpf-lsm.sh --yes` 로 켜고 멈춘다. 재부팅한 뒤 **같은 명령을 다시** 친다.
  `curl | sh` 에서는 표준 입력이 스크립트 자체라 확인 질문을 할 수 없다.
- **`warrantd-setup`**: 설치하면 `install.sh` 가 `/usr/local/sbin/warrantd-setup` 으로 깔린다 — `--check` · `--confirm-pam` · `--uninstall`
  을 어디서든. 산출물은 `/opt/session-warrant` 에서 찾는다.
- **꾸러미**(`pki.sh bundle`): `tls/{ca,node}.pem` · `tls/node.key` · `keys/<key_id>.pem` · `upstream`. **노드 개인키가 들어 있다** — 0600,
  설치 뒤 지운다. 명령줄 인자가 꾸러미 값보다 앞선다. 서명 키는 실행 중인 서버에서 받으므로(`--server`, 기본 `http://localhost:8080`)
  **노드가 붙을 그 서버**에서 만든다 — `bootRun` 과 서버 컨테이너는 키가 다르다.
- **체크섬은 손상만 막는다.** `get.sh` · 묶음 · `SHA256SUMS` 가 모두 같은 GitHub Release 에서 오므로, GitHub 계정이 털리면 셋 다 바뀐다.
  `curl | sh` 가 꺼려지면 `get.sh` 를 먼저 받아 읽고 `sudo sh get.sh <꾸러미>` 로 같은 일을 한다.
- 묶음은 태그(`v*`)를 올리면 Actions(`.github/workflows/release.yml`)가 x86_64 · aarch64 러너에서 각각 빌드한다. `.bpf.o` 가 아키텍처에
  묶이기 때문이다(kprobe 레지스터 매크로). `warrantd` 는 정적 링크, `pam_warrant.so` 는 glibc 2.33 까지만 요구 — Amazon Linux 2023 ·
  Rocky 9(2.34)에서 올라간다.
- **2026-12-11 확인(Lima VM):** 워크플로의 빌드 · 묶음 단계를 그대로 돌려 만든 묶음을 `file://` 로 가리키고(`WARRANT_BASE_URL`)
  `cat get.sh | sudo sh -s -- lima-sw.tar.gz` — 체크섬 → 풀기 → 꾸러미의 인증서 · 키 · 중앙 주소로 인자 갱신 → 훅 19개, 다른 디렉터리에서
  `warrantd-setup --check`. Actions 는 `v0.1.1` 에서 처음 돌았다(`v0.1.0` 은 러너에 `libbpf-dev` 가 없어 실패, Release 없음).

**노드에 손으로 하는 일은 둘만 남는다** — 등록 토큰 한 줄을 붙여 넣는 것(또는 꾸러미를 가져다 두는 것), 그리고
`lsm=bpf` 가 없을 때 `enable-bpf-lsm.sh` 뒤 재부팅하는 것. `install.sh` 는 lsm 에 bpf 가 없으면 아무것도 바꾸지 않고 멈춘다.

- **빌드는 노드에서 하지 않는다.** 노드마다 clang · Go 를 깔게 된다. 같은 아키텍처의 빌드 기계에서 만든 산출물을 쓴다.
- **인증서는 복사만 한다.** 서명하는 `ca.key` 는 중앙 밖으로 나가지 않는다(`pki/pki.sh`). `-tls-*` 로 준 파일을
  `/etc/warrantd/tls` 에(키는 0600) 두고 그 경로를 warrantd 에 넘긴다. 이미 그 자리에 있는 파일이면 그대로 쓴다.
- **서명 공개키는 파일로만 받는다.** `/api/signing-key` 를 설치 중에 받아 오게 하지 않았다 — 영장 위조를 막는 신뢰 기준을
  네트워크로 받으면 의미가 없고, `dev` 프로필은 평문이다. 파일 이름이 `<key_id>.pem`(서버 응답의 `X-Key-Id`)이어야 한다.
- **warrantd 인자를 주면 `/etc/default/warrantd` 를 새로 쓴다**(옛 파일은 `.bak`). 인자 없이 다시 돌리면(재빌드 뒤 재설치) 그대로 둔다.
- **PAM 줄은 원복 타이머를 먼저 걸고 넣는다.** `warrant-pam-deadman.timer` 가 10분 뒤 그 두 줄을 `sed` 로 뺀다 — 리포나 모듈이
  없어도 돈다. 새 접속(`-o ControlPath=none`)으로 로그인을 확인하고 `--confirm-pam` 으로 끈다. 표시(`warrant-pam-line`)가
  `pam/Makefile` 과 같아서 시험용 줄(`socket=…`)이 있으면 제품 줄로 바꾸고, `make -C pam disable` 로도 뺄 수 있다.
  넣는 자리는 `pam_systemd.so` 가 도는 줄 뒤 — Debian · Ubuntu 는 `@include common-session`, RHEL 계열(Amazon Linux 2023 ·
  Rocky)은 `session include password-auth`(또는 `system-auth`). 둘 다 없으면 아무것도 바꾸지 않고 멈춘다.
  그 아래에 `pam_motd.so` 가 있으면 **그 뒤로** 간다(2026-12-13) — pam_motd 가 `/etc/update-motd.d` 를 root 로 세션
  scope 안에서 돌리므로, 먼저 태그하면 로그인마다 사람이 하지 않은 판정이 수십 건 남았다(EC2 Ubuntu 노드에서 실측).
  셸은 세션 스택이 다 끝난 뒤 exec 되므로 늦게 태그해도 공백은 없다. 옛 자리에 있던 줄은 `--pam` 이 새 자리로 옮긴다(원복 타이머와 함께).
  warrantd 가 안 떴으면 PAM 줄은 넣지 않는다.
- **2026-12-08 Lima VM 확인:** 시험용 줄 → 제품 줄 교체 · 새 로그인이 `NO_WARRANT` 로 기록 · `--confirm-pam` 으로 타이머 해제 ·
  확정 안 하면 원복(`DEADMAN_AFTER=20s` 로 22초 뒤 빠짐) · 원복된 뒤 `--confirm-pam` 은 거부 · `-tls-*` 둘만 · `.pem` 아닌 키 · 모르는
  옵션 거부 · `--uninstall` 이 PAM 줄까지 뺌 · 재설치 뒤 재부팅: warrantd READY 28.897 → ssh 28.932, 순환 0줄, 첫 로그인 태그.

`warrantd.service` 하나다. warrantd 가 기동할 때 `warrant.bpf.o` 를 직접 올려(`internal/loader`) 맵은
`/sys/fs/bpf/warrant`, 링크는 `/sys/fs/bpf/warrant/links` 에 pin 한다. `Type=notify` — PAM 소켓을 연 뒤
`READY=1` 을 보낸다. `Before=ssh.service sshd.service`, `/run/warrantd` 0700, `Restart=always`.
`install.sh` 는 bpftool 로 올리던 옛 설치(`warrant-bpf.service` · `warrant-progs`)가 있으면 먼저 지운다 —
남겨 두면 모든 훅에 프로그램이 두 벌 붙는다.

- **순서가 제품의 조건이다.** sshd 가 PAM 소켓보다 먼저 뜨면 그 사이 세션은 태그 없이 시작된다.
  `Type=simple` 이면 프로세스가 뜨자마자 started 가 되므로 notify 여야 한다.
  Ubuntu 24.04 는 `ssh.socket`(Accept=no)이 `ssh.service` 를 깨운다. 접속은 sshd 가 뜰 때까지 소켓에서 대기하므로
  `Before=ssh.service` 면 충분하다.
- **`Before=ssh.socket` 을 넣지 말 것 — 부팅이 깨진다.** ssh.socket 은 sockets.target → basic.target 보다 먼저이고,
  이 서비스는 기본 의존성으로 basic.target 뒤라 순환이 생긴다. systemd 는 순환을 끊으려고 작업 하나를 **아무거나**
  버린다. 2026-10-24 에 한 번은 sockets.target 을 버려 우연히 통과했고, 다음 부팅에서는 ssh.socket 을 버려
  sshd 가 안 떠서 VM 에 못 들어갔다(Lima provision 스크립트로 복구). **유닛 순서를 바꾸면 재부팅한 뒤
  `journalctl -b | grep -i "ordering cycle"` 이 비어 있는지 반드시 본다** — 서비스가 떴다는 것만으로는 모른다.
- **pin 은 아무도 지우지 않는다.** warrantd 재시작 · 크래시에도 맵(=태그)과 링크가 그대로다 — 재시작한 warrantd 는
  pin 을 집어 들 뿐 새로 붙이지 않는다(2026-11-01 VM: 재시작 · `kill -9` 전후 맵 id · 링크 id 동일, 훅 15개 중복 없음).
  비우는 건 재부팅뿐이다.
- **그래서 새 `warrant.bpf.o` 는 재부팅해야 적용된다.** 재시작만 하면 pin 된 링크가 잡고 있는 옛 프로그램이 계속 돈다.
  맵 구조가 바뀐 오브젝트는 옛 pin 과 맞지 않아 warrantd 가 뜨지 못한다. 역시 재부팅이 답이다.
- **부팅 순서 실측(2026-11-01, Lima VM 재부팅, 순환 경고 0줄):**
  `ssh.socket` Listening 08.583 → warrantd 훅 15개 10.358 → `warrantd` Started(READY) 10.359 →
  `ssh.service` Started 10.399. 소켓은 먼저 열려도 sshd 는 PAM 소켓이 준비된 뒤에 뜬다.
  중앙이 꺼져 있어도 warrantd 는 뜨고 업로드만 재시도한다.
- **BPF 를 못 올리면 warrantd 는 안 뜨고, 로그인은 된다**(§17). ssh 쪽에 `Requires=` 를 걸지 않았다. 오브젝트를 치운 채
  부팅해 ssh 로 들어가는 것을 확인했다(2026-11-01). warrantd 는 5번 재시도한 뒤 `failed` 로 멈추고, 원인을 고친 뒤
  `sudo systemctl reset-failed warrantd && sudo systemctl restart warrantd` 를 해야 돈다.
  **그동안 태깅도 무영장 기록도 없다** — `warrantd` 실패는 경보 대상이지만 아직 경보가 없다. 중앙은 `node.last_seen_at` 으로도
  알 수 없다(하트비트 전).
- **실제 sshd 로 시험하는 법.** `install.sh --pam` 이 원복 타이머까지 건다(위). 확인 접속은 맥에서 —
  Lima 의 다중화 연결은 새 PAM 세션을 열지 않는다:
  ```sh
  ssh -F ~/.lima/sw/ssh.config -o ControlPath=none -o ControlMaster=no lima-sw true
  ```
  `ExposeAuthInfo` 는 켜지 않아도 된다 — `SSH_AUTH_INFO_0` 은 꺼진 채로 open_session 에 와서 키 지문이 남는다.
- pin 경로를 시험 하네스(`bpf/wtest.sh` · `warrantctl` 의 `wtest` · `wmaps`)와 다르게 써서 맵이 섞이지 않는다. 다만 훅은 커널 전체에 붙는다 — 하네스를 돌리면 프로그램이 한 벌 더 매달리니, 측정(`bench/`)할 때는 `install.sh --uninstall` 뒤 재부팅한다.

### 영장 키로 ssh 접속 허가 (`--ssh-keys`, 2026-12-13)

대시보드에서 키가 승인되고 영장이 발급되면, 노드 `authorized_keys` 를 손대지 않아도 그 키로 들어올 수 있다.
sshd `AuthorizedKeysCommand` 가 `/usr/lib/warrant/authorized-keys` 를 부르고, 그게 `warrantd authorized-keys` 로
warrantd 가 쓴 `/run/warrant-keys/keys.json`(계정별 키 지문 · 만료, 회수된 영장은 빠진다)을 본다. **켜는 건 선택이다.**

```sh
sudo warrantd-setup --ssh-keys            # 10분 원복 타이머가 먼저 걸린다
sudo warrantd-setup --confirm-ssh-keys    # 새 접속(기존 키 · EC2 Instance Connect)이 되면
```

- **`authorized_keys` 는 그대로다.** 영장 키를 더할 뿐이라 기존 키로 들어오는 사람은 지금처럼 무영장 세션으로 잡힌다.
- **이미 있던 명령을 먼저 부른다.** EC2 Ubuntu 의 Instance Connect 는 systemd drop-in 에서 `sshd -o "AuthorizedKeysCommand …"`
  로 넘기고, `-o` 가 `sshd_config` 보다 앞선다 — 그래서 그때는 `ssh.service.d/zz-warrant-ssh-keys.conf` 로 ExecStart 를 덮어
  우리 명령으로 바꾸고 그 안에서 Instance Connect 를 먼저 부른다. 아니면 `sshd_config.d/00-warrant-ssh-keys.conf`.
  이걸 놓치면 AWS 콘솔 「연결」이 끊긴다.
- 영장이 회수 · 만료되면 그 키로는 새 접속이 안 된다(열린 세션은 커널이 판정한다). warrantd 가 죽어 있으면 영장 키만 안 된다.
- **대시보드 승인이 곧 노드 접속 권한이 된다** — 관리자 셀프 가입(`WARRANT_DEV_SIGNUP_ADMIN`)은 꺼 둔다.
- 2026-12-13 Lima VM 확인: 영장 키(authorized_keys 에 없음) 접속 · 기존 키 접속 · 영장 없는 키 거부 · 영장을 뺀 뒤 거부 ·
  원복 타이머(`DEADMAN_AFTER=20s`) · Instance Connect 를 흉내 낸 systemd `-o` 명령을 먼저 부르고 그 키로도 접속.

### 로컬 영장 (`/etc/warrantd/warrants.json`)

중앙 없이 시험할 때 쓰는 입구다. 서명이 없어서 중앙 발급이 서면 없앤다. 형식은 `proto/warrant.proto` 의 `Warrant` 를 JSON 배열로 — 예시는
`systemd/warrants.example.json`. warrantd 가 **시작할 때 한 번** 읽는다. 고친 뒤에는 `sudo systemctl restart warrantd`.

- 영장을 하나라도 설치하면 `active_flag` 를 켠다. 끄는 건 시작할 때뿐이다 — 파일 영장이 없고 중앙 구독도 안 할 때.
  시작 로그 `warrants: N installed from file, subscribing=…` 로 확인한다.
- 세션은 **계정(`login_account`) + 키 지문(`ssh_key_fingerprints`)** 이 둘 다 맞아야 붙는다. 계정은 맞는데 키가 다르면
  `KEY_MISMATCH`, 키가 없으면 `NO_KEY` 무영장으로 기록된다. 여럿이 맞으면 늦게 끝나는 영장.
- 거부하고 건너뛰는 것: `target_hosts` 에 이 노드 hostname 이 없음 · 만료 없음 · `MODE_ENFORCE` · `break_glass`.
  정책 경로가 없어도 그 영장만 건너뛴다. 파일이 깨져도 warrantd 는 영장 없이 뜬다(§17).
- 파일에서 지운 영장은 맵에 남는다(이미 붙은 세션은 계속 그 영장). 지우려면 `"revoked": true` 로 남겨 두거나 재부팅한다.
- `/etc/warrantd` 는 자기보호 쓰기 금지 디렉터리(`policy.DefaultDenyWrite`)라 영장 세션 안에서는 이 파일을 못 고친다.
- **2026-11-03 VM 확인:** 맞는 세션 → `warrant=101` 태그, 허용 밖 실행 · 쓰기 → `EXEC`/`WRITE DRY-DENY`, 허용 쓰기는 기록 없음,
  남의 키 → `KEY_MISMATCH`, 다른 계정 → `NO_WARRANT`, CLOSE 뒤 `cgroup_warrant` 비어 있음, 영장 없는 프로세스 기록 0건.
  PAM 은 `systemd-run --scope` 에 OPEN 한 줄을 직접 보내 흉내 냈다 — 실제 sshd 로그인으로는 아직 안 해 봤다.

### 중앙 영장 (`-upstream` + `/etc/warrantd/keys/`)

`-upstream` 이 있고 `-trust-keys`(기본 `/etc/warrantd/keys`) 에 `<key_id>.pem` 이 하나라도 있으면 warrantd 가
`WarrantPushService.Subscribe` 로 영장을 받는다. 키가 없으면 구독하지 않는다 — 검증할 수 없는 영장은 받지 않는다.
키 파일은 Ed25519 공개키의 PKIX(`PUBLIC KEY`) PEM 이고, JDK `PublicKey.getEncoded()` 를 PEM 으로 감싸면 그대로 맞는다.

- 받은 바이트 그대로 서명을 검증하고, 로컬 파일과 같은 검사(대상 호스트 · 만료 · `ENFORCE` · `break_glass`)를 거쳐 같은 순서로 맵에 넣는다.
- 같은 영장은 **revision 이 올라갈 때만** 바뀐다. 연장 · 취소는 새 revision 으로 온다 — 취소는 열린 세션에도 바로 먹는다.
- 같은 `policy_id` 에 다른 규칙이 오면 거부한다(정책 id 는 재사용하지 않는다).
- 스트림마다 서버가 활성 집합 → `ResyncComplete` 를 보낸다. 집합에서 빠진 중앙 영장은 **지우지 않고 취소**한다 — 지우면 이미 붙은
  세션이 「관리 대상 아님」으로 풀린다. 로컬 파일 영장은 건드리지 않는다.
- 검증된 수가 서버가 말한 수보다 적으면 Resync 를 건너뛰고 `upstream: RESYNC SKIPPED …` 를 남긴다. 거의 언제나 키 문제다 —
  서버가 키를 바꿨는데 이 노드의 `/etc/warrantd/keys/` 에 새 키가 없다. 그동안 새 발급은 거부되고 기존 영장은 만료까지 간다.
- bbolt 캐시가 아직 없다. 재시작하면 warrantd 는 이전에 받은 영장을 모르고, 맵에 pin 된 값만 남는다. 다음 resync 가 다시 채우지만,
  **warrantd 가 꺼져 있는 동안 서버에서 취소된 영장은 맵에서 만료될 때까지 살아 있다.** `store` 가 서야 닫힌다.
- **2026-11-08 진짜 서버로 확인:** `SPRING_PROFILES_ACTIVE=dev ./gradlew bootRun` → `GET /api/signing-key` 를
  `/etc/warrantd/keys/central.pem` 으로 → `-upstream host.lima.internal:9090` → curl 로 발급하자 0.1초 뒤 `installed 1 rev=1` →
  세션 태그 · 허용 밖 쓰기 `DRY-DENY` → 세션이 열린 채 `DELETE /api/warrants/{id}` → `rev=2 revoked=true` → 같은 세션의 실행 · 쓰기
  전부 `DRY-DENY` → 새 세션 `NO_WARRANT`. 발급 API 는 `server/README.md` 「영장 발급」.

### 노드 인증서 — mTLS (`pki/pki.sh`)

노드 ↔ 중앙 gRPC 는 mTLS 다. 중앙은 **사내 CA 가 서명한 노드 인증서로만** 노드를 받고, 노드 신원은 그 인증서의 sha256 지문이다.
노드가 NodeHello 로 말하는 호스트 이름은 인증서 CN 과 같아야 한다 — 다르면 감사 스트림 · 영장 구독 모두 `PERMISSION_DENIED`.

```sh
# 맥(중앙 쪽). 결과는 .cache/pki (git 무시). ca.key 는 중앙 밖으로 내보내지 않는다
deploy/pki/pki.sh ca
deploy/pki/pki.sh server localhost 127.0.0.1 host.lima.internal   # 노드가 서버를 부르는 이름 · 주소 전부
deploy/pki/pki.sh node lima-sw                                     # CN = 노드의 hostname

# 노드. ca.pem 과 그 노드의 인증서 · 키만 넘긴다 — install.sh 가 /etc/warrantd/tls 에 두고(키는 0600) 그 경로로 넘긴다
sudo deploy/systemd/install.sh -upstream host.lima.internal:9090 \
  -tls-cert .cache/pki/nodes/lima-sw.pem -tls-key .cache/pki/nodes/lima-sw.key -tls-ca .cache/pki/ca.pem
```

- 서버는 `SPRING_PROFILES_ACTIVE=oidc,mtls` 로 띄운다(`server/README.md`). `mtls` 없이 띄우면 평문이다 — 로컬 개발 전용.
- `-tls-*` 는 셋 다 주거나 셋 다 비운다. 하나라도 빠지면 warrantd 는 평문으로 내려가지 않고 「로컬 전용」으로 돈다(집행은 계속).
- warrantd 인자 없이 `install.sh` 를 다시 돌리면 `/etc/default/warrantd` 를 그대로 둔다. 인자를 주면 새로 쓴다(옛 파일은 `.bak`).
- mTLS 전에 `dev:<hostname>` 으로 등록된 노드는 같은 이름의 인증서로 처음 붙을 때 그 행을 넘겨받는다(감사 기록이 한 노드에 남는다).
  인증서끼리는 넘겨받지 않는다 — 같은 이름으로 새 인증서를 만들면 새 노드다.
- 폐기 목록(CRL)은 아직 없다. 노드를 빼려면 CA 를 새로 만들어 남는 노드에 다시 발급하는 수밖에 없다.
- **2026-11-14 실서버로 확인:** 평문 warrantd 는 `error reading server preface: EOF` 로 끊기고, 인증서를 단 warrantd 는
  `resync complete` → VM 로그인 한 건이 `unwarranted_session` 에 들어오며 노드 행이 `dev:lima-sw` → `sha256:9899…` 로 바뀌었다.
  인증서 없이 openssl 로 붙으면 TLS 1.3 `certificate required`(alert 116).

`ansible/` 은 노드가 여러 대가 되는 시점에. 지금은 이르다.

## 개발 · 시험

```sh
# 서버 (로컬)
cd server && docker compose -f compose.yaml up -d --wait     # PostgreSQL 18 (호스트 5433)
./gradlew bootRun                                             # :8080 · gRPC :9090. dev(설정 계정 · 회원가입) · mtls · oidc 프로필
docker compose -f compose.yaml --profile server up -d --build --wait   # 서버까지 컨테이너로 (bootRun 과 동시에 못 띄운다)
# 대시보드: session-warrant-web 에서 npm run dev — Vite 가 /api 를 :8080 으로 넘긴다

# 테스트
cd server && ./gradlew test                    # Docker 필요 (Testcontainers)
cd agent && go test -race ./...                # 리눅스. 맥에서는 GOOS=linux go vet ./...
make -C bpf test                               # 커널 판정 하네스 (BPF LSM 필요)
sudo bpf/vsession.sh                           # 진짜 session-N.scope 에서 세 모드 교차 확인
cd bench/bypass && make && sudo make test      # §04 우회 경로 표 (bats)
```

**PAM 을 손으로 넣고 빼기.** `install.sh --pam` 은 Debian 계열 `common-session` 의 `pam_motd` 뒤(로그인 MOTD 스크립트가 영장 판정에
안 섞이게), RHEL 계열 `session include password-auth` 뒤에 넣는다. 시험으로 넣고 뺄 때는 원복 타이머부터 — 콘솔을 먼저 확보한다:

```sh
sudo systemd-run --unit=pam-deadman --on-active=10min /usr/bin/make -C $PWD/pam disable
sudo I_CAN_RECOVER=1 make -C pam enable-sshd TEST_SOCK=/run/warrantd/pam.sock
sudo systemctl stop pam-deadman.timer          # 다른 터미널에서 새 로그인이 되면
sudo make -C pam test-detached TEST_SOCK=/run/warrantd/pam.sock   # PAM 없이 무영장 세션 한 건 흉내
sudo make -C pam disable
```

## 화면

화면은 React 대시보드(별도 저장소 `session-warrant-web`)다. Grafana 는 2026-12-08 에 걷어냈다 — 보기가 어려웠고,
화면이 React 와 겹쳤다. **경보(무영장 접속 · 감사 기록 유실 → 웹훅)는 Grafana 에만 있었으므로 지금은 없다.**

## 규칙

- `/etc/pam.d/sshd` 를 건드리는 작업은 **물리 콘솔 접근이 가능한 상태에서만** 한다.
  ssh 로만 붙어 있는 노드에서 PAM 을 깨면 복구 경로가 없다. 서브 PC 로 개발하는 이유이기도 하다.
- 스파이크 전 구간은 **감사 모드**다. LSM 훅은 `return 0` 만 한다.
  자기보호 6종(§16)을 붙이기 전에 `-EPERM` 을 켜면 자기 발을 쏜다.
- 검증 대상 커널: 6.8(개발) · 7.0(Ubuntu 26.04) · Rocky 9 호환.
