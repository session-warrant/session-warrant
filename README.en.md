# Session Warrant

[한국어](README.md) | **English**

**SSH access control with eBPF**

## Contents

- [Overview](#overview)
- [Purpose](#purpose)
- [Technical details](#technical-details)
- [Tech stack](#tech-stack)
- [Requirements](#requirements)
- [Installation](#installation)

---

## Overview

Existing SSH access control solutions (Teleport, StrongDM, Boundary, …) work by controlling a gateway.
This project designs a system that complements them by controlling SSH sessions inside the kernel.

It attaches a warrant to each SSH session, controlling the subject, reason, deadline and allowed actions.
Through **eBPF LSM hooks** the warrant follows the session through `sudo`, `su`, `nohup` and background jobs, and it
expires on time even while the session is still open.

### Key properties

- **Kernel enforcement.** LSM hooks decide after the DAC permission check, so even uid 0 cannot step outside the warrant.
- **Session tracking.** The warrant is attached to both the session cgroup and the fork chain, so it is not detached from the session by `sudo`, `su` or `nohup`.
- **Expiry inside the session.** No timers: every decision compares the clock. Revocation is one byte.
- **No round trip to user space while deciding.** If the central server or the node agent dies, already issued warrants keep being enforced.
- **Tracking sessions without a warrant.** Logins that bypass the gateway are recorded.
- **Separate audit → dry-run → enforce modes.** Enforce mode requires restarting the OS. Audit mode records events without a restart.
- **Low overhead.** Reads are not controlled and a single write-bit test filters them out, so `file_open` costs under 1% even under write-saturated load.

---

## Purpose

It solves three limitations of the gateway approach.

| Gateway limitation | On the host |
|---|---|
| **Bypass.** One key added directly to `authorized_keys`, one emergency path, and the gateway is skipped | The host catches sessions without a warrant |
| **Weak session tracking.** `scp`, port forwarding and non-interactive commands after the shell is handed over are outside the protocol layer | `exec`, `connect` and file writes are decided per system call |
| **Weak actor tracking.** Everyone logs in as `ec2-user` and runs `sudo`; the kernel sees only uid 0 | Every action carries the actor's name, even inside containers |

**Note**
This project does not *remove* root. Instead, **it attaches a reason and a deadline to what root does.**
It prevents someone who came in through the normal path from going beyond what was approved, and makes that record hard to forge.

### Warrant structure

```
Session Warrant  W-4821-3F
  Subject    alice@example.com  (login account: ec2-user, key SHA256:jboF…)
  Reason     INC-4821 payment latency incident
  Targets    prod-payment-{03,04}
  Valid      14:00 → 14:30  (30 min, expires automatically)
  Exec       git, less, tail, journalctl, ps, ss
  Write      denied, except /tmp/w-4821
  Outbound   denied
```

You can imitate the same thing with `rbash` or `sudoers`, but that can be bypassed from inside the session.
A warrant is enforced by LSM hooks, so it cannot be bypassed from inside the session.

---

## Technical details

Per-flow details (diagram, steps, rationale, code location) are in [`docs/flows.md`](docs/flows.md) (Korean).

### Architecture

The central server issues warrants; `warrantd` on the node copies them into kernel maps and attaches them to SSH sessions.
**For a session with a warrant, actions are decided at the kernel level.**
If the central server or `warrantd` dies, warrants already in the maps keep being enforced and keep expiring.

![Session Warrant target architecture](docs/architecture.en.png)

*Source: [`docs/architecture.en.drawio`](docs/architecture.en.drawio)*

```
 Center (server/)           Node · user space                 Node · kernel (bpf/)
 ┌──────────────────┐       ┌──────────────────┐              ┌──────────────────────────┐
 │ issue · approve  │ push  │ warrantd         │  map writes  │ BPF maps                 │
 │ identity (OIDC)  │ ────▶ │  verify sig      │ ───────────▶ │  cgroup_warrant          │
 │ Ed25519 signing  │ gRPC  │  compile policy  │              │  task_warrant            │
 │                  │       │  bind sessions   │              │  warrants (exp·rev·mode) │
 │ audit store      │ ◀──── │  consume ringbuf │ ◀─────────── │  rule_exec/write/net     │
 │ (PostgreSQL)     │ audit │                  │  ringbuf     │  events                  │
 └──────────────────┘       └──────────────────┘              ├──────────────────────────┤
          │                          ▲ unix socket             │ BPF programs             │
          ▼                 ┌──────────────────┐              │  lsm/bprm_check_security │
 ┌──────────────────┐       │ sshd             │              │  lsm/file_open · inode_* │
 │ Dashboard        │       │  pam_warrant.so  │  syscalls    │  lsm/socket_connect      │
 │ (React)          │       │  bash·sudo·vim   │ ───────────▶ │  tp/sched_process_fork   │
 └──────────────────┘       └──────────────────┘              └──────────────────────────┘
```

### Kernel maps

| Map | Type | Key → value | Role |
|---|---|---|---|
| `active_flag` | `PERCPU_ARRAY` | `0 → u8` | With no warrants, every hook passes immediately |
| `cgroup_warrant` | `HASH` | `cgroup_id → warrant_id` | 1st-layer binding |
| `task_warrant` | `TASK_STORAGE` | `task → warrant_id` | 2nd-layer binding, copied at fork |
| `warrants` | `HASH` | `warrant_id → struct warrant` | Expiry, subject, policy, revocation, mode, expiry behavior |
| `rule_exec` | `HASH` | `(policy, dev, ino) → u8` | Allowed binaries |
| `rule_write` | `HASH` | `(policy, dev, ino) → {effect, recursive}` | Write rules. Longest match, deny wins |
| `rule_net` | `LPM_TRIE` | `(policy, CIDR) → {proto, port}` | Allowed outbound |
| `events` | `RINGBUF` | → audit records | A skip in `(cpu, cpu_seq)` identifies a gap |

```c
struct warrant {            // 32 bytes. Comes from proto/warrant.proto
    __u64 expires_ns;       // bpf_ktime_get_boot_ns() base. warrantd converts from absolute time
    __u64 grace_ns;
    __u32 subject_id;
    __u32 policy_id;        // prefix of every rule_* key
    __u8  revoked;          // one byte for immediate revocation
    __u8  mode;             // 0 audit · 1 dry-run · 2 enforce
    __u8  on_expiry;        // 0 demote · 1 terminate · 2 grace
    __u8  break_glass;      // the only warrant that passes self-protection
    __u8  inspect_udp;      // also inspect UDP without connect
};
```

### Repository layout

```
proto/    protobuf schema — the single source of kernel structs, server entities and map values
bpf/      C · BPF programs (vmlinux.h is generated, not committed). wtest.sh · vsession.sh harnesses
agent/    Go · warrantd (cmd/warrantd · internal/{loader,bpfmap,pamsock,policy,ringbuf,upstream,store})
pam/      C · pam_warrant.so (under 200 lines)
server/   Java · Spring Boot central server
deploy/   bootstrap.sh · enable-bpf-lsm.sh · systemd/ · pki/ · keycloak/
bench/    measurement harnesses: overhead/ (hook overhead) · bypass/ (bypass paths) · pamtiming/ (PAM timing) · inode/ (inode stability)
docs/     planning documents · experiment log · flow document · architecture diagrams
```

---

## Tech stack

| Layer | Language | Key dependencies |
|---|---|---|
| BPF programs | C | libbpf · vmlinux.h · clang/LLVM 18+ · CO-RE |
| `warrantd` | Go 1.25+ | cilium/ebpf v0.22 · go:embed (the BPF object is embedded in the binary) · grpc-go v1.81 · protobuf-go v1.36 · x/sys/unix |
| PAM module | C | libpam |
| Central server | Java 25 (LTS) | Spring Boot 4.1.1 · Web MVC + virtual threads · Security (OIDC) · Data JPA · Flyway · `spring-boot-starter-grpc-server` · Lombok |
| Contract | protobuf | `proto/` 3 files — `warrant` · `agent` · `audit`. Java and Go generated code |
| DB | — | PostgreSQL 18 (declarative partitioning for audit events) |
| Dashboard | TypeScript | React 19 · Vite (separate repo) |
| Tests | — | Go `testing` + bufconn · JUnit 5 + Testcontainers · bats · shell harnesses (`wtest.sh` · `vsession.sh`) |

---

## Requirements

### Node (the server running warrantd)

| Item | Requirement | Check |
|---|---|---|
| Kernel | Linux 5.15+ · BTF · BPF LSM. Reference platforms: Ubuntu 24.04 (6.8) · Ubuntu 26.04 (7.0) · Rocky 9 | `ls /sys/kernel/btf/vmlinux` |
| LSM list | `bpf` in the `lsm=` boot parameter | `cat /sys/kernel/security/lsm` |
| cgroup | v2 (unified) | `stat -fc %T /sys/fs/cgroup` → `cgroup2fs` |
| Sessions | systemd-logind + `pam_systemd.so` (a `session-N.scope` per SSH login) | `systemctl status systemd-logind` |
| SSH | OpenSSH sshd with PAM (`UsePAM yes`) | |
| Privileges | root (BPF load, bpffs pin, PAM config) | |

### Build

| Tool | Version | Where |
|---|---|---|
| clang / LLVM | 18+ | `bpf/` |
| libbpf-dev · bpftool | distro packages | `bpf/`, harnesses |
| Go | 1.25+ | `agent/` |
| libpam0g-dev · gcc · make | distro packages | `pam/` |
| JDK | 25 | `server/` |
| Docker | Compose v2 | local PostgreSQL, server tests (Testcontainers) |
| bats | | `bench/bypass` |

---

## Installation

There are two ways: install from release builds (the usual way) or build from source (development). **Nodes need neither the repository nor build tools.**

```
① Central server (Docker)  ──  ② Dashboard (S3 + CloudFront)  ──  ③ Node (one get.sh line)  ──  ④ Warrants (dashboard)
```

### 1. Central server

Run the server and PostgreSQL with Docker Compose. The full EC2 procedure (including GitHub Actions and SSM) is in [`deploy/ec2/README.md`](deploy/ec2/README.md) (Korean).

- **Machine**: 2 GiB of memory or more. For t3.micro (1 GiB), set `SERVER_MEMORY=640m` in `.env` and add 2 GiB of swap. Use a fixed public address (Elastic IP).
- **Ports**: `9090` (gRPC — nodes) · `8080` (HTTP — dashboard). Port 22 is not needed.

```sh
# Mac — internal CA (once) and server certificate. Arguments are the names/addresses nodes use to reach the server (output in .cache/pki)
deploy/pki/pki.sh ca
deploy/pki/pki.sh server <server public DNS or IP>

# Server — put three things in /opt/session-warrant and start
#   compose.yaml  ← deploy/ec2/compose.yaml
#   .env          ← deploy/ec2/env.example, filled in (0600)
#   pki/          ← ca.pem · ca.key · server.pem · server.key (keys 0600)
cd /opt/session-warrant && sudo docker compose up -d --wait
curl -s localhost:8080/actuator/health        # {"status":"UP"}
```

- Why `ca.key` goes on the server: the server signs the certificates of nodes that join with an enrollment token. Manage it at the same level as the warrant signing key.
- **Accounts**: created through dashboard sign-up (email + password). Turn off admin self-sign-up with `WARRANT_DEV_SIGNUP_ADMIN=false` in `.env`,
  and define admins as config accounts `WARRANT_DEV_ACCOUNTS_<n>_{EMAIL,PASSWORD}`. Without a role (`_ROLES_0=REQUESTER` etc.) an account gets all three permissions: request, approve, audit.
  **Nobody can approve their own request or their own key, so keep at least two admins.**
- Once GitHub Actions is connected, every merge to `main` runs `.github/workflows/server-deploy.yml`: test → image (GHCR) → replace the server.

### 2. Dashboard

The dashboard is a separate repository, `session-warrant-web` (React). It deploys as merge to `main` → build → upload to S3 → CloudFront invalidation.
CloudFront sends the default path to S3 and **`/api/*` to the server's `:8080`** (no caching, cookies and headers forwarded). Page and API share one origin, so the login cookie just works.
The approval queue, warrants, SSH keys and audit records update **without a reload** over SSE (`/api/changes/stream` · `/api/audit/stream`). Setup is described in that repository's README.

### 3. Enrolling a node (warrantd)

Node conditions follow the [Requirements](#node-the-server-running-warrantd) above (x86_64 or aarch64, Ubuntu 24.04 / 26.04 and similar). The node only needs to reach the server's `9090`.

**① Admin — issue an enrollment token** (30 minutes, single use. Specify `hostname` to restrict it to that node)

```sh
curl -u <admin email>:<password> -X POST http://<server>:8080/api/nodes/join-tokens
#  → {"token":"swj_…","caPin":"sha256:…","expiresAt":…,"command":"curl … | sudo sh -s -- -join … -token … -ca-pin …"}
```

**② Node — run the response's `command` as is** (add `--ssh-keys` to log in with warrant keys registered in the dashboard)

```sh
curl -fsSL https://github.com/session-warrant/session-warrant/releases/latest/download/get.sh \
  | sudo sh -s -- -join <server>:9090 -token swj_… -ca-pin sha256:… --ssh-keys
```

What `get.sh` does:
1. Downloads the Release bundle for the node's architecture, checks it against `SHA256SUMS`, and unpacks it into `/opt/session-warrant`.
2. If `bpf` is missing from the kernel's `lsm=`, turns it on and stops → **run `sudo reboot`, then the same command again**. The token has not been used up to this point.
3. Creates the private key and CSR on the node, and sends the token only if the server CA's fingerprint matches `-ca-pin`, receiving a node certificate. **The private key never leaves the node.**
4. Installs and starts warrantd (19 BPF hooks, bpffs pin, `Before=ssh.service`).
5. Adds the `pam_warrant.so` line to `/etc/pam.d/sshd` and, if `--ssh-keys` was given, sshd's `AuthorizedKeysCommand`. Both come with a **10-minute revert timer**.
6. Prints a status table (`warrantd-setup --check`).

**③ Confirm — keep the current shell open, check that a login works from a new terminal, then**

```sh
sudo warrantd-setup --confirm-pam
sudo warrantd-setup --confirm-ssh-keys        # if you enabled --ssh-keys
```

If you do not confirm within 10 minutes, the PAM line and the ssh key setup are removed automatically (warrantd keeps running). This keeps a bad setting from locking you out of the server.

| Task | Command (on the node) |
|---|---|
| Status | `sudo warrantd-setup --check` · `sudo journalctl -u warrantd -o cat` |
| Update | `curl -fsSL …/releases/latest/download/get.sh \| sudo sh -s -- --no-pam --ssh-keys` — run without a token. Certificates and the PAM line are kept |
| Remove | `sudo warrantd-setup --uninstall` — also removes the PAM line and ssh key setup. Hooks detach only after a reboot |

If the server does not hold the CA key, build a bundle on the Mac with `deploy/pki/pki.sh bundle <node hostname> --upstream <server>:9090`
and install with `get.sh <bundle>.tar.gz`. Details are in [`deploy/README.md`](deploy/README.md) (Korean).

### 4. Issuing warrants (dashboard)

With `--ssh-keys` on the node, there is nothing else to do on the node. The dashboard labels are Korean; the English meaning is in parentheses.

1. **Requester** — in 「내 SSH 키」 (My SSH keys), add a public key (the one line of `~/.ssh/id_ed25519.pub`) → it can be used only after **another admin approves** it. One key can be registered to one person only.
2. **Requester** — in 「영장 신청」 (Request warrant), choose the target node · **login account** (Ubuntu `ubuntu`, Amazon Linux `ec2-user`) · reason · duration · mode · exec / write / network allowances.
   Without an approved key you cannot submit. Write paths must actually exist on the node (otherwise 「노드 거부」, rejected by node).
3. **Another admin** — approves in 「승인 큐」 (Approval queue); the server signs and sends it to the node, and 「노드 적용」 (applied on node) appears. Nobody can approve their own request.
4. Log in with `ssh <login account>@<node>`. Exec, writes and connections in that session appear in 「감사 검색」 (Audit search) with the warrant number.
   Revocation applies to open sessions immediately, and extensions go through the same approval queue.

A session gets a warrant only when **both the login account and the SSH key fingerprint** match. Logins without a warrant (existing `authorized_keys`, EC2 Instance Connect)
are not blocked; they are recorded in 「접속 현황」 (Access report) as `NO_WARRANT` (no warrant for that account) or `KEY_MISMATCH` (a warrant exists, but a different key).
**Check**: log in to the node any way you like; if a row appears in the access report, the whole path works.

---

### Building from source (development)

#### Environment check and BPF LSM

```sh
./deploy/bootstrap.sh              # kernel · BTF · lsm=bpf · toolchain
./deploy/bootstrap.sh --install    # install what is missing
sudo ./deploy/enable-bpf-lsm.sh    # append ,bpf to lsm= → reboot
cat /sys/kernel/security/lsm       # bpf must appear
```

`enable-bpf-lsm.sh` **only appends `,bpf` to the list that is active now.** Setting `lsm=bpf` alone drops AppArmor
and can break booting.

#### Server (local)

```sh
cd server
docker compose -f compose.yaml up -d --wait   # PostgreSQL 18 (host port 5433)
./gradlew bootRun                             # HTTP :8080 · gRPC :9090. Flyway creates the schema
# or the server as a container too — cannot run at the same time as bootRun
docker compose -f compose.yaml --profile server up -d --build --wait
```

The `dev` profile uses config-file accounts and sign-up, `mtls` puts node gRPC on mTLS, and `oidc` uses Keycloak login.
Run the dashboard with `npm run dev` in `session-warrant-web`. Vite forwards `/api` to `:8080`.

#### warrantd (build and install)

```sh
make -C bpf warrant.bpf.o && make -C pam
(cd agent && go build -o ../.cache/bin/warrantd ./cmd/warrantd)
sudo deploy/systemd/install.sh --check        # kernel (lsm=bpf) · install · center · PAM · boot order
sudo deploy/systemd/install.sh -upstream <central host>:9090 \
  -tls-cert <node>.pem -tls-key <node>.key -tls-ca ca.pem -trust-key <key_id>.pem --pam
sudo deploy/systemd/install.sh --confirm-pam  # after checking a login from a new connection
```

- `warrantd.service` is `Type=notify` · `Before=ssh.service`. sshd starts after the PAM socket is open, so sessions right after boot are tagged too.
- Maps and links are pinned at `/sys/fs/bpf/warrant`. Restarting warrantd keeps the tags, and hooks are not attached twice.
  **A new BPF object takes effect only after a reboot.**
- Remaining arguments go into `WARRANTD_ARGS` in `/etc/default/warrantd`.
- Put the central signing public key at `/etc/warrantd/keys/<key_id>.pem` (Ed25519 PKIX `PUBLIC KEY` PEM). Without a key, warrantd does not subscribe to warrant pushes.
- **To test without a central server**, write `Warrant` messages from `proto/warrant.proto` as a JSON array in `/etc/warrantd/warrants.json`
  ([example](deploy/systemd/warrants.example.json)). It is read once at startup, so run `sudo systemctl restart warrantd` after editing. It is unsigned, so for testing only.

#### Adding and removing PAM by hand (testing)

`install.sh --pam` (and the `get.sh` default) adds the line after `pam_motd` in `common-session` on Debian-family systems (so login MOTD scripts
don't mix into warrant decisions), and after `session include password-auth` on RHEL-family systems. `clear_console`, which Ubuntu's `~/.bash_logout`
runs at logout, is allowed to execute by default together with login shells.

> ⚠ Getting `/etc/pam.d/sshd` wrong locks you out of SSH. **Secure console access or a revert path first.**

```sh
sudo systemd-run --unit=pam-deadman --on-active=10min /usr/bin/make -C $PWD/pam disable   # reverts automatically after 10 minutes
sudo I_CAN_RECOVER=1 make -C pam enable-sshd TEST_SOCK=/run/warrantd/pam.sock
sudo systemctl stop pam-deadman.timer          # once a new login works from another terminal
sudo make -C pam test-detached TEST_SOCK=/run/warrantd/pam.sock   # simulate one session without a warrant, without PAM
sudo make -C pam disable                       # remove
```

#### Tests

```sh
cd server && ./gradlew test                    # needs Docker (Testcontainers)
cd agent && go test -race ./...                # Linux. On macOS: GOOS=linux go vet ./...
make -C bpf test                               # kernel decision harness (needs BPF LSM, uses sudo inside)
sudo bpf/vsession.sh                           # cross-check the three modes in a real session-N.scope
cd bench/bypass && make && sudo make test      # §04 bypass path table (bats)
```

---
