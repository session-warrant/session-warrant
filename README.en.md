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

**Nodes need neither the repository nor build tools.** With the central server and dashboard running, a node joins in three steps.

1. **Admin** — in the dashboard sidebar, 「노드 추가」 (Add node) → 「발급」 (Issue) → copy the install line.
2. **Node** — paste the copied line.
   ```sh
   curl -fsSL https://github.com/session-warrant/session-warrant/releases/latest/download/get.sh \
     | sudo sh -s -- -join <server>:9090 -token swj_… -ca-pin sha256:… --ssh-keys
   ```
   If BPF LSM is off in the kernel, it turns it on and stops. Run `sudo reboot`, then paste the same line again.
3. **Node** — keep the current shell open, check that a login works from a new terminal, then confirm. Without confirmation within 10 minutes, the settings revert automatically.
   ```sh
   sudo warrantd-setup --confirm-pam && sudo warrantd-setup --confirm-ssh-keys
   ```

The rest happens in the dashboard: register a key in 「내 SSH 키」 (My SSH keys) → another admin approves → 「영장 신청」 (Request warrant: target node, login account) → another admin approves → `ssh <login account>@<node>`.

| More | Document (Korean) |
|---|---|
| Deploying the central server and dashboard (EC2 · Docker · GitHub Actions · S3 + CloudFront) · accounts | [`deploy/ec2/README.md`](deploy/ec2/README.md) |
| Node update · removal · bundle install · `get.sh` details · `--ssh-keys` | [`deploy/README.md`](deploy/README.md) |
| Building from source · tests · manual PAM testing | [`deploy/README.md`](deploy/README.md) |
