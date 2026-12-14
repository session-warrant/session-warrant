# Session Warrant

[한국어](README.md) | **English**

**Scoped, time-limited SSH access, enforced by the kernel rather than the shell.**

## Contents

- [Overview](#overview)
- [Why](#why)
- [How it differs from prior work](#how-it-differs-from-prior-work)
- [Technical details](#technical-details)
- [Tech stack](#tech-stack)
- [Requirements](#requirements)
- [Installation](#installation)
- [Documents](#documents)

---

## Overview

Session Warrant attaches a **warrant** to every SSH session: who, why, until when, and what they
may do. The warrant is enforced by **eBPF LSM hooks** inside the Linux kernel, so it follows the
session through `sudo`, `su`, `nohup` and background jobs, and it expires on time even while the
session is still open.

Gateway-style SSH access control (Teleport, StrongDM, Boundary, …) controls the door.
Session Warrant controls **what happens after the door**. It complements a gateway rather than competing with one.

### Key properties

- **The kernel enforces it.** LSM hooks decide after the DAC permission check, so even uid 0 cannot step outside the warrant.
- **The mark follows the session.** It is attached twice, to the session cgroup and to the fork chain, so `sudo`, `su` and `nohup` do not shed it.
- **Expiry takes effect inside an open session.** No timers: every decision compares the clock. Revocation is one byte.
- **No round trip to user space while deciding.** If the central server or the node agent dies, already issued warrants keep being enforced.
- **Logins without a warrant are caught.** Logins that bypass the gateway are recorded with the person, key and source address.
- **From request to login, everything happens in the dashboard.** Register an SSH key → an admin approves → request a warrant → someone else approves → log in. Nobody edits the node's `authorized_keys` (`--ssh-keys`).
- **Rolled out as audit → dry-run → enforce.** Audit starts without a reboot; enforcement is switched on based on the data collected.
- **Cheap.** Reads are not controlled and a single write-bit test filters them out, so `file_open` costs under 1% even under write-saturated load.

---

## Why

On the host it does three things a gateway structurally cannot.

| Gateway limitation | On the host |
|---|---|
| **It can be bypassed.** One key added directly to `authorized_keys`, one emergency path, and the gateway is skipped | The host catches sessions without a warrant |
| **It cannot see inside the session.** `scp`, port forwarding and non-interactive commands after the shell is handed over are outside the protocol layer | `exec`, `connect` and file writes are decided per system call |
| **Attribution collapses.** Everyone logs in as `ec2-user` and runs `sudo`; the kernel sees only uid 0 | Every action carries a person's name, even inside containers |

To be honest: this product does not *remove* root. **It attaches a reason and a deadline to what root does.**
It is meaningless against a kernel exploit or a compromised boot path. What it does is stop someone who came in
through the normal path from going beyond what was approved, and make that record hard to forge.

### What a warrant looks like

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

You can imitate the same thing with `rbash` or `sudoers`, but that is bypassed from inside the session.
A warrant is enforced by LSM hooks, so it cannot be overturned from inside the session.

### What the user sees

Warrant: write under `/app`, 2 hours.

```
[14:03] $ vi /app/config.yml        → saved                under the /app directory inode
[14:05] $ sudo vi /etc/nginx.conf   → :w fails             uid 0 doesn't help: LSM runs after DAC
[14:12] $ curl https://evil.sh      → connect: EPERM       outbound not in the warrant
[14:20] $ nohup ./deploy.sh &       → runs                 the mark follows the child
[16:00] expiry                      → writes and outbound denied, the shell stays
```

The error is a plain `Permission denied`. The default on expiry is not termination but **demotion** —
the privileges die, the session and its work live on. Terminate or grace period can be chosen per warrant.

Each warrant picks a mode. **Audit** only records denials (`WOULD_DENY`), **dry-run** applies the policy to preview
what would be blocked, and **enforce** actually blocks. Audit mode alone already answers "how many logins a day come
in without a warrant" and gives an "organization-wide SSH access report" — start with audit without a reboot, and switch
on enforcement based on the data collected.

---

## How it differs from prior work

In one line: **what used to control only the login now also binds what root does after login to someone else's approval and a deadline.**

### What already exists

| Category | Examples | What it does | What differs here |
|---|---|---|---|
| Gateway SSH access control | Teleport · StrongDM · Boundary | Authentication, approval and session recording at login. Teleport's Enhanced Session Recording uses BPF to **record** commands and network activity (it does not block; Restricted Sessions, which blocked network only, was removed in v15) | Decides every system call after login |
| Runtime security | Falco · Tetragon | eBPF monitoring and blocking. The policy unit is the workload (container, binary, pod label) | The policy unit is **a person's session**, with a reason, deadline and approver |
| Per-command privilege management | sudo · BeyondTrust EPM-UL (`pbrun`) | Checks whether a command may run and records keystrokes | The kernel decides, so it also sees what happens *inside* an allowed command |
| eBPF LSM confinement research | BPFBox (CCSW'20) · BPFContain (2021) · OAMAC (2026) | Confines by process, container or execution origin | Has the notions of person, session, deadline and approval |
| Cloud IAM analysis | PMapper · Cloudsplaining | Finds privilege escalation paths created by granting two permissions together | The same idea applied to host policy (exec × write) — policy lint |

### Closest work: ssh-probe (Fournier, SSTIC 2021)

It follows an SSH session through its pid lineage, restricts it up to root, and grants temporary privileges bounded by
session, scope and time via OTP. **Session-level eBPF control was shown first by this work.** Session Warrant implements
what that paper left as limitations and future work, and adds an organizational approval model on top.

| | ssh-probe | Session Warrant |
|---|---|---|
| Enforcement point | kprobe + `bpf_override_return` — blocking requires a kernel build option (`CONFIG_BPF_KPROBE_OVERRIDE`), and it sees arguments in user memory at syscall entry | eBPF LSM hooks — decides on objects the kernel has resolved (inodes). This is the KRSI the paper names as future work |
| Session tracking | One layer: pid lineage | Two layers: session cgroup + fork chain |
| Widening privileges | The user enters an OTP and opens it themselves | **Opens only when someone else approves.** The server rejects self-approval, and reason, deadline and approver are kept as lineage |
| Where policy comes from | Local YAML on the node, per user | The center signs each warrant and pushes it; the node verifies the signature. It cannot be widened by editing on the node |
| Delegation (cron, systemd, docker) | Stated as a limitation. Suggests blocking the docker client and `/etc/crontab` as a stopgap | Turns the same hole into rules — the kernel decides the exec allowlist, delegation sockets (`AF_UNIX` to systemd, D-Bus, docker, containerd) and write rules (including spools), and at policy registration lint rejects a delegation binary combined with writes to its config. This semester is audit mode, so the kernel only records; D-Bus inheritance is Phase 2 ([known holes](#known-holes)) |
| Root trying to turn control off | Not covered | Self-protection — the kernel blocks killing the agent, unloading BPF, loading modules and so on |
| Logins bypassing the gateway | Covers only users with a profile | Records logins without a warrant with person, key and source |
| Performance evidence | No numbers | `file_open` cost under 1% under write-saturated load ([experiments](docs/experiments.md)) |

### What is not claimed as new

- Session-level eBPF control itself — ssh-probe came first.
- Leaking out of the session through delegation — ssh-probe documented it as a limitation. Here the response is made into automatic checks and kernel rules.
- Static checking of permission combinations — it already exists for cloud IAM. It was carried over to host policy.

The comparison above was compiled from published documentation and papers. We did not run experiments bypassing ssh-probe ourselves.

<details>
<summary>References</summary>

- G. Fournier, "Monitoring and protecting SSH sessions with eBPF", SSTIC 2021 — [paper](https://www.sstic.org/media/SSTIC2021/SSTIC-actes/monitoring_and_protecting_ssh_sessions_with_ebpf/SSTIC2021-Article-monitoring_and_protecting_ssh_sessions_with_ebpf-fournier.pdf) · [ssh-probe](https://github.com/Gui774ume/ssh-probe)
- Teleport — [Enhanced Session Recording](https://goteleport.com/docs/enroll-resources/server-access/guides/bpf-session-recording/) · [Restricted Sessions (14.x, removed in 15)](https://goteleport.com/docusaurus/ver/14.x/enroll-resources/server-access/guides/restricted-session)
- Tetragon — [Enforcement](https://tetragon.cilium.io/docs/concepts/enforcement/) · [K8s Policy Filtering](https://tetragon.cilium.io/docs/concepts/tracing-policy/k8s-filtering/)
- W. Findlay et al., [BPFBox (CCSW 2020)](https://people.scs.carleton.ca/~soma/pubs/findlay-ccsw2020.pdf) · [BPFContain (arXiv 2102.06972)](https://arxiv.org/abs/2102.06972)
- [OAMAC (arXiv 2601.14021)](https://arxiv.org/html/2601.14021v1)
- [BeyondTrust EPM-UL](https://docs.beyondtrust.com/epm-ul/docs/epm-ul-overview)
- IAM privilege escalation paths — [Unit 42 IAM-Deescalate (comparing PMapper and Cloudsplaining)](https://unit42.paloaltonetworks.com/iam-deescalate/) · [pathfinding.cloud](https://securitylabs.datadoghq.com/articles/introducing-pathfinding.cloud/)

</details>

---

## Technical details

Per-flow details (diagram, steps, rationale, code location) are in [`docs/flows.md`](docs/flows.md) (Korean).

### Architecture — three planes

The center issues warrants; `warrantd` on the node copies them into kernel maps and attaches them to SSH sessions.
**The kernel decides by looking only at those maps. There is no round trip to user space at decision time.**
If the center is unreachable or `warrantd` dies, warrants already in the maps keep being enforced and keep expiring.

![Session Warrant target architecture](docs/architecture.en.png)

*Target architecture. Source: [`docs/architecture.en.drawio`](docs/architecture.en.drawio) (open with draw.io).*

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

| Component | Language | Role |
|---|---|---|
| Central server (`server/`) | Java / Spring Boot | Approval, identity, warrant signing, audit storage, gRPC push to nodes |
| `warrantd` (`agent/`) | Go | Loads BPF, attaches hooks, pins to bpffs. Verifies warrant signatures, compiles policy (path → `(dev, ino)`, CIDR → LPM), binds sessions (account + SSH key fingerprint), consumes the ringbuf, uploads audit records |
| `pam_warrant.so` (`pam/`) | C | sshd PAM session stage, after `pam_systemd.so`. Resolves `XDG_SESSION_ID` → the `session-N.scope` cgroup id and sends it to warrantd with account, source address and `SSH_AUTH_INFO_0`. Does not wait, and never blocks login on failure |
| BPF programs (`bpf/`) | C | Exec, write, outbound and self-protection LSM hooks, fork propagation, the shared decision function |
| Dashboard (separate repo `session-warrant-web`) | TypeScript / React | Reads the server API. Warrants, approvals, access report, sessions without a warrant, gap intervals, audit search — live over SSE |

### The mark — two layers

Whether the product works at all hinges on one question: does the mark survive `sudo`, `su`, `nohup` and background jobs?
So it is attached twice.

1. **cgroup.** systemd-logind creates a `session-N.scope` for every SSH login. The warrant is keyed to that cgroup id.
   A hook finds it with a single `bpf_get_current_cgroup_id()`, independent of uid.
   Why the cgroup id and not the session number: `XDG_SESSION_ID` is reused — key it to the session number and the next session inherits someone else's warrant.
2. **Fork propagation.** In `sched_process_fork` the parent's mark is copied into the child's task storage.
   This covers processes that leave the cgroup.

| Done in the session | cgroup | fork chain | Mark |
|---|---|---|---|
| `nohup` · `setsid` · `&` · `sudo` · `su` | kept | kept | **kept** |
| `systemd-run --scope` | changes | kept | **kept (2nd layer)** |
| `systemd-run` · `systemctl start` · `at` · `cron` · `docker exec` | changes | broken | broken |

The last row is delegation: handing work to another daemon. Policy blocks it — the exec allowlist rejects those
binaries, and `socket_connect` cuts `AF_UNIX` connections to systemd, D-Bus and `docker.sock`.
Complete containment that inherits the warrant through D-Bus signals is Phase 2.

### Decision path

```
syscall → (after DAC) LSM hook
① active_flag                     ── no warrants at all ──▶ pass
② cgroup_warrant[my cgroup]
③ else task_warrant[me]           ── not managed ────────▶ pass
④ warrants[warrant_id]
⑤ revoked · expired               ── expired ────────────▶ decide by the demotion rules
⑥ rule_exec · rule_write · rule_net
⑦ audit record → ringbuf          every denial; allows only for exec and connect
⑧ mode == ENFORCE && denied → -EPERM   audit and dry-run only record
```

- **Expiry takes effect in the kernel.** Every decision compares `bpf_ktime_get_boot_ns()` with `expires_ns`.
  No timers, no process walks. Revocation is one byte (`revoked = 1`).
- **Reads are not controlled.** `file_open` filters reads with one line, `f_mode & FMODE_WRITE`.
  The price is paid with outbound denied by default — you can read, but you cannot send it out.
- **Audit and enforce share one decision function.** The mode only matters at ⑧. `kprobe/security_*` mirrors call
  the same function again and compare with the LSM decision. "It passed in audit but blocked once we enforced"
  cannot happen by construction.

### How a warrant reaches the node

```
Central Subscribe stream: all active warrants → ResyncComplete → changes from then on
   ▼
warrantd: verify the Ed25519 signature (over the bytes as received)
       → check target host · expiry · revision
       → compile policy → rule maps → warrant map → active_flag
   ▼
SSH login → pam_warrant.so → warrantd: warrant whose account + key fingerprint match → tag the cgroup
```

- The same warrant changes **only when its revision goes up.** Extension and revocation arrive as a new revision.
- A warrant that drops out of the server's list is **revoked, not deleted.** Deleting it would release sessions already bound to it as "not managed".
- If fewer warrants verify than the server announced (usually a key mismatch), the cleanup is skipped — so one misconfiguration does not revoke every good warrant.
- **The node reports what it applied.** Whether it loaded the warrant into the kernel, and if not, why (e.g. a policy path does not exist on the node), shows up in the dashboard approval queue as 「노드 적용」 (applied on node) or 「노드 거부」 (rejected by node).
- **With `--ssh-keys`, the warrant's key is the login permission.** sshd's `AuthorizedKeysCommand` asks warrantd "may this key log in to this account?", and only keys in a valid warrant are allowed. After revocation or expiry, new logins are refused. Existing `authorized_keys` and EC2 Instance Connect still work (recorded as sessions without a warrant).

### Kernel maps

| Map | Type | Key → value | Role |
|---|---|---|---|
| `active_flag` | `PERCPU_ARRAY` | `0 → u8` | With no warrants, every hook passes immediately |
| `cgroup_warrant` | `HASH` | `cgroup_id → warrant_id` | 1st-layer binding |
| `task_warrant` | `TASK_STORAGE` | `task → warrant_id` | 2nd-layer binding, copied on fork |
| `warrants` | `HASH` | `warrant_id → struct warrant` | Expiry, subject, policy, revocation, mode, expiry behavior |
| `rule_exec` | `HASH` | `(policy, dev, ino) → u8` | Allowed binaries |
| `rule_write` | `HASH` | `(policy, dev, ino) → {effect, recursive}` | Write rules. Longest match, deny wins |
| `rule_net` | `LPM_TRIE` | `(policy, CIDR) → {proto, port}` | Allowed outbound |
| `events` | `RINGBUF` | → audit records | A skip in `(cpu, cpu_seq)` is surfaced as a gap |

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

### Self-protection

"A boundary stronger than root" only holds if root cannot switch that boundary off. Inside a warrant session the following are blocked.
These are rules the product inserts, not policy, so a warrant author cannot open them even by mistake.

Five hooks — `lsm/bpf` · `task_kill` · `sb_umount` · `ptrace_access_check` · `kernel_module_request` — plus
denied writes to warrantd's own directories (`/var/lib/warrantd` · `/run/warrantd` · `/etc/warrantd`).

### Failure behavior

The enforcement path (kernel) fails **hard**; the issuance path (PAM, center) fails **soft**. The asymmetry is intended.

| Situation | Behavior |
|---|---|
| Central server unreachable | Warrants in the maps keep being enforced. Only new issuance stops. Audit records queue up and are resent after reconnect |
| `warrantd` dies | BPF is pinned to bpffs, so enforcement, expiry and revocation continue. systemd restarts it after 1 second |
| PAM cannot reach warrantd | **Login is allowed.** With fail-close, nobody gets in during an outage |
| `--ssh-keys` and warrantd is dead | No new logins with warrant keys. `authorized_keys` and the console (EC2 Instance Connect) still work — there is still a way in to fix it |
| One LSM hook fails to attach | warrantd does not start. Running without self-protection is the most dangerous state |

### Known holes

All four are recorded in audit mode and committed with skip reasons in `bench/bypass/known_holes.bats`.
They are not blocked, but they are not invisible.

| Hole | Cause | Answer |
|---|---|---|
| Write fd opened before expiry | `file_open` only looks at open time | `on_expiry=terminate`, or audit only |
| UDP without connect | `sendto` does not go through `socket_connect` | `lsm/socket_sendmsg` — enabled by the policy's `inspect_udp` |
| Delegation to another daemon | PID 1, atd, containerd-shim fork on your behalf | Exec allowlist + socket blocking + spool blocking. At policy registration lint rejects a delegation binary combined with writes to its config. D-Bus inheritance is Phase 2 |
| `kubectl exec` | Born in the container cgroup, no session scope | Bind to the next `runc exec` via an API server audit webhook. Phase 2 |

Separately from these four, **multi-call binaries** blur the unit of exec allowance. On Ubuntu 26.04, 115 coreutils commands such as
`ls`, `cat`, `id` and `chmod` are one file (the same inode), so allowing `ls` allows the rest. Write and connect decisions are unaffected,
and the audit record keeps the name (path) that was executed.

### Repository layout

```
proto/    protobuf schema — the single source of kernel structs, server entities and map values
bpf/      C · BPF programs (vmlinux.h is generated, not committed). wtest.sh · vsession.sh harnesses
agent/    Go · warrantd (cmd/warrantd · internal/{loader,bpfmap,pamsock,policy,ringbuf,upstream,store})
pam/      C · pam_warrant.so (under 200 lines)
server/   Java · Spring Boot central server
deploy/   bootstrap.sh · enable-bpf-lsm.sh · get.sh · systemd/ · pki/ · ec2/ · keycloak/
bench/    measurement harnesses: overhead/ (hook overhead) · bypass/ (bypass paths) · pamtiming/ (PAM timing) · inode/ (inode stability) · serverload/ (server load)
docs/     planning documents · experiment log · flow document · architecture diagrams
```

Each directory's `README.md` lists the constraints that layer must keep.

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

- **Four languages is a constraint.** BPF can only be C. PAM is `dlopen`ed into sshd's address space, so a Go runtime
  cannot go there. The center is fixed to Java. The agent is Go rather than Rust not for performance but for
  "can it be solved by searching when stuck".
- **CO-RE.** The same `warrant.bpf.o` loads unchanged on kernel 6.8 and 7.0. Nodes need no kernel headers or clang.
- **Signatures are over the protobuf-serialized bytes.** JSON has key-order and whitespace normalization problems. Ed25519 is built into the JDK.
- Versions are pinned. When bumping, follow the checklist in `CLAUDE.md`.

---

## Requirements

### Node (the server warrantd runs on)

| Item | Requirement | Check |
|---|---|---|
| Kernel | Linux 5.15+ · BTF · BPF LSM. Reference platforms: Ubuntu 24.04 (6.8) · Ubuntu 26.04 (7.0) · Rocky 9 | `ls /sys/kernel/btf/vmlinux` |
| LSM list | `bpf` in the `lsm=` boot parameter | `cat /sys/kernel/security/lsm` |
| cgroup | v2 (unified) | `stat -fc %T /sys/fs/cgroup` → `cgroup2fs` |
| Sessions | systemd-logind + `pam_systemd.so` (a `session-N.scope` per SSH login) | `systemctl status systemd-logind` |
| SSH | OpenSSH sshd with PAM (`UsePAM yes`) | |
| Privileges | root (BPF load, bpffs pin, PAM config) | |

### Central server

| Item | Requirement |
|---|---|
| Memory | 2 GiB or more (1 GiB works with `SERVER_MEMORY=640m` + 2 GiB swap) |
| Runtime | Docker + Compose v2 (image: GHCR `session-warrant-server`) |
| Ports | `9090` node gRPC (mTLS) · `8080` dashboard API (through CloudFront) |

### Build (only when building from source)

| Tool | Version | Used by |
|---|---|---|
| clang / LLVM | 18+ | `bpf/` |
| libbpf-dev · bpftool | distro packages | `bpf/`, harnesses |
| Go | 1.25+ | `agent/` |
| libpam0g-dev · gcc · make | distro packages | `pam/` |
| JDK | 25 — **no need to install**, Gradle (foojay) fetches it | `server/` |
| Docker | Compose v2 | local PostgreSQL, server tests (Testcontainers) |
| bats | | `bench/bypass` |

`./deploy/bootstrap.sh` checks the items above as a table, and `--install` installs what is missing on Ubuntu 22.04 / 24.04.

- **Develop BPF LSM on physical hardware rather than a VM.** It is tied to boot parameters and kernel BTF; with a virtualization
  layer in between you keep wondering "is this a kernel problem or a virtualization problem". Editing and compiling can happen in a VM.
- On macOS only `server/` and `agent/internal/{upstream,store,pamsock,pb}` build and test. The rest is Linux-only.

---

## Installation

There are two paths: install from release builds (the usual way) or build from source (development). **Nodes need neither the repo nor build tools.**

```
① Central server (Docker)  ──  ② Dashboard (S3 + CloudFront)  ──  ③ Node (one get.sh line)  ──  ④ Warrants (dashboard)
```

### 1. Central server

Run the server + PostgreSQL with Docker Compose. The full EC2 procedure (including GitHub Actions and SSM) is in [`deploy/ec2/README.md`](deploy/ec2/README.md) (Korean).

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

- Why `ca.key` goes to the server: the server signs the certificates of nodes that join with an enrollment token. Treat it like the warrant signing key.
- **Accounts**: created through dashboard sign-up (email + password). Turn off admin self-sign-up with `WARRANT_DEV_SIGNUP_ADMIN=false` in `.env`,
  and define admins as config accounts `WARRANT_DEV_ACCOUNTS_<n>_{EMAIL,PASSWORD}`. Without a role (`_ROLES_0=REQUESTER` etc.) an account gets all three: request, approve, audit.
  **Nobody can approve their own request or their own key, so keep at least two admins.**
- Once GitHub Actions is connected, every merge to `main` runs `.github/workflows/server-deploy.yml`: test → image (GHCR) → replace the server.

### 2. Dashboard

A separate repository, `session-warrant-web` (React). Merge to `main` → build → upload to S3 → CloudFront invalidation.
CloudFront sends the default path to S3 and **`/api/*` to the server's `:8080`** (no caching, cookies and headers forwarded). Page and API share one origin, so the login cookie just works.
The approval queue, warrants, SSH keys and audit records follow along **without a reload** over SSE (`/api/changes/stream` · `/api/audit/stream`). Setup is in that repository's README.

### 3. Enrolling a node (warrantd)

See [Requirements](#node-the-server-warrantd-runs-on) — x86_64 or aarch64, Ubuntu 24.04 / 26.04 and similar. The node only needs to reach the server's `9090`.

**① Admin — issue an enrollment token** (30 minutes, single use. Pass `hostname` to restrict it to that node)

```sh
curl -u <admin email>:<password> -X POST http://<server>:8080/api/nodes/join-tokens
#  → {"token":"swj_…","caPin":"sha256:…","expiresAt":…,"command":"curl … | sudo sh -s -- -join … -token … -ca-pin …"}
```

**② Node — run the response's `command` as is** (add `--ssh-keys` to allow logins with warrant keys from the dashboard)

```sh
curl -fsSL https://github.com/session-warrant/session-warrant/releases/latest/download/get.sh \
  | sudo sh -s -- -join <server>:9090 -token swj_… -ca-pin sha256:… --ssh-keys
```

What `get.sh` does:
1. Downloads the Release bundle for the node's architecture, checks it against `SHA256SUMS`, and unpacks it into `/opt/session-warrant`.
2. If `bpf` is missing from the kernel's `lsm=`, turns it on and stops → **`sudo reboot`, then run the same command again**. The token has not been used yet.
3. Creates the private key and CSR on the node, and sends the token only after the server CA's fingerprint matches `-ca-pin`, receiving a node certificate. **The private key never leaves the node.**
4. Installs and starts warrantd (19 BPF hooks, bpffs pin, `Before=ssh.service`).
5. Adds the `pam_warrant.so` line to `/etc/pam.d/sshd` and, with `--ssh-keys`, sshd's `AuthorizedKeysCommand` — both with a **10-minute revert timer**.
6. Prints a status table (`warrantd-setup --check`).

**③ Confirm — keep the current shell open, check that a login works from a new terminal, then**

```sh
sudo warrantd-setup --confirm-pam
sudo warrantd-setup --confirm-ssh-keys        # if you enabled --ssh-keys
```

If you do not confirm within 10 minutes, the PAM line and the ssh key setup are removed automatically (warrantd keeps running). This keeps a mistake from locking you out.

| Task | Command (on the node) |
|---|---|
| Status | `sudo warrantd-setup --check` · `sudo journalctl -u warrantd -o cat` |
| Update | `curl -fsSL …/releases/latest/download/get.sh \| sudo sh -s -- --no-pam --ssh-keys` — no token needed. Certificates and the PAM line stay |
| Remove | `sudo warrantd-setup --uninstall` — including the PAM line and ssh key setup. Hooks detach only after a reboot |

If the server does not hold the CA key, build a bundle on the Mac with `deploy/pki/pki.sh bundle <node hostname> --upstream <server>:9090`
and install with `get.sh <bundle>.tar.gz`. Details in [`deploy/README.md`](deploy/README.md) (Korean).

### 4. Granting warrants (dashboard)

With `--ssh-keys` on the node, nobody touches the node. The dashboard labels are Korean; the English meaning is in parentheses.

1. **Requester** — in 「내 SSH 키」 (My SSH keys), add a public key (the one line of `~/.ssh/id_ed25519.pub`) → it is used only after **another admin approves** it. One key can be registered to one person only.
2. **Requester** — 「영장 신청」 (Request warrant): target node · **login account** (Ubuntu `ubuntu`, Amazon Linux `ec2-user`) · reason · duration · mode · exec / write / network allowances.
   Without an approved key you cannot submit. Write paths must actually exist on the node (otherwise 「노드 거부」, rejected by node).
3. **Another admin** — approves in 「승인 큐」 (Approval queue) → the server signs and pushes to the node → 「노드 적용」 (applied on node). Nobody can approve their own request.
4. `ssh <login account>@<node>` — exec, writes and connections in that session appear in 「감사 검색」 (Audit search) with the warrant number.
   Revocation takes effect on open sessions immediately, and extensions go through the same approval queue.

A session gets a warrant only when **both the login account and the SSH key fingerprint** match. Logins without a warrant (existing `authorized_keys`, EC2 Instance Connect)
are not blocked; they appear in 「접속 현황」 (Access report) as `NO_WARRANT` (no warrant for that account) or `KEY_MISMATCH` (a warrant exists, but a different key).
**Check**: log in to the node any way you like; if a row appears in the access report, it works end to end.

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

The `dev` profile gives config-file accounts and sign-up, `mtls` puts node gRPC on mTLS, and `oidc` logs in through Keycloak.
For the dashboard, run `npm run dev` in `session-warrant-web` — Vite forwards `/api` to `:8080`.

#### warrantd (build and install)

```sh
make -C bpf warrant.bpf.o && make -C pam
(cd agent && go build -o ../.cache/bin/warrantd ./cmd/warrantd)
sudo deploy/systemd/install.sh --check        # kernel (lsm=bpf) · install · center · PAM · boot order
sudo deploy/systemd/install.sh -upstream <central host>:9090 \
  -tls-cert <node>.pem -tls-key <node>.key -tls-ca ca.pem -trust-key <key_id>.pem --pam
sudo deploy/systemd/install.sh --confirm-pam  # after checking a login from a new connection
```

- `warrantd.service` is `Type=notify` · `Before=ssh.service`. sshd starts only after the PAM socket is open — sessions right after boot are tagged too.
- Maps and links are pinned at `/sys/fs/bpf/warrant`. Restarting warrantd keeps the tags, and hooks are not attached twice.
  **A new BPF object takes effect only after a reboot.**
- Remaining arguments go into `WARRANTD_ARGS` in `/etc/default/warrantd`.
- The central signing public key lives at `/etc/warrantd/keys/<key_id>.pem` (Ed25519 PKIX `PUBLIC KEY` PEM). Without a key, warrantd does not subscribe to warrant pushes.
- **To test without a center**, write `Warrant` messages from `proto/warrant.proto` as a JSON array in `/etc/warrantd/warrants.json`
  ([example](deploy/systemd/warrants.example.json)). It is read once at startup, so run `sudo systemctl restart warrantd` after editing. It is unsigned, so for testing only.

#### Adding and removing PAM by hand (testing)

Where `install.sh --pam` (and the `get.sh` default) puts the line: on Debian-family systems in `common-session`, after `pam_motd` (so login MOTD scripts
don't mix into warrant decisions); on RHEL-family systems after `session include password-auth`. `clear_console`, which Ubuntu's `~/.bash_logout`
runs at logout, is allowed by default together with login shells.

> ⚠ Getting `/etc/pam.d/sshd` wrong locks you out of SSH. **Secure console access or a revert path first.**

```sh
sudo systemd-run --unit=pam-deadman --on-active=10min /usr/bin/make -C $PWD/pam disable   # reverts by itself after 10 minutes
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

## Documents

The planning documents are in Korean.

| Document | Contents |
|---|---|
| [`docs/session-warrant-plan.html`](docs/session-warrant-plan.html) | Concept, plan, architecture (§01 – §19) |
| [`docs/session-warrant-tech-stack.html`](docs/session-warrant-tech-stack.html) | Technology choices and rationale |
| [`docs/session-warrant-ebpf-fields.html`](docs/session-warrant-ebpf-fields.html) | Every value BPF extracts |
| [`docs/flows.md`](docs/flows.md) | The 11 core flows — startup, warrant install, session binding, kernel decision, audit upload, … |
| [`docs/experiments.md`](docs/experiments.md) | Feasibility experiments — overhead, tag propagation, PAM timing |
| [`deploy/README.md`](deploy/README.md) | Operating details: systemd unit, warrant file, central keys, node certificates |
| [`docs/architecture.en.drawio`](docs/architecture.en.drawio) | Architecture diagram source ([한국어](docs/architecture.drawio)) |
