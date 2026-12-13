#!/bin/sh
# 노드에 warrantd 를 설치하고 켠다 — 바이너리 · BPF 오브젝트 · 유닛 · 노드 인증서 · 서명 키 · PAM 줄까지.
# 리포 최상단에서, 빌드가 끝난 뒤 (빌드는 노드와 같은 아키텍처의 빌드 기계에서):
#   make -C bpf warrant.bpf.o && make -C pam && (cd agent && go build -o ../.cache/bin/warrantd ./cmd/warrantd)
#
# 보통은 이 파일을 직접 부르지 않는다 — 노드에서는 deploy/get.sh 한 줄이 Release 묶음을 받아 이걸 부른다(deploy/README.md).
# 설치하면 이 파일이 /usr/local/sbin/warrantd-setup 으로 깔린다. 그 뒤로는 어디서든 sudo warrantd-setup --check 처럼 쓴다.
#
#   sudo deploy/systemd/install.sh --check                  커널 준비 · 설치 상태를 표로. 아무것도 안 바꾼다
#   sudo deploy/systemd/install.sh [옵션] [warrantd 인자…]   설치 · 기동
#       -join ADDR -token T -ca-pin P      등록 토큰으로 중앙에서 노드 인증서를 받는다 — 키는 이 노드에서 만든다.
#                                          토큰은 POST /api/nodes/join-tokens (승인자). ADDR 은 중앙 gRPC(host:9090)
#       -bundle F                          노드 꾸러미(deploy/pki/pki.sh bundle) — 인증서 · CA · 서명 키 · 중앙 주소를 한 번에
#       -tls-cert F -tls-key F -tls-ca F   /etc/warrantd/tls 로 복사하고 그 경로를 warrantd 에 넘긴다 (셋 다 또는 없음)
#       -trust-key F                       중앙 서명 공개키 → /etc/warrantd/keys. 이름이 <key_id>.pem 이어야 한다. 여러 번 가능
#       --pam                              /etc/pam.d/sshd 에 pam_warrant.so 줄. 10분 원복 타이머가 먼저 걸린다
#       --ssh-keys                         유효한 영장의 키로 ssh 접속을 허가한다(sshd AuthorizedKeysCommand). authorized_keys 는 그대로.
#                                          EC2 Instance Connect 처럼 이미 있던 명령은 먼저 부른다. 10분 원복 타이머가 먼저 걸린다
#   sudo deploy/systemd/install.sh --confirm-pam            새 접속으로 로그인을 확인한 뒤 — 원복 타이머를 끈다
#   sudo deploy/systemd/install.sh --confirm-ssh-keys       --ssh-keys 뒤 새 접속을 확인하고 — 원복 타이머를 끈다
#   sudo deploy/systemd/install.sh --uninstall              유닛 · 바이너리 · PAM 줄 제거. pin · /etc/warrantd 는 남긴다
#
# 나머지 인자(-upstream 등)는 /etc/default/warrantd 의 WARRANTD_ARGS 가 된다. warrantd 인자 없이 다시 돌리면
# (재빌드 뒤 재설치) 기존 파일을 그대로 쓰고, 주면 옛 파일을 .bak 으로 두고 새로 쓴다.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
# Run as the installed warrantd-setup, the artifacts are where deploy/get.sh unpacked the release.
[ -f "$ROOT/deploy/systemd/install.sh" ] || ROOT=/opt/session-warrant
UNIT=warrantd.service
PIN_DIR=/sys/fs/bpf/warrant
ETC=/etc/warrantd
DEFAULTS=/etc/default/warrantd

PAM_FILE=/etc/pam.d/sshd
PAM_TAG=warrant-pam-line            # pam/Makefile 과 같은 표시 — 어느 쪽이 넣었든 서로 뺄 수 있다
PAM_MARK="# $PAM_TAG — warrantd-setup(deploy/systemd/install.sh)이 넣었다. sudo warrantd-setup --uninstall 로 뺀다"
PAM_LINE='session  optional  pam_warrant.so'
DEADMAN=warrant-pam-deadman
DEADMAN_AFTER=${DEADMAN_AFTER:-10min}   # shorter only for testing the revert
SETUP=/usr/local/sbin/warrantd-setup

AKC=/usr/lib/warrant/authorized-keys      # sshd runs this; it and its directories must be root-owned
AKC_TAG=warrant-ssh-keys
AKC_CONF=/etc/ssh/sshd_config.d/00-$AKC_TAG.conf
AKC_DEADMAN=warrant-ssh-keys-deadman

# What to tell the operator to run next: the installed command once there is one, this file before that.
SELF=$0
[ -x "$SETUP" ] && SELF=warrantd-setup

die() { echo "ERROR: $*" >&2; exit 1; }

pam_secdir() {
    f=$(ls /lib/*/security/pam_unix.so /lib64/security/pam_unix.so /lib/security/pam_unix.so 2>/dev/null | head -1)
    [ -n "$f" ] && dirname "$f"
}

# Before warrantd had a loader, warrant-bpf.service pinned links in warrant-progs. loader looks in
# warrant/links, so leaving them would hang a second copy of every program on every hook.
remove_bpftool_install() {
    systemctl disable --now warrant-bpf.service 2>/dev/null || true
    rm -f /etc/systemd/system/warrant-bpf.service /usr/lib/warrant/load-bpf.sh
    if [ -d /sys/fs/bpf/warrant-progs ]; then
        systemctl stop "$UNIT" 2>/dev/null || true
        rm -rf /sys/fs/bpf/warrant-progs "$PIN_DIR"
        echo "옛 bpftool pin 을 지웠다 (warrant-progs · warrant)"
    fi
}

# ── PAM ─────────────────────────────────────────────────────────────

pam_present() { grep -q "$PAM_TAG" "$PAM_FILE" 2>/dev/null; }
pam_current() { pam_place "$PAM_FILE" 2>/dev/null | cmp -s - "$PAM_FILE"; }
pam_remove() { pam_present && sed -i "/$PAM_TAG/,+1d" "$PAM_FILE" && echo "PAM: $PAM_FILE 에서 뺐다"; true; }

deadman_stop() {
    systemctl stop "$DEADMAN.timer" "$DEADMAN.service" 2>/dev/null || true
    systemctl reset-failed "$DEADMAN.service" "$DEADMAN.timer" 2>/dev/null || true
}

# The revert must not depend on this repo or the module still being there, so it is a bare sed.
deadman_arm() {
    deadman_stop
    systemd-run --quiet --unit="$DEADMAN" --on-active="$DEADMAN_AFTER" \
        /bin/sh -c "sed -i '/$PAM_TAG/,+1d' $PAM_FILE" \
        || die "원복 타이머를 못 걸었다 — PAM 줄은 넣지 않았다"
}

# pam_place FILE: FILE without our lines, then our two lines put back in the right place, on stdout.
# After the line that runs pam_systemd.so, so session-N.scope exists before us (§11 T1): common-session on
# Debian/Ubuntu, "session include password-auth" (or system-auth) on RHEL-family (Amazon Linux 2023, Rocky).
# And after any pam_motd below that: pam_motd runs /etc/update-motd.d as root inside the session scope,
# and tagged first, every login would record dozens of judgments that no person made.
# The shell is exec'd only after the whole session stack, so going later leaves no tagging gap.
pam_place() {
    strip=$(mktemp) || return 1
    sed "/$PAM_TAG/,+1d" "$1" > "$strip" || { rm -f "$strip"; return 1; }
    awk -v mark="$PAM_MARK" -v line="$PAM_LINE" '
        NR == FNR {
            if (!a && /^[[:space:]]*(@include[[:space:]]+common-session|session.*pam_systemd\.so|session[[:space:]]+(include|substack)[[:space:]]+(password-auth|system-auth))/) a = FNR
            if (a && /^[[:space:]]*session.*pam_motd\.so/) m = FNR
            next
        }
        { print }
        a && FNR == (m > a ? m : a) { print mark; print line }
    ' "$strip" "$strip"
    rc=$?
    rm -f "$strip"
    return $rc
}

install_pam() {
    so="$ROOT/pam/pam_warrant.so"
    [ -f "$so" ] || die "없다: $so — make -C pam 을 먼저"
    secdir=$(pam_secdir) || die "PAM 모듈 디렉터리를 못 찾았다 (pam_unix.so 가 없다)"
    [ -f "$PAM_FILE" ] || die "$PAM_FILE 이 없다"

    # install(1) writes a new inode, so sshd processes that already mapped the old .so keep it intact.
    install -o root -g root -m 0644 "$so" "$secdir/pam_warrant.so"

    if pam_current; then
        echo "PAM: $PAM_FILE 에 이미 들어가 있다 (원복 타이머 안 건다)"
        return
    fi
    # A test line from pam/Makefile (socket=…) or one in an older spot is replaced by the product line.
    new="$PAM_FILE.$PAM_TAG-new"
    cp -a "$PAM_FILE" "$PAM_FILE.$PAM_TAG-bak"
    cp -a "$PAM_FILE" "$new"
    pam_place "$PAM_FILE.$PAM_TAG-bak" > "$new"
    grep -q "$PAM_TAG" "$new" || { rm -f "$new"; die "삽입 지점이 없다 ($PAM_FILE 에 common-session · password-auth · system-auth · pam_systemd 가 다 없다)"; }

    deadman_arm
    mv "$new" "$PAM_FILE"
    echo "PAM: $PAM_FILE 에 넣었다 (백업 $PAM_FILE.$PAM_TAG-bak)"
    grep -n -A1 "$PAM_TAG" "$PAM_FILE" | sed 's/^/      /'
    PAM_ARMED=1
}

confirm_pam() {
    if ! pam_present; then
        deadman_stop
        die "$PAM_FILE 에 줄이 없다 — 원복 타이머가 이미 뺐을 수 있다. 다시: sudo $SELF --pam"
    fi
    if systemctl is-active --quiet "$DEADMAN.timer"; then
        deadman_stop
        echo "PAM: 확정했다. 원복 타이머를 껐다"
    else
        echo "PAM: 원복 타이머가 없다 — 이미 확정된 상태다"
    fi
}

# ── ssh 키 (AuthorizedKeysCommand) ─────────────────────────────────────

ssh_unit() { for u in ssh sshd; do systemctl cat "$u.service" >/dev/null 2>&1 && { echo "$u"; return; }; done; return 1; }
akc_dropin() { echo "/etc/systemd/system/$(ssh_unit).service.d/zz-$AKC_TAG.conf"; }
akc_present() { [ -f "$AKC_CONF" ] || [ -f "$(akc_dropin)" ]; }

akc_stop_deadman() {
    systemctl stop "$AKC_DEADMAN.timer" "$AKC_DEADMAN.service" 2>/dev/null || true
    systemctl reset-failed "$AKC_DEADMAN.service" "$AKC_DEADMAN.timer" 2>/dev/null || true
}

# Called by --uninstall and the revert timer's copy of it: put sshd back as it was and restart it.
# Open sessions survive an sshd restart; only new logins use the restored settings.
akc_remove() {
    akc_present || return 0
    rm -f "$AKC_CONF" "$(akc_dropin)"
    systemctl daemon-reload
    systemctl restart "$(ssh_unit)" && echo "ssh 키: 뺐다 (sshd 재시작)"
}

# The ExecStart sshd currently gets from systemd, minus ours: EC2 Instance Connect on Ubuntu passes
# AuthorizedKeysCommand with -o there, and -o beats anything in sshd_config.
akc_execstart() {
    systemctl cat "$(ssh_unit).service" 2>/dev/null | awk -v tag="$AKC_TAG" '
        /^# \// { skip = index($0, tag) > 0 }
        !skip && /^ExecStart=/ { line = $0 }
        END { print line }'
}

install_ssh_keys() {
    unit=$(ssh_unit) || die "sshd 유닛(ssh.service · sshd.service)을 못 찾았다"
    rm -f "$AKC_CONF" "$(akc_dropin)"
    # Reinstall: without a reload systemctl cat still lists our removed drop-in, fails on it,
    # and the EIC ExecStart is missed — we fell into config mode, which -o overrides (2026-12-13).
    systemctl daemon-reload
    exec_line=$(akc_execstart)
    prev=; user=
    case "$exec_line" in
        *AuthorizedKeysCommand\ *)
            mode=systemd
            prev=$(printf '%s' "$exec_line" | sed -n 's/.*-o "AuthorizedKeysCommand \([^"]*\)".*/\1/p' | sed 's/%%/%/g')
            user=$(printf '%s' "$exec_line" | sed -n 's/.*-o "AuthorizedKeysCommandUser \([^"]*\)".*/\1/p') ;;
        *)
            mode=config
            prev=$(sshd -T 2>/dev/null | sed -n 's/^authorizedkeyscommand //p')
            user=$(sshd -T 2>/dev/null | sed -n 's/^authorizedkeyscommanduser //p')
            [ "$prev" = none ] && prev=
            [ "$user" = none ] && user= ;;
    esac
    [ -n "$user" ] || user=nobody
    chain=
    if [ -n "$prev" ]; then
        chain=$(printf '%s' "$prev" | sed 's/%u/"$1"/g; s/%f/"$2"/g; s/%t/"$3"/g; s/%k/"$4"/g')
        echo "ssh 키: 기존 명령을 먼저 부른다 — $prev"
    fi

    install -d -o root -g root -m 0755 /usr/lib/warrant
    tmp=$(mktemp)
    cat > "$tmp" <<WRAP
#!/bin/sh
# sshd AuthorizedKeysCommand: <user> <fingerprint> <type> <base64 key>. warrantd-setup --ssh-keys 가 썼다.
# 먼저 원래 명령(있으면)의 키를, 그다음 유효한 영장의 키를 낸다. authorized_keys 파일은 sshd 가 따로 읽는다.
${chain:+$chain 2>/dev/null}
exec /usr/local/sbin/warrantd authorized-keys "\$1" "\$3" "\$4"
WRAP
    install -o root -g root -m 0755 "$tmp" "$AKC"
    rm -f "$tmp"

    cmd="$AKC %u %f %t %k"
    if [ "$mode" = systemd ]; then
        sshd -t -o "AuthorizedKeysCommand $cmd" -o "AuthorizedKeysCommandUser $user" || die "sshd -t 실패 — 아무것도 안 바꿨다"
        new=$(printf '%s' "$exec_line" | sed "s|-o \"AuthorizedKeysCommand [^\"]*\"|-o \"AuthorizedKeysCommand $AKC %%u %%f %%t %%k\"|")
        install -d -m 0755 "$(dirname "$(akc_dropin)")"
        akc_arm
        printf '# %s — warrantd-setup --ssh-keys 가 넣었다. sudo warrantd-setup --uninstall 로 뺀다\n[Service]\nExecStart=\n%s\n' \
            "$AKC_TAG" "$new" > "$(akc_dropin)"
        systemctl daemon-reload
        echo "ssh 키: $(akc_dropin)"
    else
        grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config \
            || die "/etc/ssh/sshd_config 에 sshd_config.d Include 가 없다 — 아무것도 안 바꿨다"
        akc_arm
        printf '# %s — warrantd-setup --ssh-keys 가 넣었다. sudo warrantd-setup --uninstall 로 뺀다\nAuthorizedKeysCommand %s\nAuthorizedKeysCommandUser %s\n' \
            "$AKC_TAG" "$cmd" "$user" > "$AKC_CONF"
        if ! sshd -t || [ "$(sshd -T 2>/dev/null | sed -n 's/^authorizedkeyscommand //p')" != "$cmd" ]; then
            rm -f "$AKC_CONF"; akc_stop_deadman
            die "sshd 가 이 설정을 안 쓴다(앞선 설정이 이긴다) — 되돌렸다"
        fi
        echo "ssh 키: $AKC_CONF"
    fi
    systemctl restart "$unit" || { akc_remove; akc_stop_deadman; die "sshd 재시작 실패 — 되돌렸다"; }
    AKC_ARMED=1
}

# The revert must work even if this script is gone, so it carries its own commands.
akc_arm() {
    akc_stop_deadman
    systemd-run --quiet --unit="$AKC_DEADMAN" --on-active="$DEADMAN_AFTER" /bin/sh -c \
        "rm -f $AKC_CONF $(akc_dropin); systemctl daemon-reload; systemctl restart $(ssh_unit)" \
        || die "원복 타이머를 못 걸었다 — 아무것도 안 바꿨다"
}

confirm_ssh_keys() {
    if ! akc_present; then
        akc_stop_deadman
        die "ssh 키 설정이 없다 — 원복 타이머가 이미 뺐을 수 있다. 다시: sudo $SELF --ssh-keys"
    fi
    if systemctl is-active --quiet "$AKC_DEADMAN.timer"; then
        akc_stop_deadman
        echo "ssh 키: 확정했다. 원복 타이머를 껐다"
    else
        echo "ssh 키: 원복 타이머가 없다 — 이미 확정된 상태다"
    fi
}

# ── 상태 표 ─────────────────────────────────────────────────────────

row() { printf '  %s: %s\n' "$1" "$2"; }   # printf widths count bytes, so Korean labels would not align

check() {
    echo "커널"
    if grep -qw bpf /sys/kernel/security/lsm 2>/dev/null; then row "lsm" "✓ bpf 있음"
    else row "lsm" "✗ bpf 없음 ← sudo $ROOT/deploy/enable-bpf-lsm.sh && sudo reboot"; fi
    if [ -f /sys/kernel/btf/vmlinux ]; then row "BTF" "✓"; else row "BTF" "✗ /sys/kernel/btf/vmlinux 없음"; fi

    echo "warrantd"
    if [ -x /usr/local/sbin/warrantd ]; then row "바이너리" "✓"; else row "바이너리" "✗ 설치 안 됨"; fi
    if [ -f /usr/lib/warrant/warrant.bpf.o ]; then row "BPF 오브젝트" "✓"; else row "BPF 오브젝트" "✗ 설치 안 됨"; fi
    row "서비스" "$(systemctl is-active "$UNIT" 2>/dev/null || true) / $(systemctl is-enabled "$UNIT" 2>/dev/null || true)"
    if [ -d "$PIN_DIR" ]; then row "pin" "✓ $PIN_DIR"; else row "pin" "✗ 없음"; fi
    hooks=$(journalctl -b -u "$UNIT" -o cat 2>/dev/null | grep 'hooks attached' | tail -1)
    row "훅" "${hooks:-기록 없음 (이번 부팅)}"
    args=$(sed -n 's/^WARRANTD_ARGS=//p' "$DEFAULTS" 2>/dev/null || true)
    row "인자" "${args:-(없음)}"

    echo "중앙"
    n=0; for f in "$ETC"/tls/*.pem "$ETC"/tls/*.key; do [ -f "$f" ] && n=$((n+1)); done
    row "노드 인증서" "$n 개 파일 in $ETC/tls"
    n=0; for f in "$ETC"/keys/*.pem; do [ -f "$f" ] && n=$((n+1)); done
    if [ "$n" -gt 0 ]; then row "서명 키" "✓ $n 개"; else row "서명 키" "없음 — 중앙 영장을 구독하지 않는다"; fi
    up=$(journalctl -b -u "$UNIT" -o cat 2>/dev/null | grep -E 'resync complete|RESYNC SKIPPED' | tail -1)
    row "구독" "${up:-기록 없음 (이번 부팅)}"

    echo "PAM"
    secdir=$(pam_secdir || true)
    if [ -n "$secdir" ] && [ -f "$secdir/pam_warrant.so" ]; then row "모듈" "✓ $secdir/pam_warrant.so"; else row "모듈" "✗ 설치 안 됨"; fi
    if pam_current; then row "sshd 줄" "✓"
    elif pam_present; then row "sshd 줄" "△ 다른 줄이 있다: $(grep -A1 "$PAM_TAG" "$PAM_FILE" | tail -1) ← sudo $SELF --pam"
    else row "sshd 줄" "✗ 없음 — 세션이 태그되지 않는다"; fi
    if systemctl is-active --quiet "$DEADMAN.timer" 2>/dev/null; then
        row "원복 타이머" "△ 걸려 있다 — 새 접속으로 로그인 확인 뒤 sudo $SELF --confirm-pam"
    else row "원복 타이머" "없음"; fi
    echo "ssh 키 (영장 키로 접속 허가)"
    if akc_present; then
        row "설정" "✓ $( [ -f "$AKC_CONF" ] && echo "$AKC_CONF" || akc_dropin )"
        if [ -f /run/warrant-keys/keys.json ]; then row "영장 키 목록" "✓ /run/warrant-keys/keys.json"
        else row "영장 키 목록" "✗ 없다 ← warrantd 가 아직 안 썼거나 옛 버전"; fi
        if systemctl is-active --quiet "$AKC_DEADMAN.timer"; then
            row "원복 타이머" "△ 걸려 있다 — 새 접속 확인 뒤 sudo $SELF --confirm-ssh-keys"
        else row "원복 타이머" "없음"; fi
    else row "설정" "없음 (켜려면 sudo $SELF --ssh-keys)"; fi

    echo "부팅 순서"
    cyc=$(journalctl -b 2>/dev/null | grep -ci 'ordering cycle' || true)
    if [ "${cyc:-0}" = 0 ]; then row "순환" "✓ 0줄"; else row "순환" "✗ ${cyc}줄 ← journalctl -b | grep -i 'ordering cycle'"; fi
}

# ── 인자 ────────────────────────────────────────────────────────────

[ "$(id -u)" = 0 ] || { echo "root 로 실행할 것: sudo $0 $*" >&2; exit 1; }

case "${1:-}" in
    --check)       check; exit 0 ;;
    --confirm-pam) confirm_pam; exit 0 ;;
    --confirm-ssh-keys) confirm_ssh_keys; exit 0 ;;
    --uninstall)
        deadman_stop
        akc_stop_deadman
        akc_remove
        pam_remove
        secdir=$(pam_secdir || true)
        [ -n "$secdir" ] && rm -f "$secdir/pam_warrant.so"
        rm -f "$PAM_FILE.$PAM_TAG-bak"
        remove_bpftool_install
        systemctl disable --now "$UNIT" 2>/dev/null || true
        rm -f "/etc/systemd/system/$UNIT" /usr/local/sbin/warrantd "$SETUP"
        rm -rf /usr/lib/warrant
        systemctl daemon-reload
        echo "제거했다. $DEFAULTS · $ETC · bpffs pin 은 남겼다 (pin 은 재부팅하면 사라진다)."
        exit 0 ;;
esac

WITH_PAM=0; PAM_ARMED=0; WITH_AKC=0; AKC_ARMED=0
TLS_CERT=; TLS_KEY=; TLS_CA=; TRUST_KEYS=; PASS=; BUNDLE=; JOIN=; TOKEN=; CA_PIN=
while [ $# -gt 0 ]; do
    case "$1" in
        --pam)       WITH_PAM=1 ;;
        --ssh-keys)  WITH_AKC=1 ;;
        -bundle)     BUNDLE=${2:?-bundle 뒤에 파일}; shift ;;
        -join)       JOIN=${2:?-join 뒤에 중앙 gRPC 주소}; shift ;;
        -token)      TOKEN=${2:?-token 뒤에 등록 토큰}; shift ;;
        -ca-pin)     CA_PIN=${2:?-ca-pin 뒤에 sha256:…}; shift ;;
        -tls-cert)   TLS_CERT=${2:?-tls-cert 뒤에 파일}; shift ;;
        -tls-key)    TLS_KEY=${2:?-tls-key 뒤에 파일}; shift ;;
        -tls-ca)     TLS_CA=${2:?-tls-ca 뒤에 파일}; shift ;;
        -trust-key)  TRUST_KEYS="$TRUST_KEYS ${2:?-trust-key 뒤에 파일}"; shift ;;
        --*)         die "모르는 옵션: $1" ;;
        *)           PASS="${PASS:+$PASS }$1" ;;
    esac
    shift
done

# ── 사전 검사 — 아무것도 바꾸기 전에. 등록 토큰은 한 번만 쓰이므로 이 검사들이 등록보다 먼저다 ──

grep -qw bpf /sys/kernel/security/lsm 2>/dev/null \
    || die "커널 lsm 에 bpf 가 없다 — warrantd 가 훅을 못 붙인다.
       sudo $ROOT/deploy/enable-bpf-lsm.sh && sudo reboot 뒤 이 명령을 다시"
for f in "$ROOT/.cache/bin/warrantd" "$ROOT/bpf/warrant.bpf.o"; do
    [ -f "$f" ] || die "없다: $f — 위의 빌드 명령을 먼저"
done

# A node bundle (pki.sh bundle) and warrantd join's output share one layout: tls/{ca,node}.pem · tls/node.key ·
# keys/<key_id>.pem · upstream. Flags given on the command line win over what the directory carries.
use_dir() {
    if [ -z "$TLS_CERT$TLS_KEY$TLS_CA" ] && [ -f "$1/tls/node.pem" ]; then
        TLS_CERT=$1/tls/node.pem; TLS_KEY=$1/tls/node.key; TLS_CA=$1/tls/ca.pem
    fi
    for f in "$1"/keys/*.pem; do [ -f "$f" ] && TRUST_KEYS="$TRUST_KEYS $f"; done
    case " $PASS " in
        *" -upstream "*) ;;
        *) [ -s "$1/upstream" ] && PASS="-upstream $(cat "$1/upstream")${PASS:+ $PASS}" ;;
    esac
}
if [ -n "$JOIN$TOKEN$CA_PIN" ]; then
    [ -n "$JOIN" ] && [ -n "$TOKEN" ] && [ -n "$CA_PIN" ] || die "-join · -token · -ca-pin 은 셋 다 필요하다"
    [ -z "$BUNDLE$TLS_CERT$TLS_KEY$TLS_CA" ] || die "-join 은 -bundle · -tls-* 와 같이 못 쓴다"
fi
if [ -n "$BUNDLE$JOIN" ]; then
    BDIR=$(mktemp -d)
    trap 'rm -rf "$BDIR"' EXIT
fi
if [ -n "$BUNDLE" ]; then
    [ -f "$BUNDLE" ] || die "없다: $BUNDLE"
    tar -xzf "$BUNDLE" -C "$BDIR" || die "꾸러미를 못 풀었다: $BUNDLE"
    use_dir "$BDIR"
    echo "꾸러미: $BUNDLE"
fi
if [ -n "$JOIN" ]; then
    # The key is made here and never leaves; the server only sees the CSR. A refused join does not use up the token.
    "$ROOT/.cache/bin/warrantd" join -server "$JOIN" -token "$TOKEN" -ca-pin "$CA_PIN" -out "$BDIR" \
        || die "등록 실패 — 위 메시지를 볼 것. 거부된 시도는 토큰을 쓰지 않는다(만료 전이면 같은 명령을 다시)"
    use_dir "$BDIR"
fi

[ "$WITH_PAM" = 0 ] || [ -f "$ROOT/pam/pam_warrant.so" ] || die "없다: $ROOT/pam/pam_warrant.so — make -C pam 을 먼저"
n=0; for v in "$TLS_CERT" "$TLS_KEY" "$TLS_CA"; do [ -n "$v" ] && n=$((n+1)); done
case $n in 0|3) ;; *) die "-tls-cert · -tls-key · -tls-ca 는 셋 다 주거나 셋 다 빼야 한다" ;; esac
for f in $TLS_CERT $TLS_KEY $TLS_CA $TRUST_KEYS; do [ -f "$f" ] || die "없다: $f"; done
for f in $TRUST_KEYS; do
    case "$(basename "$f")" in *.pem) ;; *) die "서명 키 이름은 <key_id>.pem 이어야 한다 (서버 응답의 X-Key-Id): $f" ;; esac
done

# ── 설치 ────────────────────────────────────────────────────────────

remove_bpftool_install
[ -d "$PIN_DIR" ] && echo "참고: pin 이 이미 있다 — 새 warrant.bpf.o 는 재부팅해야 적용된다 (재시작은 옛 프로그램을 집어 든다)"

install -m 0755 "$ROOT/.cache/bin/warrantd" /usr/local/sbin/warrantd
install -d -m 0755 /usr/lib/warrant
install -m 0644 "$ROOT/bpf/warrant.bpf.o" /usr/lib/warrant/warrant.bpf.o
install -m 0644 "$ROOT/deploy/systemd/$UNIT" "/etc/systemd/system/$UNIT"
[ "$ROOT/deploy/systemd/install.sh" -ef "$SETUP" ] || install -m 0755 "$ROOT/deploy/systemd/install.sh" "$SETUP"
SELF=warrantd-setup

# put SRC DIR MODE: copy into DIR (skip when it is already that file) and print the installed path.
put() {
    dst="$2/$(basename "$1")"
    [ "$1" -ef "$dst" ] || install -o root -g root -m "$3" "$1" "$dst"
    echo "$dst"
}

install -d -m 0755 "$ETC"
if [ -n "$TLS_CERT" ]; then
    install -d -m 0700 "$ETC/tls"
    TLS_CERT=$(put "$TLS_CERT" "$ETC/tls" 0644)
    TLS_CA=$(put "$TLS_CA" "$ETC/tls" 0644)
    TLS_KEY=$(put "$TLS_KEY" "$ETC/tls" 0600)
    PASS="${PASS:+$PASS }-tls-cert $TLS_CERT -tls-key $TLS_KEY -tls-ca $TLS_CA"
    echo "노드 인증서: $ETC/tls"
fi
if [ -n "$TRUST_KEYS" ]; then
    install -d -m 0755 "$ETC/keys"
    for f in $TRUST_KEYS; do echo "서명 키: $(put "$f" "$ETC/keys" 0644)"; done
fi

if [ -n "$PASS" ] || [ ! -f "$DEFAULTS" ]; then
    if [ -f "$DEFAULTS" ]; then
        cp -a "$DEFAULTS" "$DEFAULTS.bak"
        echo "인자: $(sed -n 's/^WARRANTD_ARGS=//p' "$DEFAULTS.bak") → \"$PASS\" (옛 파일 $DEFAULTS.bak)"
    fi
    printf '# warrantd 추가 인자. deploy/systemd/install.sh 가 쓴다. 예: -upstream central.example:9090\nWARRANTD_ARGS="%s"\n' "$PASS" > "$DEFAULTS"
fi

systemctl daemon-reload
systemctl enable --quiet "$UNIT"
# Type=notify: restart returns only after READY=1 (PAM socket open) or failure.
systemctl restart "$UNIT" || die "warrantd 가 안 떴다 — journalctl -u warrantd -o cat. PAM 줄은 넣지 않았다"

[ "$WITH_PAM" = 1 ] && install_pam
[ "$WITH_AKC" = 1 ] && install_ssh_keys

echo
check

if [ "$PAM_ARMED" = 1 ]; then
    cat <<EOF

!! 지금 열린 셸을 닫지 말 것. 새 접속으로 로그인이 되는지 확인한 뒤:
     sudo $SELF --confirm-pam
   $DEADMAN_AFTER 안에 확정하지 않으면 PAM 줄이 저절로 빠진다 (warrantd 는 그대로 돈다).
   다중화된 ssh 접속(ControlMaster)은 PAM 세션을 새로 열지 않는다 — -o ControlPath=none 으로.
EOF
fi
if [ "$AKC_ARMED" = 1 ]; then
    cat <<EOF

!! sshd 설정을 바꿨다. 지금 셸을 닫지 말고, 새 접속(기존 키 · EC2 Instance Connect)이 되는지 확인한 뒤:
     sudo $SELF --confirm-ssh-keys
   $DEADMAN_AFTER 안에 확정하지 않으면 sshd 설정이 저절로 원래대로 돌아간다.
EOF
fi
