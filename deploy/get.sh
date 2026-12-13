#!/bin/sh
# 노드 한 줄 설치. GitHub Release 에서 이 노드 아키텍처의 묶음을 받아 SHA256SUMS 로 확인하고, /opt/session-warrant 에
# 풀어 그 안의 install.sh 를 부른다.
#
# 등록 토큰으로 (승인자가 POST /api/nodes/join-tokens 로 받은 값. 응답의 command 가 이 줄이다):
#   curl -fsSL https://github.com/session-warrant/session-warrant/releases/latest/download/get.sh \
#     | sudo sh -s -- -join <중앙:9090> -token <swj_…> -ca-pin <sha256:…>
#
# 노드 꾸러미로 (맥에서 deploy/pki/pki.sh bundle 로 만든 인증서 · CA · 서명 키 · 중앙 주소 — 오프라인 · 수동):
#   curl -fsSL https://github.com/session-warrant/session-warrant/releases/latest/download/get.sh | sudo sh -s -- <꾸러미.tar.gz>
#
#   … | sudo sh -s -- <꾸러미> --no-pam      PAM 줄 없이 (기본은 넣는다 — 원복 타이머와 함께)
#   … | sudo sh -s -- <꾸러미> --ssh-keys    유효한 영장의 키로도 ssh 접속을 허가 (기본은 끔 — 원복 타이머와 함께)
#   … | sudo sh -s -- <꾸러미> -upstream X   그 밖의 인자는 install.sh 로 간다. 꾸러미의 값보다 앞선다
#   … | sudo sh -s                           꾸러미 없이 — 중앙 없이 로컬 감사만
#
# Release 의 get.sh 는 자기 태그의 묶음을 받는다(워크플로가 @VERSION@ 을 바꿔 넣는다). WARRANT_VERSION 으로 고를 수 있다.
set -eu

REPO=session-warrant/session-warrant
VERSION=${WARRANT_VERSION:-@VERSION@}
DEST=/opt/session-warrant

die() { echo "ERROR: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "root 로: … | sudo sh -s -- <꾸러미>"
for c in curl tar sha256sum; do command -v "$c" >/dev/null || die "$c 가 없다"; done

ARCH=$(uname -m)
case "$ARCH" in x86_64|aarch64) ;; *) die "지원하지 않는 아키텍처: $ARCH (x86_64 · aarch64)" ;; esac
case "$VERSION" in
    @*) BASE=https://github.com/$REPO/releases/latest/download ;;
    *)  BASE=https://github.com/$REPO/releases/download/$VERSION ;;
esac
BASE=${WARRANT_BASE_URL:-$BASE}   # file:///… for testing a locally built bundle

# Arguments: the first *.tar.gz file is the node bundle, --no-pam drops --pam, the rest goes to install.sh as is.
PAM=--pam; BUNDLE=
for a; do
    shift
    case "$a" in
        --no-pam) PAM= ;;
        *.tar.gz) if [ -z "$BUNDLE" ] && [ -f "$a" ]; then BUNDLE=$(cd "$(dirname "$a")" && pwd)/$(basename "$a")
                  else set -- "$@" "$a"; fi ;;
        *)        set -- "$@" "$a" ;;
    esac
done

PKG=warrantd-linux-$ARCH.tar.gz
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
echo "받는다: $BASE/$PKG"
curl -fsSL "$BASE/$PKG" -o "$TMP/$PKG"       || die "묶음을 못 받았다: $BASE/$PKG"
curl -fsSL "$BASE/SHA256SUMS" -o "$TMP/SHA256SUMS" || die "SHA256SUMS 를 못 받았다"
(cd "$TMP" && grep " $PKG\$" SHA256SUMS | sha256sum -c -) || die "체크섬이 맞지 않는다 — 설치하지 않았다"

rm -rf "$DEST.new"
mkdir -p "$DEST.new"
tar -xzf "$TMP/$PKG" -C "$DEST.new" --strip-components=1
rm -rf "$DEST"
mv "$DEST.new" "$DEST"
echo "풀었다: $DEST ($(cat "$DEST/COMMIT" 2>/dev/null | cut -c1-12))"

# Without bpf in lsm= warrantd cannot attach. Turn it on here, but the reboot is the operator's call.
# --yes: under "curl | sh" stdin is this script, so a prompt would read the script itself as the answer.
if ! grep -qw bpf /sys/kernel/security/lsm 2>/dev/null; then
    "$DEST/deploy/enable-bpf-lsm.sh" --yes
    echo
    echo "커널 lsm 에 bpf 를 켰다. 재부팅한 뒤 같은 명령을 다시 실행할 것:  sudo reboot"
    exit 0
fi

if [ -n "$BUNDLE" ]; then set -- -bundle "$BUNDLE" "$@"; fi
exec "$DEST/deploy/systemd/install.sh" $PAM "$@"
