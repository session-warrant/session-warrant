package main

import (
	"strings"
	"testing"
)

const mountinfo = `22 1 259:1 / / rw,relatime shared:1 - ext4 /dev/root rw
25 22 0:23 / /tmp rw,nosuid shared:5 - tmpfs tmpfs rw
26 22 259:15 / /boot/efi rw shared:6 - vfat /dev/nvme0n1p15 rw
40 22 259:1 /srv/data /mnt/bind rw shared:1 - ext4 /dev/root rw
41 22 0:50 / /mnt/my\040disk rw - ext4 /dev/sdb rw
`

func TestParseMountinfo(t *testing.T) {
	m := parseMountinfo(strings.NewReader(mountinfo))
	want := map[uint32]string{259<<20 | 1: "/", 0<<20 | 23: "/tmp", 259<<20 | 15: "/boot/efi", 0<<20 | 50: "/mnt/my disk"}
	for dev, p := range want {
		if m[dev] != p {
			t.Errorf("dev %d: %q, want %q", dev, m[dev], p)
		}
	}
	if len(m) != len(want) {
		t.Errorf("got %v, bind mount of a subdirectory must not win", m)
	}
}

// 커널은 이름을 끝(파일)부터 준다. 마운트 지점은 dev 로 붙이고, 루트까지 못 갔거나 마운트를 모르면 「…」로 드러낸다.
func TestPathHint(t *testing.T) {
	cases := []struct {
		mount string
		known bool
		names []string
		more  bool
		want  string
	}{
		{"/", true, []string{"id", "bin", "usr"}, false, "/usr/bin/id"},
		{"/tmp", true, []string{"x.txt", "sw-allowed"}, false, "/tmp/sw-allowed/x.txt"},
		{"/", true, []string{"h", "g", "f", "e", "d", "c", "b", "a"}, true, "…/a/b/c/d/e/f/g/h"},
		{"", false, []string{"x"}, false, "…/x"},
		{"/tmp", true, nil, false, "/tmp"},
		{"/", true, nil, true, ""},
	}
	for _, c := range cases {
		if got := pathHint(c.mount, c.known, c.names, c.more); got != c.want {
			t.Errorf("pathHint(%q, %v, %v, %v) = %q, want %q", c.mount, c.known, c.names, c.more, got, c.want)
		}
	}
}
