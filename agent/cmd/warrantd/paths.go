package main

import (
	"bufio"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// mountTable maps a kernel s_dev to where that file system is mounted. The kernel's path walk stops at
// the file-system root, so a file on /boot or a tmpfs needs its mount point put in front.
type mountTable struct {
	mu     sync.Mutex
	byDev  map[uint32]string
	loaded time.Time
	read   func() (io.ReadCloser, error)
}

var mounts = &mountTable{read: func() (io.ReadCloser, error) { return os.Open("/proc/self/mountinfo") }}

// Called by pathHint. Rereads mountinfo on a miss, at most every 5 seconds.
func (m *mountTable) point(dev uint32) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p, ok := m.byDev[dev]; ok {
		return p, true
	}
	if time.Since(m.loaded) < 5*time.Second {
		return "", false
	}
	m.loaded = time.Now()
	f, err := m.read()
	if err != nil {
		return "", false
	}
	defer f.Close()
	m.byDev = parseMountinfo(f)
	p, ok := m.byDev[dev]
	return p, ok
}

// parseMountinfo keeps, per device, the first mount of the file system's own root (bind mounts of a
// subdirectory are skipped: their root field is not "/"). The key is the kernel encoding major<<20 | minor.
func parseMountinfo(r io.Reader) map[uint32]string {
	out := map[uint32]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 5 || f[3] != "/" {
			continue
		}
		maj, min, ok := strings.Cut(f[2], ":")
		if !ok {
			continue
		}
		a, err1 := strconv.ParseUint(maj, 10, 32)
		b, err2 := strconv.ParseUint(min, 10, 32)
		if err1 != nil || err2 != nil {
			continue
		}
		dev := uint32(a<<20 | b)
		if _, seen := out[dev]; !seen {
			out[dev] = unescapeMount(f[4])
		}
	}
	return out
}

// mountinfo writes space, tab, newline and backslash as \040-style octal.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// pathHint joins the kernel's leaf-first names under the mount point of dev. "…" marks a walk that stopped
// short of the root or a device with no known mount. Empty when the record carried no names.
func pathHint(mount string, known bool, names []string, more bool) string {
	if len(names) == 0 {
		if known && !more {
			return mount
		}
		return ""
	}
	parts := make([]string, 0, len(names)+1)
	switch {
	case more || !known:
		parts = append(parts, "…")
	case mount != "/":
		parts = append(parts, strings.TrimSuffix(mount, "/"))
	default:
		parts = append(parts, "")
	}
	for i := len(names) - 1; i >= 0; i-- {
		parts = append(parts, names[i])
	}
	return strings.Join(parts, "/")
}

func hintFor(dev uint32, names []string, more bool) string {
	if len(names) == 0 {
		return ""
	}
	m, ok := mounts.point(dev)
	return pathHint(m, ok, names, more)
}
