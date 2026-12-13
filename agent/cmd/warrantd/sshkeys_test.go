package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/session-warrant/session-warrant/agent/internal/pb"
)

func TestAuthorizedKeysFollowsLiveWarrants(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte("\x00\x00\x00\x0bssh-ed25519 fake key blob"))
	blob, _ := base64.StdEncoding.DecodeString(key)
	sum := sha256.Sum256(blob)
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])

	now := time.Unix(1_800_000_000, 0)
	later := uint64(now.Add(time.Hour).UnixNano())
	path := filepath.Join(t.TempDir(), "keys", "keys.json")
	write := func(ws ...*pb.Warrant) {
		t.Helper()
		if err := writeSSHKeys(path, ws); err != nil {
			t.Fatal(err)
		}
	}
	ask := func(user, typ string, at time.Time) string {
		var out bytes.Buffer
		if rc := runAuthorizedKeys([]string{user, typ, key}, path, at, &out); rc != 0 {
			t.Fatalf("rc %d", rc)
		}
		return out.String()
	}
	w := &pb.Warrant{WarrantId: 7, LoginAccount: "ubuntu", SshKeyFingerprints: []string{fp}, ExpiresAtUnixNs: later}

	write(w)
	if got := ask("ubuntu", "ssh-ed25519", now); got != "ssh-ed25519 "+key+" warrant-7\n" {
		t.Fatalf("live warrant: %q", got)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v: sshd's command user must be able to read it", fi.Mode().Perm())
	}
	for name, got := range map[string]string{
		"other account": ask("root", "ssh-ed25519", now),
		"expired":       ask("ubuntu", "ssh-ed25519", now.Add(2*time.Hour)),
		"odd key type":  ask("ubuntu", `command="x" ssh-ed25519`, now),
	} {
		if got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}

	w.Revoked = true
	write(w)
	if got := ask("ubuntu", "ssh-ed25519", now); got != "" {
		t.Fatalf("revoked warrant still lets the key in: %q", got)
	}
	if got := ask("ubuntu", "ssh-ed25519", now); got != "" {
		t.Fatal(got)
	}
	var out bytes.Buffer
	if runAuthorizedKeys([]string{"ubuntu", "ssh-ed25519", key}, filepath.Join(t.TempDir(), "missing"), now, &out); out.Len() != 0 {
		t.Fatal("no file must mean no keys")
	}
}
