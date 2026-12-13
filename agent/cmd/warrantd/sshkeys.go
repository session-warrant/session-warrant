package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/session-warrant/session-warrant/agent/internal/pb"
)

// sshKeysFile is where warrantd lists the keys of its warrants and `warrantd authorized-keys` reads them.
// /run is cleared at boot, and the directory is world-readable because sshd runs the command as an unprivileged user.
var sshKeysFile = "/run/warrant-keys/keys.json"

// sshGrant lets one key into one login account until the warrant expires.
type sshGrant struct {
	Fingerprint   string `json:"fingerprint"`
	ExpiresUnixNs uint64 `json:"expires_unix_ns"`
	WarrantID     uint64 `json:"warrant_id"`
}

// Called by registry.publishKeys with mu held. Revoked warrants are left out; expiry is checked by the reader.
func writeSSHKeys(path string, ws []*pb.Warrant) error {
	grants := map[string][]sshGrant{}
	for _, w := range ws {
		if w.GetRevoked() {
			continue
		}
		for _, fp := range w.GetSshKeyFingerprints() {
			grants[w.GetLoginAccount()] = append(grants[w.GetLoginAccount()],
				sshGrant{Fingerprint: fp, ExpiresUnixNs: w.GetExpiresAtUnixNs(), WarrantID: w.GetWarrantId()})
		}
	}
	for _, g := range grants {
		sort.Slice(g, func(i, j int) bool { return g[i].WarrantID < g[j].WarrantID })
	}
	b, err := json.Marshal(grants)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".keys-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

var keyType = regexp.MustCompile(`^[a-z0-9@.-]+$`)

// Called by sshd as AuthorizedKeysCommand (through /usr/lib/warrant/authorized-keys) with <user> <type> <base64 key>.
// Prints the key back as an authorized_keys line when a live warrant names it for that account. Always exits 0:
// sshd treats any output from a failed command as untrusted, and no output simply means "not from us".
func runAuthorizedKeys(args []string, path string, now time.Time, out io.Writer) int {
	if len(args) != 3 || !keyType.MatchString(args[1]) {
		return 0
	}
	user, typ, key := args[0], args[1], args[2]
	blob, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(blob) == 0 {
		return 0
	}
	sum := sha256.Sum256(blob)
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])

	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	var grants map[string][]sshGrant
	if json.Unmarshal(b, &grants) != nil {
		return 0
	}
	for _, g := range grants[user] {
		if g.Fingerprint == fp && g.ExpiresUnixNs > uint64(now.UnixNano()) {
			fmt.Fprintf(out, "%s %s warrant-%d\n", typ, key, g.WarrantID)
			return 0
		}
	}
	return 0
}
