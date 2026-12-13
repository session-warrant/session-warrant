// warrantd — 노드 에이전트. 조립만 한다. 판정은 커널이 한다.
//
// 하는 일:
//   - main.go: BPF 를 올려 훅에 붙이고, 맵 · PAM 소켓 · ringbuf 를 열고, 종료 신호까지 돌린다. 감사 레코드와 Gap 을 로그로 남긴다
//   - registry.go: 영장을 정책 → 규칙 → 영장 순으로 맵에 넣고 active_flag 를 켠다. 출처는 -warrants 파일과 중앙 push 둘이다
//   - warrants.go: 파일 읽기 · 시각 변환 · 세션과 영장 맞추기
//   - binder.go: PAM 세션이 열리면 계정 · 키가 맞는 영장을 cgroup 에 붙이고, 없으면 무영장 사유를 기록한다. 닫히면 태그를 뗀다
//   - -upstream 이 있으면 무영장 세션과 커널 판정 기록 · 유실 구간을 -state 의 bbolt 큐에 쌓아 중앙으로 올린다
//     (audit.go: ringbuf → AuditEvent, queue.go: store.Store → upstream.StreamAudit). 파일을 못 열면 메모리 큐로 돈다
//     허용된 쓰기는 10초마다 커널 누적값을 읽어 큐가 1분 칸으로 나눠 같은 스트림에 싣는다 (queue.go: pollWrites)
//     -trust-keys 에 서명 키가 있으면 영장 push 도 받는다 (upstream.Subscribe → registry.Apply)
//     -tls-cert · -tls-key · -tls-ca 가 있으면 중앙과 mTLS 로 붙는다 — 중앙은 이 인증서로 노드를 가린다 (deploy/pki/pki.sh)
//
// 기동 순서 (바꾸지 말 것):
//  1. loader.Load     pin 된 맵이 있으면 재사용
//  2. 영장 설치       -warrants 로컬 파일. 나중에 store.Open 이 캐시된 영장을 복원한다
//  3. loader.AttachAll
//  4. pamsock.Listen  여기 전에 로그인한 세션은 태그가 없다 (유닛에 Before=sshd.service)
//  5. ringbuf · upstream  실패해도 죽지 않는다
//
// 영장 bbolt 캐시는 아직 쓰지 않는다 — 재시작하면 중앙 영장은 다음 resync 까지 맵에만 남는다.
// 종료할 때 pin 은 지우지 않는다.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/session-warrant/session-warrant/agent/internal/bpfmap"
	"github.com/session-warrant/session-warrant/agent/internal/loader"
	"github.com/session-warrant/session-warrant/agent/internal/pamsock"
	"github.com/session-warrant/session-warrant/agent/internal/pb"
	"github.com/session-warrant/session-warrant/agent/internal/ringbuf"
	"github.com/session-warrant/session-warrant/agent/internal/upstream"
)

const agentVersion = "warrantd 0.1.0-dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "join" {
		os.Exit(runJoin(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "authorized-keys" {
		os.Exit(runAuthorizedKeys(os.Args[2:], sshKeysFile, time.Now(), os.Stdout))
	}
	var (
		pinDir     = flag.String("pin-dir", "/sys/fs/bpf/warrant", "bpffs pin 경로")
		objPath    = flag.String("bpf-obj", "/usr/lib/warrant/warrant.bpf.o", "BPF 오브젝트 경로")
		socketPath = flag.String("pam-socket", "/run/warrantd/pam.sock", "pam_warrant.so 가 보내는 소켓")
		statePath  = flag.String("state", "/var/lib/warrantd/state.db", "bbolt 경로")
		upstreamEP = flag.String("upstream", "", "중앙 gRPC 엔드포인트. 비어 있으면 로컬 전용")
		warrantsAt = flag.String("warrants", "/etc/warrantd/warrants.json", "로컬 영장 파일 (Warrant JSON 배열). 없으면 영장 없이 돈다")
		trustKeys  = flag.String("trust-keys", "/etc/warrantd/keys", "중앙 서명 공개키 디렉터리 (<key_id>.pem). 비어 있으면 영장 push 를 받지 않는다")
		tlsCert    = flag.String("tls-cert", "", "노드 인증서 (CN = 이 노드의 호스트 이름). 셋 다 비면 평문 — 로컬 개발 전용")
		tlsKey     = flag.String("tls-key", "", "노드 인증서의 개인키")
		tlsCA      = flag.String("tls-ca", "", "중앙 서버 인증서를 서명한 사내 CA")
	)
	flag.Parse()

	if err := run(*pinDir, *objPath, *socketPath, *statePath, *upstreamEP, *warrantsAt, *trustKeys, nodeTLS{*tlsCert, *tlsKey, *tlsCA}); err != nil {
		log.Printf("warrantd: %v", err)
		os.Exit(1)
	}
}

// Logs one line per kernel verdict; skips kprobe mirror duplicates.
func logRecord(r ringbuf.Record) {
	if r.Origin == 2 {
		return
	}
	hook := ringbuf.HookName(r.Hook)
	verdict := ringbuf.VerdictName(r.Verdict, r.Mode)

	warrant := r.WarrantID
	cgroup := r.Proc.CgroupID
	pid := r.Proc.PID
	comm := r.Proc.Comm

	log.Printf("ringbuf: hook=%s verdict=%s warrant=%d cgroup=%d pid=%d comm=%q", hook, verdict, warrant, cgroup, pid, comm)
	// TODO (나중): 훅별 payload — r.Exec(), r.Write(), r.Connect() 등은 (값, ok) 를 돌려준다
	//   switch 로 훅마다 하나씩. 0단계에서는 없어도 된다

}

// Called by cons.Run when cpu_seq skips.
// Logs the lost range; a gap must never look like a quiet period (§13).
func logGap(g ringbuf.Gap) {
	// from/to 는 boot 기준 ns 다. 벽시계로 옮기는 건 서버로 올릴 때 한다.
	log.Printf("ringbuf: GAP dropped=%d cause=%s known=%t from_boot_ns=%d to_boot_ns=%d",
		g.DroppedCount, g.Cause, g.Known, g.FromBootNs, g.ToBootNs)
}

// Sent as the first batch of every audit stream; the server registers the node from it.
func nodeHello(hooks []pb.Hook) *pb.NodeHello {
	h := &pb.NodeHello{AgentVersion: agentVersion, AttachedHooks: hooks, BpfLsmEnabled: true}
	h.Hostname, _ = os.Hostname()

	var u unix.Utsname
	if unix.Uname(&u) == nil {
		h.KernelVersion = unix.ByteSliceToString(u.Release[:])
	}
	var up unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &up) == nil {
		h.BootedAtUnixNs = uint64(time.Now().UnixNano() - up.Nano())
	}
	return h
}

// Node certificate for mTLS to the central server (deploy/pki/pki.sh). All empty means plaintext.
type nodeTLS struct{ cert, key, ca string }

// Starts all components and blocks until shutdown; returns so deferred Closes run.
func run(pinDir, objPath, socketPath, statePath, upstreamEP, warrantsPath, trustDir string, tlsFiles nodeTLS) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// lsm/* cannot attach without bpf in the boot LSM list; say so instead of a raw attach error.
	if on, err := loader.BpfLsmEnabled(); err != nil {
		return err
	} else if !on {
		return errors.New("bpf LSM is off: run deploy/enable-bpf-lsm.sh and reboot")
	}

	// Pinned maps are reused, so a restart keeps every session's tag. Close leaves the pins.
	ld, err := loader.LoadObject(objPath, pinDir)
	if err != nil {
		return err
	}
	defer ld.Close()

	maps, err := bpfmap.Open(pinDir)
	if err != nil {
		return fmt.Errorf("open maps %s: %w", pinDir, err)
	}
	defer maps.Close()
	if !maps.HasWriteCount() {
		// Not fatal: enforcement does not use it. An old object is still pinned; reloading it brings the map.
		log.Printf("writes: no write_count map at %s: allowed writes are not counted", pinDir)
	}

	pols := newPolicyInstaller(maps)
	defer pols.Close()
	host, _ := os.Hostname()
	reg := newRegistry(host, maps, pols.install, loadKeys(upstreamEP, trustDir))
	reg.sshKeys = sshKeysFile
	reg.mu.Lock()
	reg.publishKeys() // a restart must not leave the last run's keys behind
	reg.mu.Unlock()
	loadLocalWarrants(reg, warrantsPath)
	settleActive(maps, reg, len(reg.keys) > 0)

	// Pinned links are picked up, so a restart never hangs a second copy on a hook.
	if err := ld.AttachAll(); err != nil {
		return fmt.Errorf("attach: %w", err)
	}
	attached := ld.AttachedHooks()
	if err := checkAttached(attached, ld.MissingMirrors(), ld.ProgramCount()); err != nil {
		return err
	}
	log.Printf("warrantd: %d hooks attached, pinned at %s", len(attached), pinDir)

	srv, err := pamsock.Listen(socketPath)
	if err != nil {
		return err
	}

	b := &binder{maps: maps, warrants: reg}
	var up kernelUpload

	// Upstream failing never stops warrantd: tagging and the kernel keep working (§17).
	if upstreamEP != "" {
		client, err := upstream.Dial(upstreamEP, tlsFiles.cert, tlsFiles.key, tlsFiles.ca)
		if err != nil {
			log.Printf("upstream: %v (running local only)", err)
		} else {
			defer client.Close()
			q, closeQueue := openQueue(statePath)
			// Stop the senders before closing: a seq handed out after Close could be sent and then reused.
			defer func() { stop(); closeQueue() }()
			b.audit = q
			up.q = q
			hello := nodeHello(hooksFromSections(attached))
			go client.StreamAudit(ctx, hello, q)
			go pollWrites(ctx, maps, q, writeEvery, time.Now)
			if len(reg.keys) > 0 {
				go client.Subscribe(ctx, hello, reg)
			}
		}
	}

	cons, err := ringbuf.Open(pinDir)

	runErr := make(chan error, 1)

	if err == nil {
		defer cons.Close()
		cons.OnGap(up.gap)
		go func() { runErr <- cons.Run(ctx, up.record) }()
	} else {
		log.Printf("ringbuf: open %s: %v", pinDir, err)
	}

	serveErr := make(chan error, 1)

	go func() { serveErr <- srv.Serve(ctx, b) }()

	// The socket is bound by Listen, so sessions from here on are tagged. Only now may sshd start.
	if err := sdNotify("READY=1"); err != nil {
		log.Printf("warrantd: sd_notify: %v", err)
	}

	for {
		select {
		case <-ctx.Done():
			return <-serveErr
		case err := <-serveErr:
			return err
		case err := <-runErr:
			if errors.Is(err, context.Canceled) {
				continue
			}
			log.Printf("ringbuf: run: %v", err)
		}
	}

}

// Called by run when -upstream is set. Without a key nothing pushed can be verified, so nothing is subscribed.
func loadKeys(upstreamEP, dir string) upstream.TrustKeys {
	if upstreamEP == "" || dir == "" {
		return nil
	}
	keys, err := upstream.LoadTrustKeys(dir)
	if err == nil && len(keys) == 0 {
		err = errors.New("no <key_id>.pem")
	}
	if err != nil {
		log.Printf("upstream: trust keys %s: %v (not subscribing to warrants)", dir, err)
		return nil
	}
	return keys
}

// Called by run before attach. Clears a flag a previous run left on, unless central warrants
// pinned by that run may still be live: without a store this run does not know them, so they run to expiry.
func settleActive(maps *bpfmap.Maps, reg *registry, subscribing bool) {
	n := reg.len()
	if n == 0 && !subscribing {
		if err := maps.SetActive(false); err != nil {
			log.Printf("warrants: %v", err)
		}
	}
	log.Printf("warrants: %d installed from file, subscribing=%t", n, subscribing)
}
