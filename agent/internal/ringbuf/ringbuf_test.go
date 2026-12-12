package ringbuf

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// 커널이 보내는 바이트를 그대로 만들어 넣고 풀어본다.
// 레이아웃이 어긋나면 값이 한 칸씩 밀리므로 필드값까지 확인한다.
func build(t *testing.T, h evtHeader, payload any) []byte {
	t.Helper()
	var buf bytes.Buffer
	if payload != nil {
		h.PayloadLen = uint16(binary.Size(payload))
	}
	if err := binary.Write(&buf, binary.LittleEndian, h); err != nil {
		t.Fatal(err)
	}
	if payload != nil {
		if err := binary.Write(&buf, binary.LittleEndian, payload); err != nil {
			t.Fatal(err)
		}
	}
	// 커널은 항상 최대 크기로 예약한다 — 뒤에 쓰레기가 붙어 와도 무시해야 한다.
	buf.Write(make([]byte, 40-buf.Len()+headerSize+binary.Size(payload)))
	return buf.Bytes()
}

func TestDecodeExec(t *testing.T) {
	h := evtHeader{
		CPUSeq: 42, BootTsNs: 1234567890, WarrantID: 7,
		CPU: 3, SubjectID: 99, PolicyID: 11,
		Hook: HookBprmCheckSecurity, Verdict: 1, Mode: 2, Origin: 1, TagSource: 2,
	}
	h.Proc = proc{
		PID: 1000, TGID: 1000, PPID: 999, UID: 1001, EUID: 0, GID: 1001,
		StartTimeNs: 5555, CgroupID: 8888,
	}
	copy(h.Proc.Comm[:], "bash\x00")

	pl := plExec{File: fileRef{Dev: 0x800002, Ino: 1311362}, IMode: 0o4755, NewUID: 0, NewEUID: 0}

	r, err := decode(build(t, h, pl))
	if err != nil {
		t.Fatal(err)
	}

	if r.CPUSeq != 42 || r.CPU != 3 || r.WarrantID != 7 || r.PolicyID != 11 {
		t.Errorf("머리 값이 밀렸다: %+v", r)
	}
	if r.Hook != HookBprmCheckSecurity || r.Verdict != 1 || r.Mode != 2 || r.TagSource != 2 {
		t.Errorf("판정 필드가 밀렸다: hook=%d verdict=%d mode=%d tag=%d",
			r.Hook, r.Verdict, r.Mode, r.TagSource)
	}
	if r.Proc.Comm != "bash" {
		t.Errorf("comm=%q", r.Proc.Comm)
	}
	if r.Proc.PID != 1000 || r.Proc.PPID != 999 || r.Proc.UID != 1001 || r.Proc.CgroupID != 8888 {
		t.Errorf("프로세스 필드가 밀렸다: %+v", r.Proc)
	}

	e, ok := r.Exec()
	if !ok {
		t.Fatal("Exec() 가 안 풀렸다")
	}
	if e.File.Dev != 0x800002 || e.File.Ino != 1311362 || e.IMode != 0o4755 {
		t.Errorf("payload 가 밀렸다: %+v", e)
	}

	// 훅이 다르면 다른 payload 로 풀리면 안 된다.
	if _, ok := r.Write(); ok {
		t.Error("exec 레코드가 Write() 로 풀렸다")
	}
}

func TestDecodeConnectIPv4IsUnmapped(t *testing.T) {
	// 커널은 IPv4 를 ::ffff:a.b.c.d 로 펴서 보낸다. 소비자는 10.2.0.5 로 봐야 한다.
	h := evtHeader{Hook: HookSocketConnect, CPUSeq: 1}
	pl := plConnect{Family: 2, Proto: 1, Port: 443}
	pl.Addr[10], pl.Addr[11] = 0xff, 0xff
	copy(pl.Addr[12:], []byte{10, 2, 0, 5})

	r, err := decode(build(t, h, pl))
	if err != nil {
		t.Fatal(err)
	}
	c, ok := r.Connect()
	if !ok {
		t.Fatal("Connect() 가 안 풀렸다")
	}
	if got := c.Addr.String(); got != "10.2.0.5" {
		t.Errorf("addr=%s, 기대 10.2.0.5", got)
	}
	if c.Port != 443 {
		t.Errorf("port=%d", c.Port)
	}
}

func TestDecodeConnectUnixPath(t *testing.T) {
	h := evtHeader{Hook: HookSocketConnect, CPUSeq: 1}
	pl := plConnect{Family: 1}
	copy(pl.Addr[:], "/run/dbus/system\x00")

	r, err := decode(build(t, h, pl))
	if err != nil {
		t.Fatal(err)
	}
	c, _ := r.Connect()
	if c.UnixPath != "/run/dbus/system" {
		t.Errorf("unix path=%q", c.UnixPath)
	}
	if c.Addr.IsValid() {
		t.Error("AF_UNIX 인데 IP 주소가 잡혔다")
	}
}

func TestDecodeRejectsShortRecord(t *testing.T) {
	if _, err := decode(make([]byte, headerSize-1)); err == nil {
		t.Error("짧은 레코드를 받아들였다")
	}
	// payload_len 이 실제 길이보다 크면 거부해야 한다 — 남의 메모리를 읽으면 안 된다.
	var h evtHeader
	h.PayloadLen = 200
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, h)
	if _, err := decode(buf.Bytes()); err == nil {
		t.Error("payload_len 이 넘치는 레코드를 받아들였다")
	}
}

// 커널이 reserve 전에 번호를 올리므로 빠진 번호가 곧 버려진 이벤트다.
func TestGapDetection(t *testing.T) {
	c := &Consumer{next: make(map[uint32]uint64)}
	var gaps []Gap
	c.OnGap(func(g Gap) { gaps = append(gaps, g) })

	c.checkGap(Record{CPU: 0, CPUSeq: 10, BootTsNs: 1000}) // 첫 레코드 — 기준만 잡는다
	c.checkGap(Record{CPU: 0, CPUSeq: 11, BootTsNs: 2000}) // 연속
	c.checkGap(Record{CPU: 0, CPUSeq: 15, BootTsNs: 9000}) // 12·13·14 유실
	c.checkGap(Record{CPU: 1, CPUSeq: 99, BootTsNs: 9500}) // 다른 CPU 는 따로 센다

	if len(gaps) != 1 {
		t.Fatalf("gap %d건, 기대 1건: %+v", len(gaps), gaps)
	}
	if gaps[0].DroppedCount != 3 || gaps[0].Cause != "CPU_SEQ_SKIP" {
		t.Errorf("%+v", gaps[0])
	}
	if c.DroppedTotal() != 3 {
		t.Errorf("누적 유실 %d, 기대 3", c.DroppedTotal())
	}
}

// 구간의 양 끝이 다 차 있어야 한다.
//
// 한쪽이 0 이면 서버가 "언제부터인지 모르는 구간"으로 보고 거절한다. 실제로
// FromBootNs 를 아무도 안 넣어서 0 으로 올라갔고, 그래서 커널 이벤트가 서버에
// 한 건도 안 들어갔다 (2026-11-06).
func TestGapHasBothEnds(t *testing.T) {
	c := &Consumer{next: make(map[uint32]uint64)}
	var gaps []Gap
	c.OnGap(func(g Gap) { gaps = append(gaps, g) })

	c.checkGap(Record{CPU: 0, CPUSeq: 1, BootTsNs: 111})
	c.checkGap(Record{CPU: 0, CPUSeq: 2, BootTsNs: 222}) // 마지막으로 받은 것
	c.checkGap(Record{CPU: 0, CPUSeq: 7, BootTsNs: 888}) // 3~6 유실

	if len(gaps) != 1 {
		t.Fatalf("gap %d건: %+v", len(gaps), gaps)
	}
	g := gaps[0]
	if g.FromBootNs != 222 {
		t.Errorf("FromBootNs=%d, 기대 222 (이 CPU 에서 마지막으로 받은 레코드)", g.FromBootNs)
	}
	if g.ToBootNs != 888 {
		t.Errorf("ToBootNs=%d, 기대 888 (번호가 건너뛴 레코드)", g.ToBootNs)
	}
	if g.FromBootNs == 0 || g.ToBootNs == 0 {
		t.Error("구간의 한쪽이 0 이다 — 서버가 거절한다")
	}
	if g.FromBootNs > g.ToBootNs {
		t.Errorf("구간이 뒤집혔다: %d → %d", g.FromBootNs, g.ToBootNs)
	}
}

// CPU 마다 구간이 따로 간다. 한 CPU 의 시각이 다른 CPU 의 구간에 새면
// 유실 구간이 엉뚱하게 넓어지거나 뒤집힌다.
func TestGapPerCPUTimestamps(t *testing.T) {
	c := &Consumer{next: make(map[uint32]uint64)}
	var gaps []Gap
	c.OnGap(func(g Gap) { gaps = append(gaps, g) })

	c.checkGap(Record{CPU: 0, CPUSeq: 1, BootTsNs: 100})
	c.checkGap(Record{CPU: 1, CPUSeq: 1, BootTsNs: 500})
	c.checkGap(Record{CPU: 0, CPUSeq: 5, BootTsNs: 900}) // CPU0 만 유실

	if len(gaps) != 1 {
		t.Fatalf("gap %d건: %+v", len(gaps), gaps)
	}
	if gaps[0].FromBootNs != 100 {
		t.Errorf("FromBootNs=%d, 기대 100 — CPU1 의 500 이 샜다", gaps[0].FromBootNs)
	}
}

func TestGapIgnoresRestart(t *testing.T) {
	c := &Consumer{next: make(map[uint32]uint64)}
	c.checkGap(Record{CPU: 0, CPUSeq: 100})
	c.checkGap(Record{CPU: 0, CPUSeq: 3}) // 번호가 되돌아갔다 — 유실로 세지 않는다
	if c.DroppedTotal() != 0 {
		t.Errorf("되돌아간 번호를 유실로 셌다: %d", c.DroppedTotal())
	}
}

// connect 없는 UDP 는 payload 가 plConnect 뒤에 크기가 더 붙는다.
// 앞 24바이트가 같으므로 Connect() 도 그대로 목적지를 읽어야 한다 —
// 둘이 어긋나면 로그에 목적지가 하나씩 밀려 찍힌다.
func TestDecodeUDPSend(t *testing.T) {
	h := evtHeader{Hook: HookSocketSendmsg, CPUSeq: 1}
	pl := plUDP{Size: 512}
	pl.Dst.Family = 2
	pl.Dst.Proto = 2
	pl.Dst.Port = 53
	pl.Dst.Addr[10], pl.Dst.Addr[11] = 0xff, 0xff
	copy(pl.Dst.Addr[12:], []byte{8, 8, 8, 8})

	r, err := decode(build(t, h, pl))
	if err != nil {
		t.Fatal(err)
	}

	u, ok := r.UDPSend()
	if !ok {
		t.Fatal("UDPSend() 가 안 풀렸다")
	}
	if u.Size != 512 {
		t.Errorf("size=%d, 기대 512", u.Size)
	}
	if got := u.Destination.Addr.String(); got != "8.8.8.8" {
		t.Errorf("addr=%s, 기대 8.8.8.8", got)
	}
	if u.Destination.Port != 53 || u.Destination.Proto != 2 {
		t.Errorf("port=%d proto=%d", u.Destination.Port, u.Destination.Proto)
	}

	// 같은 레코드를 Connect() 로 읽어도 목적지가 같아야 한다.
	c, ok := r.Connect()
	if !ok {
		t.Fatal("Connect() 가 안 풀렸다")
	}
	if c.Addr != u.Destination.Addr || c.Port != u.Destination.Port {
		t.Errorf("Connect() 와 UDPSend() 의 목적지가 다르다: %v vs %v", c, u.Destination)
	}

	// 다른 훅이 UDPSend 로 풀리면 안 된다.
	h2 := evtHeader{Hook: HookSocketConnect, CPUSeq: 2}
	r2, err := decode(build(t, h2, plConnect{Family: 2, Port: 443}))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r2.UDPSend(); ok {
		t.Error("connect 레코드가 UDPSend() 로 풀렸다")
	}
}

// 경로 칸은 payload 40바이트 칸 뒤에 온다. 옛 BPF 오브젝트의 레코드는 그 앞에서 끝나므로 경로 없이 풀린다.
func TestDecodePath(t *testing.T) {
	h := evtHeader{Hook: HookBprmCheckSecurity}
	pl := plExec{File: fileRef{Dev: 1, Ino: 2}}
	old := build(t, h, pl)
	r, err := decode(old)
	if err != nil || r.Path != nil {
		t.Fatalf("old record: path %v err %v", r.Path, err)
	}

	raw := append([]byte{}, old[:headerSize+payloadArea]...)
	p := evtPath{Depth: 3, More: 0}
	copy(p.Name[0][:], "id\x00")
	copy(p.Name[1][:], "bin\x00")
	copy(p.Name[2][:], "usr\x00")
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, p); err != nil {
		t.Fatal(err)
	}
	raw = append(raw, buf.Bytes()...)
	r, err = decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Path) != 3 || r.Path[0] != "id" || r.Path[2] != "usr" || r.PathMore {
		t.Fatalf("path %q more %v", r.Path, r.PathMore)
	}
	if x, ok := r.Exec(); !ok || x.File.Ino != 2 {
		t.Fatalf("payload broke: %+v %v", x, ok)
	}
}
