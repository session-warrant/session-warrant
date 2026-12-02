package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/session-warrant/session-warrant/agent/internal/pb"
	"github.com/session-warrant/session-warrant/agent/internal/upstream"
)

var (
	_ upstream.WriteSource = (*AuditQueue)(nil)
	_ upstream.WriteSource = (*Store)(nil)
)

// t0 is the start of a bucket; t0+30s is inside it, t0+60s starts the next one.
var t0 = time.Unix(1_790_000_040, 0).Truncate(WriteBucket)

const minuteNs = uint64(time.Minute)

type writer interface {
	NextWith(ctx context.Context, after, afterWrites uint64) (*pb.AuditBatch, uint64, error)
}

// nextWrites returns the batch NextWith hands out, failing if nothing comes within a second.
func nextWrites(t *testing.T, w writer, after, afterWrites uint64) (*pb.AuditBatch, uint64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	b, cur, err := w.NextWith(ctx, after, afterWrites)
	if err != nil {
		t.Fatalf("NextWith(%d, %d): %v", after, afterWrites, err)
	}
	return b, cur
}

// nothingAfter fails if NextWith has anything after the cursors.
func nothingAfter(t *testing.T, w writer, after, afterWrites uint64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if b, _, err := w.NextWith(ctx, after, afterWrites); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("NextWith(%d, %d) = %v, %v; want nothing to send", after, afterWrites, b, err)
	}
}

type agg struct {
	warrant, start, width, count uint64
}

func aggs(b *pb.AuditBatch) []agg {
	var out []agg
	for _, a := range b.GetWriteAggregates() {
		out = append(out, agg{a.GetWarrantId(), a.GetBucketStartUnixNs(), a.GetBucketNs(), a.GetAllowedCount()})
	}
	return out
}

func sameAggs(t *testing.T, b *pb.AuditBatch, want ...agg) {
	t.Helper()
	got := aggs(b)
	if len(got) != len(want) {
		t.Fatalf("aggregates %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("aggregates %v, want %v", got, want)
		}
	}
}

func ns(t time.Time) uint64 { return uint64(t.UnixNano()) }

// 커널은 영장 카운터를 첫 허용 쓰기에서 만든다 — 처음 보는 누적값은 전부 지금 칸의 것이다.
// 같은 칸 안에서 다시 읽으면 늘어난 만큼 더한 「칸의 누적」을 보낸다(서버는 큰 값을 남긴다).
func TestWritesFirstReadingCountsFromZeroAndGrowsWithinBucket(t *testing.T) {
	q := NewAuditQueue(100, 100)
	q.RecordWriteTotals(t0.Add(10*time.Second), map[uint64]uint64{9: 5})

	b, cur := nextWrites(t, q, 0, 0)
	sameAggs(t, b, agg{9, ns(t0), minuteNs, 5})
	if b.GetSeqEpoch() != q.SeqEpoch() || b.GetLastNodeSeq() != 0 || len(b.GetEvents()) != 0 {
		t.Fatalf("aggregate-only batch: epoch %d last %d events %d", b.GetSeqEpoch(), b.GetLastNodeSeq(), len(b.GetEvents()))
	}

	q.RecordWriteTotals(t0.Add(40*time.Second), map[uint64]uint64{9: 12})
	b, _ = nextWrites(t, q, 0, cur)
	sameAggs(t, b, agg{9, ns(t0), minuteNs, 12})
}

// 칸이 바뀌면 새 칸은 0 에서 시작한다. 앞 칸의 마지막 값은 ack 될 때까지 남는다.
func TestWritesNewBucketStartsAtZero(t *testing.T) {
	q := NewAuditQueue(100, 100)
	q.RecordWriteTotals(t0.Add(30*time.Second), map[uint64]uint64{9: 5})
	q.RecordWriteTotals(t0.Add(70*time.Second), map[uint64]uint64{9: 8})

	b, _ := nextWrites(t, q, 0, 0)
	sameAggs(t, b,
		agg{9, ns(t0), minuteNs, 5},
		agg{9, ns(t0.Add(time.Minute)), minuteNs, 3})
}

// 늘지 않았으면 보낼 게 없다. 빈 칸은 행을 만들지 않는다.
func TestWritesNoGrowthSendsNothing(t *testing.T) {
	q := NewAuditQueue(100, 100)
	q.RecordWriteTotals(t0.Add(10*time.Second), map[uint64]uint64{9: 5})
	_, cur := nextWrites(t, q, 0, 0)

	q.RecordWriteTotals(t0.Add(20*time.Second), map[uint64]uint64{9: 5})
	q.RecordWriteTotals(t0.Add(80*time.Second), map[uint64]uint64{9: 5}) // next bucket, still nothing new
	nothingAfter(t, q, 0, cur)
}

// 누적값이 줄었다 = BPF 를 다시 올려 카운터가 0 부터 다시 셌다. 새 누적값이 전부 새 쓰기다.
func TestWritesCounterRestartCountsTheNewTotal(t *testing.T) {
	q := NewAuditQueue(100, 100)
	q.RecordWriteTotals(t0.Add(10*time.Second), map[uint64]uint64{9: 50})
	q.RecordWriteTotals(t0.Add(20*time.Second), map[uint64]uint64{9: 4})

	b, _ := nextWrites(t, q, 0, 0)
	sameAggs(t, b, agg{9, ns(t0), minuteNs, 54})
}

// 영장 0 은 「무영장」이다. 커널은 세지 않고 서버는 거부한다.
func TestWritesIgnoreWarrantZero(t *testing.T) {
	q := NewAuditQueue(100, 100)
	q.RecordWriteTotals(t0, map[uint64]uint64{0: 3})
	nothingAfter(t, q, 0, 0)
}

// ack 된 커서까지만 지운다. 보낸 뒤 다시 늘어난 칸은 새 값으로 남는다.
func TestWritesAckDropsOnlyWhatTheBatchCarried(t *testing.T) {
	q := NewAuditQueue(100, 100)
	q.RecordWriteTotals(t0.Add(10*time.Second), map[uint64]uint64{9: 5, 10: 1})
	_, cur := nextWrites(t, q, 0, 0)

	q.RecordWriteTotals(t0.Add(20*time.Second), map[uint64]uint64{9: 7, 10: 1}) // 9 grows after it was sent
	q.AckWrites(cur)

	b, _ := nextWrites(t, q, 0, 0) // a new stream sends what is left from the start
	sameAggs(t, b, agg{9, ns(t0), minuteNs, 7})
}

// 집계는 이벤트와 같은 배치에 실린다. 커서는 maxBatch 개씩 나아간다.
func TestWritesRideWithEventsAndAreCappedPerBatch(t *testing.T) {
	q := NewAuditQueue(100, 2)
	q.Append(ev(1))
	q.RecordWriteTotals(t0, map[uint64]uint64{1: 1, 2: 1, 3: 1})

	b, cur := nextWrites(t, q, 0, 0)
	if !equal(seqs(b), []uint64{1}) || len(b.GetWriteAggregates()) != 2 {
		t.Fatalf("first batch: seqs %v, %d aggregates", seqs(b), len(b.GetWriteAggregates()))
	}
	b, cur = nextWrites(t, q, b.GetLastNodeSeq(), cur)
	if len(b.GetEvents()) != 0 || len(b.GetWriteAggregates()) != 1 || b.GetLastNodeSeq() != 1 {
		t.Fatalf("second batch: %d events, %d aggregates, last %d", len(b.GetEvents()), len(b.GetWriteAggregates()), b.GetLastNodeSeq())
	}
	nothingAfter(t, q, 1, cur)
}

func TestWritesWakeNextWith(t *testing.T) {
	q := NewAuditQueue(100, 100)
	got := make(chan *pb.AuditBatch, 1)
	go func() {
		b, _, _ := q.NextWith(context.Background(), 0, 0)
		got <- b
	}()
	time.Sleep(20 * time.Millisecond)
	q.RecordWriteTotals(t0, map[uint64]uint64{9: 1})
	select {
	case b := <-got:
		sameAggs(t, b, agg{9, ns(t0), minuteNs, 1})
	case <-time.After(time.Second):
		t.Fatal("NextWith did not wake on RecordWriteTotals")
	}
}

// 중앙이 오래 끊겨 보낼 칸이 상한을 넘으면 가장 오래된 칸부터 버린다.
func TestWritesOutboxDropsOldestWhenFull(t *testing.T) {
	q := NewAuditQueue(2, 100)
	for i := range 3 {
		q.RecordWriteTotals(t0.Add(time.Duration(i)*time.Minute), map[uint64]uint64{9: uint64(i + 1)})
	}
	b, _ := nextWrites(t, q, 0, 0)
	sameAggs(t, b,
		agg{9, ns(t0.Add(time.Minute)), minuteNs, 1},
		agg{9, ns(t0.Add(2 * time.Minute)), minuteNs, 1})
}

// 재시작해도 이어 센다 — 마지막 누적값을 기억하므로 이미 센 쓰기를 다시 세지 않는다.
// ack 안 된 칸은 다시 보내고, ack 된 칸은 다시 안 보낸다.
func TestStoreKeepsWriteStateAcrossRestart(t *testing.T) {
	path := dbPath(t)
	s := open(t, path, 10)
	s.RecordWriteTotals(t0.Add(10*time.Second), map[uint64]uint64{9: 5, 10: 2})
	_, cur := nextWrites(t, s, 0, 0)
	s.AckWrites(cur)
	s.RecordWriteTotals(t0.Add(20*time.Second), map[uint64]uint64{9: 8, 10: 2})
	s.Close()

	s = open(t, path, 10)
	defer s.Close()
	b, cur := nextWrites(t, s, 0, 0)
	sameAggs(t, b, agg{9, ns(t0), minuteNs, 8}) // 10 was acked and did not grow
	s.AckWrites(cur)

	s.RecordWriteTotals(t0.Add(30*time.Second), map[uint64]uint64{9: 9, 10: 2})
	b, _ = nextWrites(t, s, 0, cur)
	sameAggs(t, b, agg{9, ns(t0), minuteNs, 9})
}

// 비정상 종료여도 flush 된 상태까지는 남는다. 그 뒤에 늘어난 건 다음 읽기에서 센다 — 잃지 않는다.
func TestStoreWriteStateSurvivesCrashAfterFlush(t *testing.T) {
	path := dbPath(t)
	s := open(t, path, 10)
	s.RecordWriteTotals(t0.Add(10*time.Second), map[uint64]uint64{9: 5})
	if err := s.flush(); err != nil {
		t.Fatal(err)
	}
	s.RecordWriteTotals(t0.Add(20*time.Second), map[uint64]uint64{9: 6}) // not flushed
	crash(t, s)

	s = open(t, path, 10)
	defer s.Close()
	s.RecordWriteTotals(t0.Add(30*time.Second), map[uint64]uint64{9: 7})
	var last *pb.AuditBatch
	for cur := uint64(0); ; {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		b, next, err := s.NextWith(ctx, 0, cur)
		cancel()
		if err != nil {
			break
		}
		last, cur = b, next
	}
	got := aggs(last)
	if want := (agg{9, ns(t0), minuteNs, 7}); got[len(got)-1] != want {
		t.Fatalf("after crash: %v, want the bucket to end at %v", got, want)
	}
}
