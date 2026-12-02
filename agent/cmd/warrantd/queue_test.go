package main

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/session-warrant/session-warrant/agent/internal/store"
)

type fakeCounter struct {
	mu     sync.Mutex
	totals []map[uint64]uint64 // handed out in order, then the last one again
	err    error               // returned once, before the totals
}

func (f *fakeCounter) WriteCounts() (map[uint64]uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		err := f.err
		f.err = nil
		return nil, err
	}
	t := f.totals[0]
	if len(f.totals) > 1 {
		f.totals = f.totals[1:]
	}
	return t, nil
}

type recorded struct {
	at     time.Time
	totals map[uint64]uint64
}

type fakeRecorder struct{ got chan recorded }

func (f fakeRecorder) RecordWriteTotals(now time.Time, totals map[uint64]uint64) {
	f.got <- recorded{now, totals}
}

func waitRecorded(t *testing.T, got <-chan recorded) recorded {
	t.Helper()
	select {
	case r := <-got:
		return r
	case <-time.After(time.Second):
		t.Fatal("pollWrites recorded nothing")
		return recorded{}
	}
}

// 주기마다 커널 누적값을 읽어 그 시각과 함께 큐에 넘긴다.
func TestPollWritesHandsTotalsToTheQueue(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	at := time.Unix(1_790_000_000, 0)
	rec := fakeRecorder{got: make(chan recorded, 10)}
	counter := &fakeCounter{totals: []map[uint64]uint64{{9: 3}, {9: 5}}}
	go pollWrites(ctx, counter, rec, 5*time.Millisecond, func() time.Time { return at })

	if r := waitRecorded(t, rec.got); r.totals[9] != 3 || !r.at.Equal(at) {
		t.Fatalf("first reading %v at %v", r.totals, r.at)
	}
	if r := waitRecorded(t, rec.got); r.totals[9] != 5 {
		t.Fatalf("second reading %v", r.totals)
	}
}

// 읽기가 실패하면 그 차례만 건너뛴다. 커널 카운터는 읽어도 안 지워지므로 다음 읽기가 늘어난 만큼을 가져간다.
func TestPollWritesSkipsAFailedReading(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rec := fakeRecorder{got: make(chan recorded, 10)}
	counter := &fakeCounter{err: errors.New("map gone"), totals: []map[uint64]uint64{{9: 7}}}
	go pollWrites(ctx, counter, rec, 5*time.Millisecond, time.Now)

	if r := waitRecorded(t, rec.got); r.totals[9] != 7 {
		t.Fatalf("reading after the failure %v", r.totals)
	}
}

func TestPollWritesStopsWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	rec := fakeRecorder{got: make(chan recorded, 100)}
	go func() {
		pollWrites(ctx, &fakeCounter{totals: []map[uint64]uint64{{}}}, rec, 5*time.Millisecond, time.Now)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("pollWrites did not return after cancel")
	}
}

// 상태 파일이 열리면 bbolt 큐를 쓴다. 쓰기 집계가 큐를 거쳐 나간다.
func TestOpenQueueUsesTheStateFile(t *testing.T) {
	q, closeQueue := openQueue(filepath.Join(t.TempDir(), "state.db"))
	defer closeQueue()
	if _, ok := q.(*store.Store); !ok {
		t.Fatalf("queue is %T, want *store.Store", q)
	}

	at := time.Unix(1_790_000_040, 0)
	q.RecordWriteTotals(at, map[uint64]uint64{9: 4})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	b, _, err := q.NextWith(ctx, 0, 0)
	if err != nil || len(b.GetWriteAggregates()) != 1 || b.GetWriteAggregates()[0].GetAllowedCount() != 4 {
		t.Fatalf("NextWith = %v, %v", b, err)
	}
}

// 파일을 못 열어도 warrantd 는 뜬다 — 감사는 메모리 큐로 계속 올라간다 (§17).
func TestOpenQueueFallsBackToMemory(t *testing.T) {
	q, closeQueue := openQueue(filepath.Join(t.TempDir(), "missing-dir", "state.db"))
	defer closeQueue()
	if _, ok := q.(*store.AuditQueue); !ok {
		t.Fatalf("queue is %T, want the memory *store.AuditQueue", q)
	}
}
