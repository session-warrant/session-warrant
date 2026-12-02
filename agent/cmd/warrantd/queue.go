package main

import (
	"context"
	"log"
	"time"

	"github.com/session-warrant/session-warrant/agent/internal/pb"
	"github.com/session-warrant/session-warrant/agent/internal/store"
	"github.com/session-warrant/session-warrant/agent/internal/upstream"
)

const (
	auditQueueMax = 10_000 // events (and unacked write buckets) held while central is unreachable
	auditBatchMax = 500
	// How often the kernel's allowed-write totals are read. Writes land in the bucket of the reading,
	// so up to this much of a minute's writes can be counted into the next minute.
	writeEvery = 10 * time.Second
)

// auditQueue is *store.Store, or *store.AuditQueue when the state file cannot be opened.
type auditQueue interface {
	upstream.WriteSource
	Append(e *pb.AuditEvent) uint64
	AppendGap(g *pb.GapReport)
	writeRecorder
}

var (
	_ auditQueue = (*store.Store)(nil)
	_ auditQueue = (*store.AuditQueue)(nil)
)

// Called by run when -upstream is set. The bbolt file keeps unacked audit records, the seq_epoch and the
// write-bucket state across restarts. If it cannot be opened warrantd still runs on the memory queue (§17)
// and says what that costs.
func openQueue(path string) (q auditQueue, closeQueue func()) {
	st, err := store.Open(path, auditQueueMax, auditBatchMax)
	if err != nil {
		log.Printf("store: %v (audit queue is in memory: a restart loses what the server has not acked)", err)
		return store.NewAuditQueue(auditQueueMax, auditBatchMax), func() {}
	}
	log.Printf("store: audit queue at %s", path)
	return st, func() {
		if err := st.Close(); err != nil {
			log.Printf("store: close: %v", err)
		}
	}
}

// writeCounter is *bpfmap.Maps.
type writeCounter interface {
	WriteCounts() (map[uint64]uint64, error)
}

// writeRecorder is the audit queue.
type writeRecorder interface {
	RecordWriteTotals(now time.Time, totals map[uint64]uint64)
}

// pollWrites hands the kernel's allowed-write totals to the queue every `every` until ctx ends; the queue cuts
// them into buckets for the server. The kernel counter is never reset by reading, so a failed or skipped
// reading loses nothing: the next one carries the growth.
//
// Counters are not deleted: warrantd never deletes a warrant from the kernel map either (Resync revokes).
// When that changes, read once more before bpfmap.DeleteWriteCount so the last writes go up.
func pollWrites(ctx context.Context, counts writeCounter, q writeRecorder, every time.Duration, now func() time.Time) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		totals, err := counts.WriteCounts()
		if err != nil {
			log.Printf("writes: %v", err)
			continue
		}
		q.RecordWriteTotals(now(), totals)
	}
}
