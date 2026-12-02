package store

import (
	"context"
	"log"
	"sort"
	"time"

	"github.com/session-warrant/session-warrant/agent/internal/pb"
)

// WriteBucket is the width of one write aggregate. The kernel only keeps a running total per warrant
// (bpf write_count); cutting it into buckets happens here.
const WriteBucket = time.Minute

// Per warrant: which bucket the counts are going into and the kernel total at the last reading.
type writeState struct {
	bucketStart uint64 // unix ns, a multiple of the bucket width
	count       uint64 // allowed writes put into bucketStart so far
	last        uint64 // kernel total at the last reading
}

type writeKey struct {
	warrant, bucketStart, bucketNs uint64
}

// One bucket waiting for the server. ver orders the outbox: a batch carries the entries after a cursor, and an
// ack drops the entries through the cursor of the batch it confirms. A bucket that changes again gets a new ver,
// so an ack for its older value does not drop it.
type pendingWrite struct {
	count uint64
	ver   uint64
}

// RecordWriteTotals takes the kernel's allowed-write totals by warrant (bpfmap.WriteCounts) and adds what grew
// since the last reading to the current bucket. Called by warrantd on a timer.
//
// What changed goes out as WriteAggregate{allowed_count = the bucket's count so far}; the server keeps the larger
// value per bucket, so sending the same bucket again never inflates it.
//
//   - A warrant seen for the first time counts from zero: the kernel creates its counter on the first allowed
//     write, so the whole total belongs to now. (A lost state file therefore counts old writes again, into the
//     current bucket.)
//   - A total that went down means the counter started over (the BPF object was loaded again); the new total
//     is all new writes.
//   - Writes are put into the bucket of the reading, so up to one polling interval can land in the next bucket.
//   - A warrant missing from totals has no counter any more; its state is dropped, unsent buckets stay.
func (q *AuditQueue) RecordWriteTotals(now time.Time, totals map[uint64]uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()

	width := uint64(WriteBucket)
	start := uint64(now.UnixNano()) / width * width
	queued := false

	for id, total := range totals {
		if id == 0 { // the kernel never counts for no warrant; the server rejects 0
			continue
		}
		old, seen := q.writes[id]
		st := old
		delta := total
		if seen && total >= old.last {
			delta = total - old.last
		}
		if !seen || st.bucketStart != start {
			st.bucketStart, st.count = start, 0
		}
		st.last = total
		if delta > 0 {
			st.count += delta
			q.writeVer++
			q.outbox[writeKey{id, start, width}] = pendingWrite{count: st.count, ver: q.writeVer}
			queued = true
		}
		if !seen || st != old {
			q.writes[id] = st
			q.writesGen++
		}
	}
	for id := range q.writes {
		if _, ok := totals[id]; !ok {
			delete(q.writes, id)
			q.writesGen++
		}
	}

	if !queued {
		return
	}
	q.writesGen++
	if over := len(q.outbox) - q.maxEvents; over > 0 {
		q.dropOldestWrites(over)
	}
	close(q.changed)
	q.changed = make(chan struct{})
}

// The server has been unreachable for long enough that the outbox outgrew maxEvents. Called with q.mu held.
func (q *AuditQueue) dropOldestWrites(n int) {
	keys := make([]writeKey, 0, len(q.outbox))
	for k := range q.outbox {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return q.outbox[keys[i]].ver < q.outbox[keys[j]].ver })
	for _, k := range keys[:n] {
		delete(q.outbox, k)
	}
	log.Printf("store: write aggregate outbox full, dropped the %d oldest buckets", n)
}

// NextWith is Next that also carries write aggregates (upstream.WriteSource). It returns as soon as there are
// events after `after` or aggregates changed after `afterWrites`, with the write cursor to pass next time.
// A batch with aggregates only repeats `after` as last_node_seq, so its ack drops nothing that was not sent.
func (q *AuditQueue) NextWith(ctx context.Context, after, afterWrites uint64) (*pb.AuditBatch, uint64, error) {
	for {
		q.mu.Lock()
		i := sort.Search(len(q.events), func(i int) bool { return q.events[i].NodeSeq > after })
		writes, cursor := q.writesAfter(afterWrites)
		if i < len(q.events) || len(writes) > 0 {
			var b *pb.AuditBatch
			if i < len(q.events) {
				b = q.batch(i, after)
			} else {
				b = &pb.AuditBatch{SeqEpoch: q.epoch, LastNodeSeq: after}
			}
			b.WriteAggregates = writes
			q.mu.Unlock()
			return b, cursor, nil
		}
		changed := q.changed
		q.mu.Unlock()

		select {
		case <-ctx.Done():
			return nil, afterWrites, ctx.Err()
		case <-changed:
		}
	}
}

// Up to maxBatch outbox entries after the cursor, oldest first, and the cursor covering them. Called with q.mu held.
func (q *AuditQueue) writesAfter(cursor uint64) ([]*pb.WriteAggregate, uint64) {
	var keys []writeKey
	for k, p := range q.outbox {
		if p.ver > cursor {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil, cursor
	}
	sort.Slice(keys, func(i, j int) bool { return q.outbox[keys[i]].ver < q.outbox[keys[j]].ver })
	keys = keys[:min(len(keys), q.maxBatch)]

	out := make([]*pb.WriteAggregate, len(keys))
	for i, k := range keys {
		out[i] = &pb.WriteAggregate{
			WarrantId:         k.warrant,
			BucketStartUnixNs: k.bucketStart,
			BucketNs:          k.bucketNs,
			AllowedCount:      q.outbox[k].count,
		}
	}
	return out, q.outbox[keys[len(keys)-1]].ver
}

// AckWrites drops the aggregates through the cursor once the batch that carried them was acked.
// Buckets that changed after being sent have a newer ver and stay.
func (q *AuditQueue) AckWrites(through uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for k, p := range q.outbox {
		if p.ver <= through {
			delete(q.outbox, k)
			q.writesGen++
		}
	}
}

// What Store persists: a copy of the bucket state and the outbox, and the generation they belong to.
func (q *AuditQueue) writesSnapshot() (gen uint64, states map[uint64]writeState, outbox map[writeKey]uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	states = make(map[uint64]writeState, len(q.writes))
	for id, st := range q.writes {
		states[id] = st
	}
	outbox = make(map[writeKey]uint64, len(q.outbox))
	for k, p := range q.outbox {
		outbox[k] = p.count
	}
	return q.writesGen, states, outbox
}
