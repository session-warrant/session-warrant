package upstream

import (
	"context"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/session-warrant/session-warrant/agent/internal/pb"
)

// AuditSource holds events until the server acks them. store.AuditQueue implements it.
type AuditSource interface {
	SeqEpoch() uint64
	// Next blocks until there are events with node_seq > after.
	Next(ctx context.Context, after uint64) (*pb.AuditBatch, error)
	// Ack drops everything through nodeSeq; called only after the server committed it.
	Ack(seqEpoch, nodeSeq uint64) error
}

// WriteSource is an AuditSource that also carries allowed-write aggregates. store.Store and store.AuditQueue
// implement it. Aggregates have no node_seq, so they follow their own cursor. The server acks every batch,
// in order, after storing it — so the n-th ack on a stream confirms the n-th batch sent on it.
type WriteSource interface {
	AuditSource
	// NextWith is Next that also returns the aggregates changed after afterWrites and the cursor covering them.
	// It returns as soon as either events or aggregates are there.
	NextWith(ctx context.Context, after, afterWrites uint64) (*pb.AuditBatch, uint64, error)
	// AckWrites drops the aggregates through the cursor; called only after the batch that carried them is acked.
	AckWrites(through uint64)
}

// StreamAudit keeps one audit stream open, reconnecting with backoff, until ctx ends.
// Every new stream starts again from the oldest unacked event; the server is idempotent.
func (c *Client) StreamAudit(ctx context.Context, hello *pb.NodeHello, src AuditSource) error {
	backoff := c.minBackoff
	for {
		started := time.Now()
		acked, err := c.streamOnce(ctx, hello, src)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// A stream that was acked, or simply stayed up, was healthy: an idle node gets no acks.
		if acked || time.Since(started) >= c.maxBackoff {
			backoff = c.minBackoff
		}
		log.Printf("upstream: audit stream ended: %v (retry in %s)", err, backoff)

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, c.maxBackoff)
	}
}

// One stream: send from the queue in one goroutine, apply acks in another.
// Returns when either side fails; the receive error carries the server's status.
// A WriteSource also gets its aggregates sent; every new stream sends the unacked ones again from the start.
func (c *Client) streamOnce(ctx context.Context, hello *pb.NodeHello, src AuditSource) (acked bool, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	st, err := c.audit.Stream(ctx)
	if err != nil {
		return false, err
	}

	ws, _ := src.(WriteSource)
	var inflightMu sync.Mutex
	var inflight []uint64 // write cursor of every batch sent and not yet acked, oldest first

	var gotAck atomic.Bool
	recvErr := make(chan error, 1)
	go func() {
		defer cancel() // unblocks src.Next below
		for {
			ack, err := st.Recv()
			if err != nil {
				recvErr <- err
				return
			}
			// An ack of another epoch would delete events the server never saw.
			if ack.GetSeqEpoch() != src.SeqEpoch() {
				continue
			}
			if err := src.Ack(ack.GetSeqEpoch(), ack.GetAckedThroughNodeSeq()); err != nil {
				recvErr <- err
				return
			}
			if ws != nil {
				inflightMu.Lock()
				var through uint64
				if len(inflight) > 0 {
					through, inflight = inflight[0], inflight[1:]
				}
				inflightMu.Unlock()
				ws.AckWrites(through)
			}
			gotAck.Store(true)
		}
	}()

	var after, afterWrites uint64
	for first := true; ; first = false {
		var b *pb.AuditBatch
		if ws != nil {
			b, afterWrites, err = ws.NextWith(ctx, after, afterWrites)
		} else {
			b, err = src.Next(ctx, after)
		}
		if err != nil {
			break
		}
		if first {
			b.Node = hello // the server ties the stream to a node by this
		}
		if ws != nil { // before Send: the ack can arrive before Send returns
			inflightMu.Lock()
			inflight = append(inflight, afterWrites)
			inflightMu.Unlock()
		}
		if err := st.Send(b); err != nil {
			break // the real reason comes back from Recv
		}
		after = b.GetLastNodeSeq()
	}
	cancel()
	return gotAck.Load(), <-recvErr
}
