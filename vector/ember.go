// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

package vector

import (
	"context"
	"crypto/tls"
	"errors"
	"math"
	"net"
	"os"
	"sync"
	"time"

	"github.com/ohmycggk/nowhere-go/runtime"
)

const (
	// EmberTarget bounds the total inventory of connecting and ready standbys.
	EmberTarget = 8
	// EmberCreditTau is the exponential demand-decay time constant.
	EmberCreditTau = time.Second
	// EmberCloseTimeout bounds a standby's graceful TLS close_notify.
	EmberCloseTimeout = time.Second
	// EmberBackoffMin is the first failed-preparation cooldown.
	EmberBackoffMin = 3 * time.Second
	// EmberBackoffMax is the maximum failed-preparation cooldown.
	EmberBackoffMax = 30 * time.Second
	// EmberMaxTTL caps the post-AuthFrame standby lifetime.
	EmberMaxTTL = 27 * time.Second
	// EmberTTLMarginFloor is the minimum TTL margin before the hs/2 fallback.
	EmberTTLMarginFloor = 500 * time.Millisecond
)

// hardCloseConn bypasses TLS close_notify. tls.Conn.Close and CloseWrite both
// attempt a bounded notify write and otherwise wait on the TLS output mutex;
// closing NetConn directly is the only prompt hard-close path when a peer stops
// reading. Non-TLS connections get an expired write deadline before Close.
func hardCloseConn(conn net.Conn) {
	if conn == nil {
		return
	}
	if tlsConn, ok := conn.(*tls.Conn); ok {
		_ = tlsConn.SetWriteDeadline(time.Now())
		_ = tlsConn.NetConn().Close()
		return
	}
	_ = conn.SetWriteDeadline(time.Now())
	_ = conn.Close()
}

// emberPrepare completes TCP dial, optional Morph, TLS 1.3 with ALPN nw3 and
// AuthFrame transmission. The returned connection must not carry an application
// deadline. Authentication has no separate acknowledgement.
type emberPrepare func(context.Context) (net.Conn, error)

type emberReady struct {
	publication uint64
	expiresAt   time.Time
	conn        net.Conn
	request     chan chan net.Conn
	done        chan struct{}
	doneOnce    sync.Once
	readDone    chan error
	readJoined  bool
}

type emberState struct {
	credit          float64
	hasDemand       bool
	cooldownUntil   time.Time
	backoff         time.Duration
	generation      uint64
	connecting      int
	active          int // Reservations and published standbys, until task exit.
	lastPublication uint64
	lastDemand      time.Time
	ready           []*emberReady
	closed          bool
}

type emberReservation struct {
	ember *ember
	pub   *emberReady
}

// release transfers a reservation's active slot exactly once. A published
// reservation keeps its active slot until the standby goroutine hands off or
// retires.
func (r *emberReservation) release() {
	if r == nil || r.ember == nil {
		return
	}
	e := r.ember
	e.mu.Lock()
	defer e.mu.Unlock()
	if r.pub == nil {
		e.state.connecting--
		e.state.active--
		r.ember = nil
		return
	}
	r.pub = nil
	r.ember = nil
	e.state.active--
}

// ember implements the Vector TLS standby state machine. It is safe for
// concurrent use. prepare is injected so setup behavior can be tested without
// touching Client or the process-wide TLS configuration.
type ember struct {
	prepare emberPrepare
	timeout time.Duration
	ttl     time.Duration
	ctx     context.Context
	cancel  context.CancelFunc

	mu    sync.Mutex
	state emberState
	wg    sync.WaitGroup
}

// newEmber creates an empty inventory. A non-positive FlowSetupTimeout is
// treated as zero; no preparation is started until a real request is counted.
func newEmber(rt runtime.Settings, prepare emberPrepare) *ember {
	ctx, cancel := context.WithCancel(context.Background())
	return &ember{
		prepare: prepare,
		timeout: rt.FlowSetupTimeout,
		ttl:     emberTTL(rt.HandshakeTimeout),
		ctx:     ctx,
		cancel:  cancel,
	}
}

// updateCredit accounts for one successfully flushed FlowRequest. gap is the
// elapsed monotonic time since the previous counted request. Negative gaps are
// treated as zero. It returns floor(credit), the desired inventory size.
func (e *ember) updateCredit(gap time.Duration) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.updateCreditLocked(gap)
	return int(math.Floor(e.state.credit))
}

// recordDemand accounts for one flushed FlowRequest and refills under the same
// lock so the monotonic demand gap and inventory accounting cannot race.
func (e *ember) recordDemand(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.updateCreditLocked(now.Sub(e.state.lastDemand))
	e.state.lastDemand = now
	e.refillLocked(now)
}

func (e *ember) updateCreditLocked(gap time.Duration) {
	if gap < 0 {
		gap = 0
	}
	if e.state.hasDemand {
		e.state.credit *= math.Exp(-gap.Seconds() / EmberCreditTau.Seconds())
	}
	e.state.hasDemand = true
	e.state.credit = math.Min(float64(EmberTarget), e.state.credit+1)
}

// refill reserves missing preparations. There is no timer or minimum inventory.
// Existing standbys are left alone when the target falls.
func (e *ember) refill() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.refillLocked(time.Now())
}

func (e *ember) refillLocked(now time.Time) {
	if e.state.closed || e.prepare == nil || e.timeout <= 0 || e.ttl <= 0 {
		return
	}
	if now.Before(e.state.cooldownUntil) {
		return
	}
	e.retainReadyLocked(now)
	target := int(math.Floor(e.state.credit))
	// Retiring reservations still count against active, but no longer belong to
	// connecting + ready and must not suppress replacement preparations.
	count := target - (e.state.connecting + len(e.state.ready))
	if count > EmberTarget-e.state.active {
		count = EmberTarget - e.state.active
	}
	if count <= 0 {
		return
	}
	e.state.connecting += count
	e.state.active += count
	generation := e.state.generation
	// Add while holding the state lock: close takes the same lock before it
	// begins waiting, so Wait can never race a later positive Add.
	e.wg.Add(count)

	for i := 0; i < count; i++ {
		go e.establish(generation)
	}
}

// establish owns one reservation and one independent full setup budget.
func (e *ember) establish(generation uint64) {
	defer e.wg.Done()
	reservation := &emberReservation{ember: e}
	// Any panic or missed defer must not leak a connecting/active slot.
	published := false
	defer func() {
		if !published {
			reservation.release()
		}
	}()

	ctx, cancel := context.WithTimeout(e.ctx, e.timeout)
	defer cancel()
	conn, err := e.prepare(ctx)
	prepareTimedOut := ctx.Err() != nil
	// Preparation has its own FlowSetupTimeout budget. Do not hold that timer
	// for the entire standby TTL.
	cancel()
	if err != nil || conn == nil {
		if e.ctx.Err() == nil {
			e.mu.Lock()
			e.state.failed(generation, time.Now())
			e.mu.Unlock()
		}
		return
	}
	if e.ctx.Err() != nil || prepareTimedOut {
		hardCloseConn(conn)
		return
	}

	e.mu.Lock()
	if e.state.closed {
		e.mu.Unlock()
		hardCloseConn(conn)
		return
	}
	e.state.connecting--
	e.state.lastPublication++
	pub := &emberReady{
		publication: e.state.lastPublication,
		expiresAt:   time.Now().Add(e.ttl),
		conn:        conn,
		request:     make(chan chan net.Conn),
		done:        make(chan struct{}),
		readDone:    make(chan error, 1),
	}
	e.state.succeeded()
	e.state.ready = append(e.state.ready, pub)
	reservation.pub = pub
	published = true
	e.mu.Unlock()

	e.standby(pub)
	reservation.release()
}

// standby consumes unexpected bytes until claim, expiry, invalidation or close.
// The request/response channels select one owner. Before handoff the read is
// interrupted and joined, so the standby can never consume application bytes.
func (e *ember) standby(pub *emberReady) {
	byte := []byte{0}
	go func() {
		_, err := pub.conn.Read(byte)
		pub.readDone <- err
	}()
	if d := time.Until(pub.expiresAt); d <= 0 {
		e.retire(pub)
		return
	}
	timer := time.NewTimer(time.Until(pub.expiresAt))
	expiry := timer.C
	defer timer.Stop()
	select {
	case <-e.ctx.Done():
		e.retire(pub)
	case <-pub.readDone:
		pub.readJoined = true
		e.retire(pub)
	case <-expiry:
		e.retire(pub)
	case transfer := <-pub.request:
		// net.Conn has no cancellable Read. Interrupt the speculative read and
		// join it before transferring ownership; otherwise it could steal the
		// first application byte after claim.
		_ = pub.conn.SetReadDeadline(time.Now())
		readErr := <-pub.readDone
		_ = pub.conn.SetReadDeadline(time.Time{})
		if e.ctx.Err() == nil && time.Now().Before(pub.expiresAt) && emberReadTimeout(readErr) {
			select {
			case transfer <- pub.conn:
				return
			case <-e.ctx.Done():
			}
		}
		pub.doneOnce.Do(func() { close(pub.done) })
		hardCloseConn(pub.conn)
	}
}

// retire signals a racing claimant without closing the request channel, removes
// the entry if still ready, then performs a bounded graceful close and hard
// close. Only the standby goroutine sends on request, so it stays open for the
// entire publication and a racing claimant can never send on a closed channel.
func (e *ember) retire(pub *emberReady) {
	if !pub.readJoined {
		_ = pub.conn.SetReadDeadline(time.Now())
		<-pub.readDone
		pub.readJoined = true
	}
	e.mu.Lock()
	for i, entry := range e.state.ready {
		if entry == pub {
			e.state.ready = append(e.state.ready[:i], e.state.ready[i+1:]...)
			break
		}
	}
	e.mu.Unlock()
	pub.doneOnce.Do(func() { close(pub.done) })
	_ = pub.conn.SetWriteDeadline(time.Now().Add(EmberCloseTimeout))
	closed := make(chan error, 1)
	go func() { closed <- e.closeWrite(pub.conn) }()
	timer := time.NewTimer(EmberCloseTimeout)
	select {
	case <-closed:
	case <-timer.C:
	case <-e.ctx.Done():
		// Service shutdown must not wait for a retiring standby's graceful
		// close_notify. The hard close below also unblocks CloseWrite.
	}
	timer.Stop()
	hardCloseConn(pub.conn)
}

// closeWrite uses TLS close_notify when the prepared connection supports it.
func (e *ember) closeWrite(conn net.Conn) error {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// claim returns the oldest ready connection, its publication generation and
// absolute expiry. It never waits for an establishing task. A false result means
// no currently ready, unexpired standby was available (or a racing retirement
// won). The caller owns a successfully returned net.Conn.
func (e *ember) claim() (net.Conn, uint64, time.Time, bool) {
	for {
		e.mu.Lock()
		if e.state.closed || e.ctx.Err() != nil {
			e.mu.Unlock()
			return nil, 0, time.Time{}, false
		}
		var pub *emberReady
		for len(e.state.ready) > 0 {
			candidate := e.state.ready[0]
			// Mihomo still targets Go 1.20, before the clear builtin.
			e.state.ready[0] = nil
			e.state.ready = e.state.ready[1:]
			if !time.Now().Before(candidate.expiresAt) {
				// Let the standby own cleanup; its transfer remains buffered and
				// the claimant no longer references the entry.
				continue
			}
			pub = candidate
			break
		}
		claimPub := e.state.lastPublication
		e.mu.Unlock()
		if pub == nil {
			return nil, 0, time.Time{}, false
		}
		conn, publication, expiry, ok := e.finishClaim(pub, claimPub)
		if ok || e.ctx.Err() != nil {
			return conn, publication, expiry, ok
		}
		// A racing retirement removed the queue head. Try the next healthy
		// standby instead of failing the whole claim.
	}
}

func (e *ember) finishClaim(pub *emberReady, claimPub uint64) (net.Conn, uint64, time.Time, bool) {
	transfer := make(chan net.Conn)
	select {
	case pub.request <- transfer:
	case <-pub.done:
		return nil, 0, time.Time{}, false
	case <-e.ctx.Done():
		return nil, 0, time.Time{}, false
	}
	select {
	case conn := <-transfer:
		if conn == nil {
			return nil, 0, time.Time{}, false
		}
		select {
		case <-pub.done:
			hardCloseConn(conn)
			return nil, 0, time.Time{}, false
		default:
		}
		return conn, claimPub, pub.expiresAt, true
	case <-pub.done:
		return nil, 0, time.Time{}, false
	case <-e.ctx.Done():
		// If ownership won the race with cancellation, do not leak the
		// returned connection. A standby blocked on handoff is released by
		// its own e.ctx select and closes the connection there.
		select {
		case conn := <-transfer:
			if conn != nil {
				hardCloseConn(conn)
			}
		default:
		}
		return nil, 0, time.Time{}, false
	}
}

func emberReadTimeout(err error) bool {
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return true
	}
	return errors.Is(err, os.ErrDeadlineExceeded)
}

// invalidate discards all standbys published at or before publication while
// preserving later publications and preparations still in flight.
func (e *ember) invalidate(publication uint64) {
	e.mu.Lock()
	var kept, removed []*emberReady
	for _, entry := range e.state.ready {
		if entry.publication > publication {
			kept = append(kept, entry)
		} else {
			removed = append(removed, entry)
		}
	}
	// Mihomo still targets Go 1.20, before the clear builtin.
	for i := 0; i < len(e.state.ready); i++ {
		e.state.ready[i] = nil
	}
	e.state.ready = kept
	e.mu.Unlock()
	for _, entry := range removed {
		hardCloseConn(entry.conn)
	}
}

func (e *ember) retainReadyLocked(now time.Time) {
	kept := e.state.ready[:0]
	for _, entry := range e.state.ready {
		if now.Before(entry.expiresAt) {
			kept = append(kept, entry)
		} else {
			// The standby owns its channel close; dropping a ready entry here
			// must not race that close.
		}
	}
	e.state.ready = kept
}

// close immediately cancels admission and all in-flight setup, clears ready
// inventory, hard-closes standby sockets, and drains preparation goroutines up
// to deadline. Graceful close_notify never delays service shutdown.
func (e *ember) close(deadline time.Time) {
	e.cancel()
	e.mu.Lock()
	e.state.closed = true
	ready := e.state.ready
	e.state.ready = nil
	e.mu.Unlock()
	for _, pub := range ready {
		hardCloseConn(pub.conn)
	}

	drained := make(chan struct{})
	go func() {
		e.wg.Wait()
		close(drained)
	}()
	// NewTimer fires immediately for a non-positive duration; never leave the
	// only timeout arm nil when the caller supplies an expired deadline.
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case <-drained:
		return
	case <-timer.C:
	}
	// prepare must observe cancellation. Force-close any already-returned
	// sockets and enforce a second bounded drain for the pathological case of
	// an injected prepare that returns a connection after its context expired.
	e.mu.Lock()
	remaining := make([]net.Conn, 0, len(e.state.ready))
	for _, pub := range e.state.ready {
		remaining = append(remaining, pub.conn)
	}
	e.mu.Unlock()
	for _, conn := range remaining {
		hardCloseConn(conn)
	}
	if remaining := time.Until(deadline); remaining > 0 {
		select {
		case <-drained:
		case <-time.After(remaining):
		}
	}
}

func (s *emberState) failed(generation uint64, now time.Time) {
	if generation != s.generation || now.Before(s.cooldownUntil) {
		return
	}
	s.backoff *= 2
	if s.backoff < EmberBackoffMin {
		s.backoff = EmberBackoffMin
	}
	if s.backoff > EmberBackoffMax {
		s.backoff = EmberBackoffMax
	}
	s.cooldownUntil = now.Add(s.backoff)
	s.generation++
}

func (s *emberState) succeeded() {
	if !s.cooldownUntil.IsZero() {
		s.cooldownUntil = time.Time{}
		s.generation++
	}
	s.backoff = 0
}

func emberTTL(hs time.Duration) time.Duration {
	margin := hs / 10
	if margin < EmberTTLMarginFloor {
		margin = EmberTTLMarginFloor
	}
	if hs > margin {
		ttl := hs - margin
		if ttl > EmberMaxTTL {
			ttl = EmberMaxTTL
		}
		return ttl
	}
	return hs / 2
}
