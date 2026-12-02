package api

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/morche/backend/internal/database/sqlc"
	"github.com/morche/backend/internal/sshpool"
	"github.com/morche/backend/internal/sshprobe"
)

// A server with keep_connected has one SSH connection open all the time (the
// pool's, shared with terminals, files and every command), and its status
// comes from a keepalive on it: no new login on every check. The OS is read
// again when the connection is opened and once a day after that.
const (
	pingTimeout = 10 * time.Second
	osEvery     = 24 * time.Hour
	osTimeout   = 15 * time.Second
	// Unreachable servers are retried less and less often, up to this.
	maxRetryGap = 2 * time.Minute
	// A refused login or a changed host key won't fix itself: the monitor
	// tries again this rarely (a manual Check always tries, and changing the
	// server's settings starts over).
	refusedRetryGap = 30 * time.Minute
)

// serverLinks remembers, per server, what the checks learned about its kept
// connection.
type serverLinks struct {
	mu sync.Mutex
	m  map[uuid.UUID]*linkState
}

type linkState struct {
	version  string
	failures int
	// The monitor doesn't try before this.
	next time.Time
	// Last time the OS was read over the kept connection.
	osAt time.Time
}

// get returns the server's state, starting over when its connection
// settings changed. Caller holds l.mu.
func (l *serverLinks) get(id uuid.UUID, version string) *linkState {
	if l.m == nil {
		l.m = map[uuid.UUID]*linkState{}
	}
	st := l.m[id]
	if st == nil || st.version != version {
		st = &linkState{version: version}
		l.m[id] = st
	}
	return st
}

func (l *serverLinks) forget(id uuid.UUID) {
	l.mu.Lock()
	delete(l.m, id)
	l.mu.Unlock()
}

// waiting reports whether the monitor should leave this server alone for now.
func (l *serverLinks) waiting(s sqlc.Server, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return now.Before(l.get(s.ID, connVersion(s)).next)
}

// after records a check's outcome and says when the monitor tries next.
func (l *serverLinks) after(s sqlc.Server, status string, every time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	st := l.get(s.ID, connVersion(s))
	switch status {
	case sshprobe.StatusOnline, statusNeedsLogin:
		st.failures, st.next = 0, time.Time{}
	case sshprobe.StatusAuthFailed, sshprobe.StatusHostKeyMismatch:
		st.failures++
		st.next = time.Now().Add(refusedRetryGap)
	default:
		st.failures++
		gap := every
		for i := 1; i < st.failures && gap < maxRetryGap; i++ {
			gap *= 2
		}
		st.next = time.Now().Add(min(gap, maxRetryGap))
	}
}

// osDue reports whether the OS should be read again over a kept connection.
func (l *serverLinks) osDue(s sqlc.Server) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return time.Since(l.get(s.ID, connVersion(s)).osAt) > osEvery
}

func (l *serverLinks) osRead(s sqlc.Server) {
	l.mu.Lock()
	l.get(s.ID, connVersion(s)).osAt = time.Now()
	l.mu.Unlock()
}

// probe checks a server. A live pooled connection answers a keepalive (no new
// login); a server kept connected gets its connection opened through the pool
// and left open; anything else gets a one-off connection, as before. readOS
// reads the OS even when it was read recently.
func (h *serverHandler) probe(ctx context.Context, s sqlc.Server, readOS bool) (sshprobe.Result, error) {
	t, err := h.target(s)
	if err != nil {
		return sshprobe.Result{}, err
	}
	// Not trusted yet (the check records the key) or waiting for a sign-in:
	// nothing to keep open.
	if s.HostKey == "" || s.Status == statusNeedsLogin {
		return sshprobe.Probe(ctx, t), nil
	}
	id, version := s.ID.String(), connVersion(s)
	for try := 0; ; try++ {
		c := h.pool.Peek(id, version)
		fresh := false
		if c == nil {
			if !s.KeepConnected {
				return sshprobe.Probe(ctx, t), nil
			}
			c, fresh, err = h.dialKept(ctx, id, version, t)
			if err != nil {
				return dialResult(err), nil
			}
		}
		rtt, err := c.Ping(pingTimeout)
		if err != nil {
			// A connection that died quietly: the next try dials afresh.
			if !fresh && try == 0 {
				h.pool.Drop(id)
				continue
			}
			return sshprobe.Result{Status: sshprobe.StatusUnreachable, Message: err.Error()}, nil
		}
		res := sshprobe.Result{Status: sshprobe.StatusOnline, LatencyMs: max(int32(rtt.Milliseconds()), 1)}
		if fresh || readOS || h.links.osDue(s) {
			h.readOS(c, &res)
			if res.Detected {
				h.links.osRead(s)
			}
		}
		return res, nil
	}
}

// dialKept opens the server's pooled connection; fresh says this call opened
// it (another request may have been dialing at the same moment).
func (h *serverHandler) dialKept(ctx context.Context, id, version string, t sshprobe.Target) (*sshpool.Conn, bool, error) {
	fresh := false
	c, err := h.pool.Get(ctx, id, version, func(ctx context.Context) (*ssh.Client, error) {
		fresh = true
		client, _, err := sshprobe.Dial(ctx, t)
		return client, err
	})
	return c, fresh, err
}

// readOS reads the OS over a kept connection, the way a one-off probe does.
func (h *serverHandler) readOS(c *sshpool.Conn, res *sshprobe.Result) {
	type answer struct {
		os  sshprobe.OS
		err error
	}
	done := make(chan answer, 1)
	go func() {
		o, err := sshprobe.DetectOS(c.Client)
		done <- answer{o, err}
	}()
	var a answer
	select {
	case a = <-done:
	case <-time.After(osTimeout):
		c.Client.Close() // hung: drop it, the next check dials again
		a.err = errors.New("timed out")
	}
	switch {
	case a.err == nil:
		res.OS, res.Detected = a.os, true
	case sshprobe.SessionClosed(a.err):
		// Logging in isn't enough: nothing else would work on this server.
		res.Status, res.Message, res.LatencyMs = sshprobe.StatusError, sshprobe.SessionClosedMessage, 0
	default:
		res.Message = "Connected, but couldn't detect the OS: " + a.err.Error()
	}
}

// dialResult turns a failed dial into a check result.
func dialResult(err error) sshprobe.Result {
	var de *sshprobe.DialError
	if errors.As(err, &de) {
		return sshprobe.Result{Status: de.Status, Message: de.Message}
	}
	return sshprobe.Result{Status: sshprobe.StatusError, Message: err.Error()}
}
