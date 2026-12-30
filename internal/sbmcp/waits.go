package sbmcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
)

// waitSet ends parked board_wait calls when the app cancels them or closes the connection. The board shows an agent
// as present while it waits, so a wait must not outlive its chat. Other calls are left to finish: ending a post
// halfway would leave its outcome unknown.
type waitSet struct {
	ctx  context.Context
	end  context.CancelFunc // the app is gone
	mu   sync.Mutex
	open map[string]context.CancelCauseFunc // by request ID as sent
}

var errCancelledByApp = errors.New("cancelled by the app")

func newWaitSet(ctx context.Context) *waitSet {
	w := &waitSet{open: map[string]context.CancelCauseFunc{}}
	w.ctx, w.end = context.WithCancel(ctx)
	return w
}

// begin takes each message in the order it was read, so a cancellation always finds its call. It returns the
// context for the call and a function to call afterwards, which reports whether the app cancelled it.
func (w *waitSet) begin(ctx context.Context, msg []byte) (context.Context, func() bool) {
	plain := func() bool { return false }
	if !bytes.Contains(msg, []byte("board_wait")) && !bytes.Contains(msg, []byte("notifications/cancelled")) {
		return ctx, plain
	}
	var c struct {
		ID     json.RawMessage
		Method string
		Params struct {
			Name      string
			RequestID json.RawMessage `json:"requestId"`
		}
	}
	if json.Unmarshal(msg, &c) != nil {
		return ctx, plain
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if c.Method == "notifications/cancelled" {
		if cancel := w.open[string(c.Params.RequestID)]; cancel != nil {
			cancel(errCancelledByApp)
		}
		return ctx, plain
	}
	if c.Method != "tools/call" || c.Params.Name != "board_wait" {
		return ctx, plain
	}
	id := string(c.ID)
	own, cancel := context.WithCancelCause(w.ctx)
	w.open[id] = cancel
	callerGone := context.AfterFunc(ctx, func() { cancel(context.Cause(ctx)) })
	return own, func() bool {
		callerGone()
		w.mu.Lock()
		delete(w.open, id)
		w.mu.Unlock()
		cancelled := errors.Is(context.Cause(own), errCancelledByApp)
		cancel(nil)
		return cancelled
	}
}
