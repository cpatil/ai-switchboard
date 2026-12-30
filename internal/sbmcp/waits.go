package sbmcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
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

type waitCall struct {
	ID     json.RawMessage
	Method string
	Params struct {
		Name      string
		RequestID json.RawMessage `json:"requestId"`
	}
}

func (c waitCall) waits() bool { return c.Method == "tools/call" && c.Params.Name == "board_wait" }

// waitCalls reads one message, or each message of a batch. What it cannot read is left out.
func waitCalls(msg []byte) (calls []waitCall, batch bool) {
	parts := []json.RawMessage{msg}
	if batch = bytes.HasPrefix(bytes.TrimSpace(msg), []byte("[")); batch {
		parts = nil
		_ = json.Unmarshal(msg, &parts)
	}
	for _, p := range parts {
		var c waitCall
		if json.Unmarshal(p, &c) == nil {
			calls = append(calls, c)
		}
	}
	return calls, batch
}

// refuseBatchedWait answers a batch that holds a board_wait, before any of it is sent. A batch gets one answer, and
// the bridge sends it as one request, so its wait could not be ended without cutting off the other calls.
func refuseBatchedWait(msg []byte) (answer []byte, refused bool) {
	if !bytes.Contains(msg, []byte("board_wait")) {
		return nil, false
	}
	calls, batch := waitCalls(msg)
	if !batch || !slices.ContainsFunc(calls, waitCall.waits) {
		return nil, false
	}
	return ErrorReplies(msg, -32600, "Nothing was sent: send board_wait by itself, not in a batch"), true
}

// begin takes each message in the order it was read, so a cancellation always finds its call. It returns the
// context for the call and a function to call afterwards, which reports whether the app cancelled it.
func (w *waitSet) begin(ctx context.Context, msg []byte) (context.Context, func() bool) {
	plain := func() bool { return false }
	if !bytes.Contains(msg, []byte("board_wait")) && !bytes.Contains(msg, []byte("notifications/cancelled")) {
		return ctx, plain
	}
	if _, refused := refuseBatchedWait(msg); refused {
		return ctx, plain // the caller answers it, and none of it takes effect
	}
	calls, batch := waitCalls(msg)
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, c := range calls {
		if cancel := w.open[string(c.Params.RequestID)]; cancel != nil && c.Method == "notifications/cancelled" {
			cancel(errCancelledByApp)
		}
	}
	if batch || len(calls) != 1 || !calls[0].waits() {
		return ctx, plain
	}
	c := calls[0]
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
