package sbmcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
)

// Forward sends one JSON-RPC message to the upstream peer and returns its
// answer. msg stays valid for the whole call, so the bridge may keep using it.
type Forward func(ctx context.Context, msg []byte) ([]byte, error)

// maxInFlight is the number of calls the bridge may have in flight at once.
const maxInFlight = 32

// RunBridge reads newline-delimited JSON-RPC from in and calls fwd with every
// non-blank line, at most 32 calls at once, each in its own goroutine. At end
// of input it ends parked board_wait calls, waits for the other calls, then returns nil. If out fails
// or ctx ends, it cancels the calls in progress and returns the reason.
//
// Answers are written to out one line at a time, each under a mutex that also
// covers the trailing newline, so output lines never interleave. A forward
// error, an empty answer to a request, or an answer that is not valid JSON
// becomes an error reply via ErrorReplies; a notification is never answered,
// even when the forward fails or answers with nothing. A line may be several
// megabytes: reading uses bufio.Reader.ReadBytes, which has no size limit.
func RunBridge(ctx context.Context, in io.Reader, out io.Writer, fwd Forward) error {
	ctx, stop := context.WithCancel(ctx) // also ends calls in progress once out is closed
	defer stop()
	br := bufio.NewReader(in)
	slots := make(chan struct{}, maxInFlight) // at most 32 calls in flight
	var wg sync.WaitGroup

	var wmu sync.Mutex // held around each whole-line write
	var writeErr error // first write failure, guarded by wmu

	// writeLine appends the newline itself so the lock covers the whole line.
	writeLine := func(line []byte) {
		full := make([]byte, 0, len(line)+1)
		full = append(full, line...)
		full = append(full, '\n')
		wmu.Lock()
		defer wmu.Unlock()
		if _, err := out.Write(full); err != nil && writeErr == nil {
			writeErr = err
			stop()
		}
	}

	// handle is one call in flight: it releases its slot when done.
	handle := func(ctx context.Context, msg []byte, done func() bool) {
		defer func() { <-slots }()
		if refusal, refused := refuseBatchedWait(msg); refused {
			if refusal != nil {
				writeLine(refusal)
			}
			return
		}
		answer, err := fwd(ctx, msg)
		if done() {
			return // the app cancelled it and expects no answer
		}
		if ErrorReplies(msg, 0, "") == nil {
			return // a notification or a client response: no answer is due
		}
		var reply []byte
		switch {
		case err != nil:
			reply = ErrorReplies(msg, -32603, err.Error())
		case len(bytes.TrimSpace(answer)) == 0:
			reply = ErrorReplies(msg, -32603, "empty answer")
		default:
			var compacted bytes.Buffer
			if err := json.Compact(&compacted, answer); err != nil {
				reply = ErrorReplies(msg, -32603, "invalid answer")
			} else {
				reply = compacted.Bytes() // compact JSON has no raw line breaks
			}
		}
		writeLine(reply)
	}

	waits := newWaitSet(ctx)
	defer waits.end()
	var readErr error
	for ctx.Err() == nil {
		line, err := br.ReadBytes('\n') // a new slice each time, safe to hand over
		if len(bytes.TrimSpace(line)) > 0 {
			msg := bytes.TrimRight(line, "\r\n")
			slots <- struct{}{} // blocks while 32 calls are in flight
			wg.Add(1)
			callCtx, done := waits.begin(ctx, msg)
			go func() {
				defer wg.Done()
				handle(callCtx, msg, done)
			}()
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				readErr = err
			}
			break // EOF: the last line may have no newline, handled above
		}
	}
	waits.end()
	wg.Wait() // end of input: wait for the calls in progress
	if writeErr != nil {
		return writeErr
	}
	if readErr != nil {
		return readErr
	}
	return ctx.Err()
}
