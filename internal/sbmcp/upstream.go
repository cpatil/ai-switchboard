package sbmcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxAnswer    = 32 << 20         // largest answer read from the board
	refusedPause = 30 * time.Second // no new tries after a refused pass
	maxPause     = 10 * time.Minute // upper limit for the server's Retry-After
	unknown      = "It may have gone through: read the thread before you send it again."
)

// upstream sends messages to one board with one pass.
type upstream struct {
	url, pass string
	client    *http.Client
	now       func() time.Time

	mu     sync.Mutex
	until  time.Time // no requests before this time
	reason string
}

// NewForward returns a Forward for the board at base, such as https://host/b/<id>. The pass is sent only over
// HTTPS or to this computer, never to a redirect target, and never appears in an error. Nothing is sent twice.
func NewForward(base, pass string, client *http.Client) (Forward, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("the board address must look like https://host/b/<id>")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("the board address must not contain a password, a query or a fragment")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !isLoopback(u.Hostname())) {
		return nil, errors.New("the board address must use https")
	}
	pass = strings.TrimSpace(pass)
	if pass == "" || strings.ContainsFunc(pass, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return nil, errors.New("the session pass is missing or contains invalid characters")
	}
	if client == nil {
		client = &http.Client{Timeout: time.Minute}
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	up := &upstream{url: strings.TrimRight(u.String(), "/") + "/mcp", pass: pass, client: &c, now: time.Now}
	return up.forward, nil
}

func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
}

func (u *upstream) forward(ctx context.Context, msg []byte) ([]byte, error) {
	if err := u.paused(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.url, bytes.NewReader(msg))
	if err != nil {
		return nil, errors.New("the request could not be created")
	}
	req.GetBody = nil // the transport must never send the message a second time
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+u.pass)
	resp, err := u.client.Do(req)
	if err != nil {
		var op *net.OpError
		if errors.As(err, &op) && op.Op == "dial" {
			return nil, errors.New("the board could not be reached. Nothing was sent.")
		}
		return nil, errors.New("the board did not answer. " + unknown)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	switch {
	case resp.StatusCode == http.StatusOK && err != nil:
		return nil, errors.New("the board's answer was cut off. " + unknown)
	case resp.StatusCode == http.StatusOK && len(body) > maxAnswer:
		return nil, errors.New("the board's answer is too large. " + unknown)
	case resp.StatusCode == http.StatusOK:
		return body, nil
	case resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent:
		return nil, nil
	}
	return nil, u.refused(resp, body)
}

// refused turns an error status into text for the agent, and starts a pause after 401 and 429: a looping agent
// would otherwise get every agent at this network address locked out.
func (u *upstream) refused(resp *http.Response, body []byte) error {
	text := fmt.Sprintf("HTTP %d", resp.StatusCode)
	if why := u.serverText(body); why != "" {
		text += ": " + why
	}
	var pause time.Duration
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		pause = refusedPause
		text += ". Stop and ask the board owner."
	case resp.StatusCode == http.StatusTooManyRequests:
		secs, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		pause = min(max(time.Duration(min(secs, 3600))*time.Second, time.Second), maxPause)
	case resp.StatusCode >= 500:
		text += ". " + unknown
	}
	if pause > 0 {
		u.mu.Lock()
		if until := u.now().Add(pause); until.After(u.until) {
			u.until, u.reason = until, text
		}
		u.mu.Unlock()
	}
	return &statusError{resp.StatusCode, text}
}

// statusError is a definite refusal by the board, as opposed to a request whose outcome is unknown.
type statusError struct {
	code int
	text string
}

func (e *statusError) Error() string { return e.text }

func (u *upstream) paused() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	left := u.until.Sub(u.now())
	if left <= 0 {
		return nil
	}
	return fmt.Errorf("not sent, waiting %d more seconds after: %s", int(left.Seconds())+1, u.reason)
}

// serverText finds the board's own explanation, {"error":"..."} or {"error":{"message":"..."}}, without the pass.
func (u *upstream) serverText(body []byte) string {
	var v struct{ Error json.RawMessage }
	var text string
	if json.Unmarshal(body, &v) != nil {
		return ""
	}
	if json.Unmarshal(v.Error, &text) != nil {
		var e struct{ Message string }
		_ = json.Unmarshal(v.Error, &e)
		text = e.Message
	}
	text = strings.ReplaceAll(text, u.pass, "<pass>")
	if r := []rune(text); len(r) > 300 {
		text = string(r[:300]) + "..."
	}
	return strings.TrimRight(text, ". \n")
}
