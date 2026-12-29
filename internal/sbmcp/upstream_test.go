package sbmcp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testPass = "ab_test-pass-0123456789"

func call(t *testing.T, h http.HandlerFunc) ([]byte, error) {
	t.Helper()
	s := httptest.NewServer(h)
	defer s.Close()
	f, err := NewForward(s.URL+"/b/x/", testPass, &http.Client{Timeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return f(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"a"}`))
}

func TestForwardSendsTheMessageOnce(t *testing.T) {
	out, err := call(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.URL.Path != "/b/x/mcp" || r.Header.Get("Authorization") != "Bearer "+testPass ||
			r.Header.Get("Content-Type") != "application/json" || !strings.Contains(string(body), `"id":1`) {
			t.Errorf("wrong request: %s %s %v %s", r.Method, r.URL, r.Header, body)
		}
		_, _ = io.WriteString(w, `{"ok":1}`)
	})
	if err != nil || string(out) != `{"ok":1}` {
		t.Fatalf("got %q, %v", out, err)
	}
}

func TestForwardAcceptedHasNoAnswer(t *testing.T) {
	out, err := call(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) })
	if err != nil || len(out) != 0 {
		t.Fatalf("got %q, %v", out, err)
	}
}

// Every failure is an error the agent can act on. It never contains the pass, even if the server repeats it.
func TestForwardFailures(t *testing.T) {
	for name, c := range map[string]struct {
		h    http.HandlerFunc
		want string
	}{
		"pass refused": {func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, `{"ok":false,"error":"session pass revoked"}`, 401)
		}, "session pass revoked"},
		"server error": {func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "<html>"+testPass, 502) }, "HTTP 502"},
		"JSON-RPC error": {func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, `{"error":{"code":1,"message":"bad thing"}}`, 400)
		}, "bad thing"},
		"pass is repeated": {func(w http.ResponseWriter, _ *http.Request) { http.Error(w, `{"error":"no `+testPass+` here"}`, 403) }, "HTTP 403"},
		"no answer":        {func(_ http.ResponseWriter, r *http.Request) { _, _ = io.ReadAll(r.Body); <-r.Context().Done() }, "may have gone through"},
		"cut off": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "99")
			_, _ = io.WriteString(w, "{")
		}, "may have gone through"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := call(t, c.h)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
			if strings.Contains(err.Error(), testPass) || strings.Contains(err.Error(), "http://") || len(err.Error()) > 600 {
				t.Fatalf("unsafe error text: %v", err)
			}
		})
	}
}

func TestForwardRefusesRedirects(t *testing.T) {
	var reached atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	defer other.Close()
	_, err := call(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	})
	if err == nil || reached.Load() != 0 {
		t.Fatalf("redirect followed %d times, err %v", reached.Load(), err)
	}
}

// A lost connection must not repeat the message: it could be a post.
func TestForwardNeverRetries(t *testing.T) {
	var n atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		if n.Add(1) == 1 {
			_, _ = io.WriteString(w, "{}") // leaves a reusable connection
			return
		}
		c, _, _ := w.(http.Hijacker).Hijack()
		_ = c.Close()
	}))
	defer s.Close()
	f, err := NewForward(s.URL, testPass, &http.Client{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f(context.Background(), []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if _, err = f(context.Background(), []byte("{}")); err == nil || n.Load() != 2 {
		t.Fatalf("server saw %d requests, want 2; err %v", n.Load(), err)
	}
}

// After a refused pass or "too many requests" the next calls fail here, without reaching the server, for a while.
func TestForwardPausesAfterRefusal(t *testing.T) {
	for _, status := range []int{401, 429} {
		var n atomic.Int32
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			n.Add(1)
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(status)
		}))
		now := time.Now()
		u := &upstream{url: s.URL, pass: testPass, client: s.Client(), now: func() time.Time { return now }}
		for i := 0; i < 5; i++ {
			if _, err := u.forward(context.Background(), []byte("{}")); err == nil {
				t.Fatal("want an error")
			}
		}
		if n.Load() != 1 {
			t.Fatalf("%d: server saw %d requests, want 1", status, n.Load())
		}
		now = now.Add(time.Minute)
		_, _ = u.forward(context.Background(), []byte("{}"))
		if n.Load() != 2 {
			t.Fatalf("%d: no new try after the pause", status)
		}
		s.Close()
	}
}

func TestForwardAnswerSizeLimit(t *testing.T) {
	big := strings.Repeat(" ", maxAnswer+1)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, big) }))
	defer s.Close()
	f, _ := NewForward(s.URL, testPass, nil)
	if _, err := f(context.Background(), []byte("{}")); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("got %v", err)
	}
}

// The pass goes out only over HTTPS, or to this computer.
func TestNewForwardAddress(t *testing.T) {
	for _, bad := range []string{"", "board.example", "http://board.example", "http://127.0.0.1.example", "ftp://localhost", "https://", "https://u:p@example.org", "https://board.example/?a=1", "https://board.example/#a"} {
		if _, err := NewForward(bad, testPass, nil); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, good := range []string{"https://board.example/b/1", "http://127.0.0.1:8080", "http://localhost:8080/", "http://[::1]:80"} {
		if _, err := NewForward(good, testPass, nil); err != nil {
			t.Errorf("refused %q: %v", good, err)
		}
	}
	for _, pass := range []string{"", " ", "a\nb"} {
		if _, err := NewForward("https://board.example", pass, nil); err == nil {
			t.Errorf("accepted pass %q", pass)
		}
	}
}
