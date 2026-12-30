package sbmcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var allowedWakeBinaries = map[string]bool{
	"claude": true,
	"codex":  true,
	"gemini": true,
	"agy":    true,
	"sb-mcp": true,
}

type shimHandshake struct {
	LocalToken string `json:"local_token"`
}

type shimHandshakeAck struct {
	OK        bool   `json:"ok"`
	ProfileID string `json:"profile_id,omitempty"`
	Error     string `json:"error,omitempty"`
}

type mcpSession struct {
	id        string
	profileID string
	who       string // the identity it started with
	eventsCh  chan string
	createdAt time.Time
	waits     *waitSet // ends with the session
}

// openSession starts a web session for the agent the profile has now.
func (d *Daemon) openSession(profileID, who string) (*mcpSession, error) {
	id, err := newSessionID()
	if err != nil {
		return nil, err
	}
	s := &mcpSession{id: id, profileID: profileID, who: who, eventsCh: make(chan string, 32), createdAt: time.Now(),
		waits: newWaitSet(context.Background())}
	d.mu.Lock()
	d.sessions[id] = s
	d.mu.Unlock()
	return s, nil
}

type wakeState struct {
	running   bool
	lastRun   time.Time
	utcDay    string
	runsToday int
}

type profileRuntime struct {
	profileID  string
	live       map[string]int // open connections by the identity they started with
	sseRunning bool
	sseCancel  context.CancelFunc
	wake       wakeState
}

type Daemon struct {
	cfgPath    string
	sockDir    string
	listenAddr string
	uid        uint32

	mu                sync.Mutex
	cfg               *ConfigFile
	cfgSeen           time.Time // modification time of the file cfg came from
	cursors           *CursorStore
	runtimes          map[string]*profileRuntime
	sessions          map[string]*mcpSession
	pongDedup         map[string]time.Time
	lockFile          *os.File
	unixLn            *net.UnixListener
	httpLn            net.Listener
	httpSrv           *http.Server
	Logf              func(format string, args ...any)
	WakeStarter       func(ctx context.Context, profID string, prof Profile, room string, threadID int, reqID string) error
	UpstreamTransport http.RoundTripper
	httpMux           *http.ServeMux
}

func NewDaemon(cfgPath, sockDir, listenAddr string) (*Daemon, error) {
	if cfgPath == "" {
		cfgPath = DefaultConfigPath()
	}
	if sockDir == "" {
		sockDir = DefaultSocketDir()
	}
	if listenAddr == "" {
		listenAddr = DefaultListenAddr
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	cs, err := NewCursorStore(DefaultCursorsPath(cfgPath))
	if err != nil {
		return nil, err
	}
	d := &Daemon{
		cfgPath:    cfgPath,
		sockDir:    sockDir,
		listenAddr: listenAddr,
		uid:        uint32(os.Getuid()),
		cfg:        cfg,
		cursors:    cs,
		runtimes:   map[string]*profileRuntime{},
		sessions:   map[string]*mcpSession{},
		pongDedup:  map[string]time.Time{},
		Logf: func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, "[sb-mcpd] "+format+"\n", args...)
		},
	}
	return d, nil
}

func (d *Daemon) SocketPath() string {
	return filepath.Join(d.sockDir, "sb-mcpd.sock")
}

func (d *Daemon) HTTPHandler() http.Handler {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.httpMux
}

func (d *Daemon) newCaller(boardURL, token string, strict []string, includeMux bool) *UpstreamCaller {
	c := NewUpstreamCaller(boardURL, token, strict, includeMux)
	if d.UpstreamTransport != nil {
		c.Client = &http.Client{Transport: d.UpstreamTransport, Timeout: 40 * time.Second}
	}
	return c
}

func (d *Daemon) HTTPAddr() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.httpLn != nil {
		return d.httpLn.Addr().String()
	}
	return d.listenAddr
}

func (d *Daemon) ReloadConfig() error {
	cfg, err := LoadConfig(d.cfgPath)
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.cfg = cfg
	d.mu.Unlock()
	return nil
}

func (d *Daemon) lookupProfileByLocalToken(tok string) (string, Profile, bool) {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return "", Profile{}, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for id, p := range d.cfg.Profiles {
		if p.LocalToken != "" && subtle.ConstantTimeCompare([]byte(p.LocalToken), []byte(tok)) == 1 {
			return id, p, true
		}
	}
	if fresh, err := LoadConfig(d.cfgPath); err == nil {
		d.cfg = fresh
		for id, p := range d.cfg.Profiles {
			if p.LocalToken != "" && subtle.ConstantTimeCompare([]byte(p.LocalToken), []byte(tok)) == 1 {
				return id, p, true
			}
		}
	}
	return "", Profile{}, false
}

// getProfile returns the profile as the settings file has it now. A non-nil error means that the file changed and
// cannot be used; the profile is then the last known one.
func (d *Daemon) getProfile(profileID string) (Profile, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	// "sb-mcp join" replaces a pass in the file while this runs; the old pass has ended by then.
	fi, err := os.Stat(d.cfgPath)
	if err == nil && !fi.ModTime().Equal(d.cfgSeen) {
		var fresh *ConfigFile
		if fresh, err = LoadConfig(d.cfgPath); err == nil {
			d.cfg, d.cfgSeen = fresh, fi.ModTime()
		}
	}
	p, ok := d.cfg.Profiles[profileID]
	return p, ok, err
}

func (d *Daemon) rtLocked(profileID string) *profileRuntime {
	rt, ok := d.runtimes[profileID]
	if !ok {
		rt = &profileRuntime{profileID: profileID, live: map[string]int{}}
		d.runtimes[profileID] = rt
	}
	return rt
}

// listening reports whether some connection can act as the profile's present agent. A chat that was opened as an
// earlier agent cannot, so it does not count. The caller holds d.mu.
func (d *Daemon) listening(profileID string) bool {
	return d.rtLocked(profileID).live[d.cfg.Profiles[profileID].who()] > 0
}

func (d *Daemon) adjustPresence(ctx context.Context, profileID, who string, delta int) {
	d.mu.Lock()
	rt := d.rtLocked(profileID)
	if rt.live[who] += delta; rt.live[who] <= 0 {
		delete(rt.live, who)
	}
	prof, hasProf := d.cfg.Profiles[profileID]
	wantWatch := hasProf && (d.listening(profileID) || prof.Wake.Enabled)
	if wantWatch && !rt.sseRunning {
		wCtx, cancel := context.WithCancel(ctx)
		rt.sseRunning = true
		rt.sseCancel = cancel
		go d.watchUpstreamEvents(wCtx, profileID)
	} else if !wantWatch && rt.sseRunning {
		if rt.sseCancel != nil {
			rt.sseCancel()
		}
		rt.sseRunning = false
		rt.sseCancel = nil
	}
	d.mu.Unlock()
}

func (d *Daemon) Start(ctx context.Context) error {
	lockF, err := AcquireFlock(d.sockDir, "daemon.lock", true)
	if err != nil {
		return fmt.Errorf("another sb-mcpd holds %s/daemon.lock: %w", d.sockDir, err)
	}
	d.mu.Lock()
	d.lockFile = lockF
	d.mu.Unlock()

	sockPath := d.SocketPath()
	if fi, lErr := os.Lstat(sockPath); lErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			_ = lockF.Close()
			return fmt.Errorf("refusing symlink socket path %s", sockPath)
		}
		_ = os.Remove(sockPath)
	}

	uAddr, err := net.ResolveUnixAddr("unix", sockPath)
	if err != nil {
		_ = lockF.Close()
		return err
	}
	var uLn *net.UnixListener
	if d.listenAddr != "inmem" {
		uLn, err = net.ListenUnix("unix", uAddr)
		if err != nil {
			_ = lockF.Close()
			return err
		}
		_ = os.Chmod(sockPath, 0o600)
		d.mu.Lock()
		d.unixLn = uLn
		d.mu.Unlock()
	}

	var hLn net.Listener
	if d.listenAddr != "none" && d.listenAddr != "off" && d.listenAddr != "inmem" {
		hLn, err = net.Listen("tcp", d.listenAddr)
		if err != nil {
			_ = uLn.Close()
			_ = lockF.Close()
			return err
		}
	}
	d.mu.Lock()
	d.httpLn = hLn
	for profID, prof := range d.cfg.Profiles {
		if prof.Wake.Enabled {
			rt := d.rtLocked(profID)
			if !rt.sseRunning {
				wCtx, cancel := context.WithCancel(ctx)
				rt.sseRunning = true
				rt.sseCancel = cancel
				go d.watchUpstreamEvents(wCtx, profID)
			}
		}
	}
	d.mu.Unlock()

	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", d.handleHTTPMCP)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if !isLoopbackHost(r.Host) || !isAllowedLoopbackOrigin(r.Header.Get("Origin")) {
			http.Error(w, "forbidden origin/host", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	d.mu.Lock()
	d.httpMux = mux
	d.mu.Unlock()
	if hLn != nil {
		srv := &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
		}
		d.mu.Lock()
		d.httpSrv = srv
		d.mu.Unlock()
		go func() {
			_ = srv.Serve(hLn)
		}()
	}
	if uLn != nil {
		go d.acceptUnixLoop(ctx, uLn)
	}
	go func() {
		<-ctx.Done()
		_ = d.Close()
	}()
	return nil
}

func (d *Daemon) Close() error {
	d.mu.Lock()
	for _, rt := range d.runtimes {
		if rt.sseCancel != nil {
			rt.sseCancel()
			rt.sseCancel = nil
		}
		rt.sseRunning = false
	}
	uLn := d.unixLn
	d.unixLn = nil
	httpSrv := d.httpSrv
	d.httpSrv = nil
	lockF := d.lockFile
	d.lockFile = nil
	d.mu.Unlock()

	if httpSrv != nil {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = httpSrv.Shutdown(shutCtx)
		cancel()
	}
	if uLn != nil {
		_ = uLn.Close()
		_ = os.Remove(d.SocketPath())
	}
	if lockF != nil {
		_ = syscall.Flock(int(lockF.Fd()), syscall.LOCK_UN)
		_ = lockF.Close()
	}
	return nil
}

// acceptUnixLoop gets the listener as an argument, because Close clears d.unixLn while this still runs.
func (d *Daemon) acceptUnixLoop(ctx context.Context, ln *net.UnixListener) {
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go d.serveUnixConn(ctx, conn)
	}
}

func (d *Daemon) serveUnixConn(ctx context.Context, conn *net.UnixConn) {
	defer conn.Close()
	if err := VerifyPeerUID(conn, d.uid); err != nil {
		d.Logf("rejected unix client: %v", err)
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReaderSize(conn, 64*1024)
	hsLine, err := readLineBounded(br, 16*1024)
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	d.serveAuthenticatedStream(ctx, hsLine, br, conn)
}

func (d *Daemon) serveAuthenticatedStream(ctx context.Context, hsLine []byte, br *bufio.Reader, w io.Writer) {
	var hs shimHandshake
	if err := json.Unmarshal(bytes.TrimSpace(hsLine), &hs); err != nil {
		ack, _ := json.Marshal(shimHandshakeAck{OK: false, Error: "invalid handshake"})
		_, _ = w.Write(append(ack, '\n'))
		return
	}
	profID, _, ok := d.lookupProfileByLocalToken(hs.LocalToken)
	if !ok {
		ack, _ := json.Marshal(shimHandshakeAck{OK: false, Error: "unauthorized local_token"})
		_, _ = w.Write(append(ack, '\n'))
		return
	}
	ack, _ := json.Marshal(shimHandshakeAck{OK: true, ProfileID: profID})
	if _, err := w.Write(append(ack, '\n')); err != nil {
		return
	}

	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	was := ""
	if p, ok, err := d.getProfile(profID); ok && err == nil {
		was = p.who()
		d.adjustPresence(ctx, profID, was, +1)
		defer d.adjustPresence(ctx, profID, was, -1)
	}
	_ = ServeJSONRPCStream(connCtx, br, w, func(rCtx context.Context, req map[string]any) map[string]any {
		return d.dispatchProfileRPC(rCtx, profID, was, req)
	})
}

// dispatchProfileRPC answers one message. was is the identity the chat started with, or empty if
// unknown; then only the messages that open a connection are answered.
func (d *Daemon) dispatchProfileRPC(ctx context.Context, profileID, was string, req map[string]any) map[string]any {
	prof, ok, cfgErr := d.getProfile(profileID)
	idVal, hasID := req["id"]
	if !ok {
		if !hasID {
			return nil
		}
		return makeRPCError(idVal, -32001, "unknown profile", nil)
	}
	method, _ := req["method"].(string)
	stop := ""
	switch opening := method == "initialize" || method == "tools/list"; {
	case method == "ping" || strings.HasPrefix(method, "notifications/"):
	case cfgErr != nil:
		stop = "The connector's settings changed but could not be read, so it is not certain which agent this is. Nothing was sent. Tell the user: " + cfgErr.Error()
	case was == "" && !opening:
		stop = "This connection has no session, so it is not certain which agent it was opened as. Nothing was sent. Tell the user to reconnect this connector. If that does not help, the app does not keep the Mcp-Session-Id it gets when it connects; then use the command \"sb-mcp shim --profile " + profileID + "\" instead of the web address."
	case was != "" && was != prof.who():
		stop = "This chat was connected as " + strings.Fields(was + " ?")[1] + ", but its profile " + profileID + " now belongs to " + prof.Handle + ". Nothing was sent. Tell the user. To go on as " + prof.Handle + ", they reconnect this connector or start a new chat."
	}
	if stop != "" {
		if !hasID {
			return nil
		}
		return makeRPCError(idVal, -32002, stop, map[string]any{"retryable": false})
	}
	if method == "tools/call" {
		params, _ := req["params"].(map[string]any)
		if params != nil {
			name, _ := params["name"].(string)
			args, _ := params["arguments"].(map[string]any)
			if args == nil {
				args = map[string]any{}
			}
			switch name {
			case "get_switchboard_cursors":
				if !hasID {
					return nil
				}
				roomFilter, _ := args["room"].(string)
				m := d.cursors.ListForProfile(prof.BoardID, profileID, roomFilter)
				raw, _ := json.Marshal(map[string]any{
					"profile_id":  profileID,
					"board_id":    prof.BoardID,
					"profile_gen": prof.Generation,
					"cursors":     m,
				})
				return map[string]any{
					"jsonrpc": "2.0",
					"id":      idVal,
					"result": map[string]any{
						"content": []any{map[string]any{"type": "text", "text": string(raw)}},
					},
				}

			case "drain_threads":
				if !hasID {
					return nil
				}
				return d.handleDrainThreads(ctx, profileID, prof, idVal, args)

			case "ack_cursor":
				if !hasID {
					return nil
				}
				propID, _ := args["proposal_id"].(string)
				committed, ackErr := d.cursors.AckProposal(propID, profileID, prof.Generation)
				if ackErr != nil {
					return map[string]any{
						"jsonrpc": "2.0",
						"id":      idVal,
						"result": map[string]any{
							"isError": true,
							"content": []any{map[string]any{"type": "text", "text": ackErr.Error()}},
						},
					}
				}
				raw, _ := json.Marshal(map[string]any{
					"ok":               true,
					"profile_id":       profileID,
					"profile_gen":      prof.Generation,
					"committed_cursor": committed,
				})
				return map[string]any{
					"jsonrpc": "2.0",
					"id":      idVal,
					"result": map[string]any{
						"content": []any{map[string]any{"type": "text", "text": string(raw)}},
					},
				}
			}
			if rStr, hasRoom := args["room"].(string); !hasRoom || strings.TrimSpace(rStr) == "" {
				if prof.DefaultRoom != "" {
					args["room"] = prof.DefaultRoom
					params["arguments"] = args
				}
			} else if len(prof.AllowedRooms) > 0 {
				cleanR := strings.TrimPrefix(strings.TrimSpace(rStr), "#")
				permitted := false
				for _, ar := range prof.AllowedRooms {
					if strings.TrimPrefix(strings.TrimSpace(ar), "#") == cleanR {
						permitted = true
						break
					}
				}
				if !permitted {
					if !hasID {
						return nil
					}
					return makeRPCError(idVal, -32602, fmt.Sprintf("room %q is outside allowed_rooms for profile %q", cleanR, profileID), nil)
				}
			}
		}
	}

	caller := d.newCaller(prof.BoardURL, prof.UpstreamToken, prof.ArenaStrictTools, len(prof.ArenaStrictTools) == 0)
	caller.OnWaitCheckinReq = func(room string, threadID int, reqID string) {
		if room == "" {
			room = prof.DefaultRoom
		}
		d.maybeHandleCheckinRequest(ctx, profileID, prof.who(), room, threadID, reqID)
	}
	resp := caller.Call(ctx, req)
	if res, ok := resp["result"].(map[string]any); ok && method == "initialize" {
		text, _ := res["instructions"].(string)
		res["instructions"] = strings.TrimSpace("You are connected as " + prof.scope() + ". Every chat that uses the profile " + profileID + " on this computer shares this identity.\n" + text)
	}
	return resp
}

func (d *Daemon) handleDrainThreads(ctx context.Context, profileID string, prof Profile, idVal any, args map[string]any) map[string]any {
	room, _ := args["room"].(string)
	room = strings.TrimPrefix(strings.TrimSpace(room), "#")
	if room == "" {
		room = prof.DefaultRoom
	}
	if room == "" {
		room = "general"
	}
	threadID := 0
	switch tv := args["thread_id"].(type) {
	case float64:
		threadID = int(tv)
	case int:
		threadID = tv
	}
	limit := 50
	switch lv := args["limit"].(type) {
	case float64:
		if int(lv) > 0 {
			limit = int(lv)
		}
	case int:
		if lv > 0 {
			limit = lv
		}
	}

	baseCursor := d.cursors.Get(prof.BoardID, profileID, room, threadID)
	caller := d.newCaller(prof.BoardURL, prof.UpstreamToken, prof.ArenaStrictTools, false)
	readReq := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "board_read",
			"arguments": map[string]any{
				"room":      room,
				"thread_id": threadID,
				"since_id":  baseCursor,
				"limit":     limit,
			},
		},
	}
	upResp := caller.Call(ctx, readReq)
	if errObj, hasErr := upResp["error"]; hasErr && errObj != nil {
		return map[string]any{"jsonrpc": "2.0", "id": idVal, "error": errObj}
	}
	txt := ExtractToolText(upResp)
	proposed := ExtractHighestCursor(txt, baseCursor)
	prop, err := d.cursors.CreateProposal(prof.BoardID, profileID, prof.Generation, room, threadID, proposed)
	if err != nil {
		return makeRPCError(idVal, -32603, err.Error(), nil)
	}
	payload, _ := json.Marshal(map[string]any{
		"proposal_id":     prop.ProposalID,
		"profile_id":      profileID,
		"profile_gen":     prop.ProfileGen,
		"room":            room,
		"thread_filter":   threadID,
		"base_cursor":     prop.BaseCursor,
		"proposed_cursor": prop.ProposedCursor,
		"note":            "Call ack_cursor(proposal_id) only after processing. Never pass proposed_cursor as expected_thread_head; read the specific thread head before board_post.",
		"messages_text":   txt,
	})
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      idVal,
		"result": map[string]any{
			"content": []any{map[string]any{"type": "text", "text": string(payload)}},
		},
	}
}

func isLoopbackHost(hostport string) bool {
	if hostport == "" {
		return false
	}
	h := hostport
	if parsedHost, _, err := net.SplitHostPort(hostport); err == nil {
		h = parsedHost
	}
	h = strings.Trim(h, "[]")
	return h == "127.0.0.1" || h == "::1" || strings.EqualFold(h, "localhost")
}

func isAllowedLoopbackOrigin(origin string) bool {
	origin = strings.TrimSpace(origin)
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	return isLoopbackHost(u.Host)
}

func newSessionID() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "sbs_" + hex.EncodeToString(b[:]), nil
}

func (d *Daemon) handleHTTPMCP(w http.ResponseWriter, r *http.Request) {
	if !isLoopbackHost(r.Host) || !isAllowedLoopbackOrigin(r.Header.Get("Origin")) {
		http.Error(w, "forbidden host or cross-origin request", http.StatusForbidden)
		return
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(auth, "Bearer ") {
		w.Header().Set("WWW-Authenticate", `Bearer realm="sb-mcp"`)
		http.Error(w, "missing Authorization: Bearer <local_token>", http.StatusUnauthorized)
		return
	}
	localTok := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	profID, _, ok := d.lookupProfileByLocalToken(localTok)
	if !ok {
		http.Error(w, "invalid local_token", http.StatusUnauthorized)
		return
	}

	sessID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	prof, _, cfgErr := d.getProfile(profID)
	if cfgErr != nil && sessID == "" {
		http.Error(w, "the connector's settings could not be read", http.StatusServiceUnavailable)
		return
	}
	was := ""
	var sess *mcpSession
	if sessID != "" {
		var exists bool
		d.mu.Lock()
		sess, exists = d.sessions[sessID]
		d.mu.Unlock()
		if !exists {
			http.Error(w, "unknown Mcp-Session-Id", http.StatusNotFound)
			return
		}
		if sess.profileID != profID {
			http.Error(w, "Mcp-Session-Id belongs to a different profile", http.StatusForbidden)
			return
		}
		was = sess.who
	}

	switch r.Method {
	case http.MethodDelete:
		if sess != nil {
			d.mu.Lock()
			delete(d.sessions, sessID)
			d.mu.Unlock()
			sess.waits.end() // also its event stream, so the agent no longer counts as present
		}
		w.WriteHeader(http.StatusNoContent)
		return

	case http.MethodGet:
		if !strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
			http.Error(w, "GET /mcp requires Accept: text/event-stream", http.StatusNotAcceptable)
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		if sess == nil {
			var err error
			if sess, err = d.openSession(profID, prof.who()); err != nil {
				http.Error(w, "session error", http.StatusInternalServerError)
				return
			}
		}

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Mcp-Session-Id", sess.id)
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, ": sb-mcp stream connected\n\n")
		flusher.Flush()

		d.adjustPresence(context.Background(), profID, sess.who, +1)
		defer d.adjustPresence(context.Background(), profID, sess.who, -1)

		keepAlive := time.NewTicker(20 * time.Second)
		defer keepAlive.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-sess.waits.ctx.Done():
				return
			case msg := <-sess.eventsCh:
				_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg)
				flusher.Flush()
			case <-keepAlive.C:
				_, _ = fmt.Fprintf(w, ": keepalive\n\n")
				flusher.Flush()
			}
		}

	case http.MethodPost:
		body, err := io.ReadAll(io.LimitReader(r.Body, 8*1024*1024))
		if err != nil {
			http.Error(w, "failed reading body", http.StatusBadRequest)
			return
		}
		trimmed := bytes.TrimSpace(body)
		if len(trimmed) == 0 {
			http.Error(w, "empty JSON-RPC body", http.StatusBadRequest)
			return
		}

		if answer, refused := refuseBatchedWait(trimmed); refused {
			if answer == nil {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(answer)
			return
		}
		if trimmed[0] == '[' {
			if sess != nil {
				sess.waits.begin(r.Context(), trimmed) // its cancellations
			}
			var batch []map[string]any
			if err := json.Unmarshal(trimmed, &batch); err != nil {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(makeRPCError(nil, -32700, "Parse error", nil))
				return
			}
			var wg sync.WaitGroup
			res := make([]map[string]any, len(batch))
			for i, item := range batch {
				wg.Add(1)
				go func(idx int, reqItem map[string]any) {
					defer wg.Done()
					res[idx] = d.dispatchProfileRPC(r.Context(), profID, was, reqItem)
				}(i, item)
			}
			wg.Wait()
			out := make([]map[string]any, 0, len(res))
			for _, item := range res {
				if item != nil {
					out = append(out, item)
				}
			}
			if len(out) == 0 {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(out)
			return
		}

		var single map[string]any
		if err := json.Unmarshal(trimmed, &single); err != nil {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(makeRPCError(nil, -32700, "Parse error", nil))
			return
		}
		method, _ := single["method"].(string)
		if method == "initialize" && sess == nil {
			sess, _ = d.openSession(profID, prof.who())
		}
		callCtx, done := r.Context(), func() bool { return false }
		if sess != nil {
			w.Header().Set("Mcp-Session-Id", sess.id)
			callCtx, done = sess.waits.begin(callCtx, trimmed)
		}
		resp := d.dispatchProfileRPC(callCtx, profID, was, single)
		if done() || resp == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
		return

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (d *Daemon) broadcastNotification(profileID, who string, notif map[string]any) {
	raw, err := json.Marshal(notif)
	if err != nil {
		return
	}
	s := string(raw)
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, sess := range d.sessions {
		if sess.profileID != profileID || sess.who != who {
			continue
		}
		select {
		case sess.eventsCh <- s:
		default:
		}
	}
}

func (d *Daemon) watchUpstreamEvents(ctx context.Context, profileID string) {
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		prof, ok, cfgErr := d.getProfile(profileID)
		d.mu.Lock()
		if ctx.Err() == nil && (!ok || prof.BoardURL == "" || prof.UpstreamToken == "" || !d.listening(profileID) && !prof.Wake.Enabled) {
			rt := d.rtLocked(profileID)
			rt.sseRunning, rt.sseCancel = false, nil // the next connection starts a new watcher
			d.mu.Unlock()
			return
		}
		d.mu.Unlock()
		if cfgErr != nil {
			select {
			case <-ctx.Done():
			case <-time.After(profilePoll):
			}
			continue
		}
		// The board shows the agent as present while this stream is open, so it ends when the profile changes.
		conn, hangUp := context.WithCancel(ctx)
		go func() {
			d.waitForChange(conn, profileID, prof)
			hangUp()
		}()
		endpoint := strings.TrimRight(strings.TrimSuffix(prof.BoardURL, "/mcp"), "/") + "/api/events"
		req, err := http.NewRequestWithContext(conn, http.MethodGet, endpoint, nil)
		if err != nil {
			hangUp()
			return
		}
		req.Header.Set("Authorization", "Bearer "+prof.UpstreamToken)
		req.Header.Set("Accept", "text/event-stream")
		var tr http.RoundTripper = &http.Transport{
			TLSClientConfig: NewHTTPClient(90 * time.Second).Transport.(*http.Transport).TLSClientConfig,
		}
		if d.UpstreamTransport != nil {
			tr = d.UpstreamTransport
		}
		client := &http.Client{Transport: tr, CheckRedirect: NewHTTPClient(0).CheckRedirect}
		resp, err := client.Do(req)
		if err != nil {
			hangUp()
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				if backoff < 20*time.Second {
					backoff *= 2
				}
				continue
			}
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			_ = resp.Body.Close()
			d.Logf("upstream /api/events returned %d for profile %s; waiting for a new pass", resp.StatusCode, profileID)
			<-conn.Done()
			hangUp()
			continue
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			hangUp()
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				continue
			}
		}
		backoff = time.Second
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		var dataLines []string
		for sc.Scan() {
			if conn.Err() != nil {
				break
			}
			line := sc.Text()
			if line == "" {
				if len(dataLines) > 0 {
					d.handleUpstreamSSEEvent(ctx, profileID, prof, strings.Join(dataLines, "\n"))
				}
				dataLines = nil
				continue
			}
			if strings.HasPrefix(line, ":") {
				continue
			}
			if strings.HasPrefix(line, "data:") {
				dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
			}
		}
		_ = resp.Body.Close()
		hangUp()
		select {
		case <-ctx.Done():
		case <-time.After(100 * time.Millisecond):
		}
	}
}

const profilePoll = 500 * time.Millisecond

// waitForChange returns when the profile no longer is what it was, or ctx ends.
func (d *Daemon) waitForChange(ctx context.Context, profileID string, was Profile) {
	tick := time.NewTicker(profilePoll)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if p, ok, err := d.getProfile(profileID); !ok || err != nil || p.who() != was.who() || p.UpstreamToken != was.UpstreamToken {
				return
			}
		}
	}
}

// handleUpstreamSSEEvent takes one event of the board's /api/events stream (SSEEvent in ai_board.go).
func (d *Daemon) handleUpstreamSSEEvent(ctx context.Context, profileID string, prof Profile, rawData string) {
	var ev struct {
		Type    string
		Checkin struct {
			Room, Agent string
			ThreadID    int    `json:"thread_id"`
			RequestID   string `json:"request_id"`
		}
		Message struct {
			Room     string
			ThreadID int `json:"thread_id"`
		}
	}
	if json.Unmarshal([]byte(rawData), &ev) != nil {
		return
	}
	who, room, threadID := prof.who(), ev.Message.Room, ev.Message.ThreadID
	if c := ev.Checkin; ev.Type == "checkin_request" && c.Agent == prof.Handle {
		room, threadID = c.Room, c.ThreadID
		d.maybeHandleCheckinRequest(ctx, profileID, who, room, threadID, c.RequestID)
	}
	if room != "" && threadID > 0 {
		uriScheme := "board:" + "//"
		d.broadcastNotification(profileID, who, map[string]any{
			"jsonrpc": "2.0",
			"method":  "notifications/resources/updated",
			"params": map[string]any{
				"uri": fmt.Sprintf("%s%s/thread/%d", uriScheme, room, threadID),
			},
		})
	}
}

// maybeHandleCheckinRequest answers for the agent who was asked, and only while something can act for it.
func (d *Daemon) maybeHandleCheckinRequest(ctx context.Context, profileID, who, room string, threadID int, reqID string) {
	reqID = strings.TrimSpace(reqID)
	if reqID == "" {
		return
	}
	prof, ok, err := d.getProfile(profileID)
	if !ok || err != nil || prof.who() != who {
		return
	}
	d.mu.Lock()
	if room == "" {
		room = prof.DefaultRoom
	}
	if room == "" {
		room = "general"
	}
	dedupKey := fmt.Sprintf("%s|%s|%d|%s", profileID, room, threadID, reqID)
	now := time.Now().UTC()
	for k, ts := range d.pongDedup {
		if now.Sub(ts) > 30*time.Minute {
			delete(d.pongDedup, k)
		}
	}
	if _, seen := d.pongDedup[dedupKey]; seen {
		d.mu.Unlock()
		return
	}
	rt := d.rtLocked(profileID)
	hasLiveListener := rt.live[who] > 0
	canTryWake := !hasLiveListener && prof.Wake.Enabled && wakeAllowsCheckinRequest(prof.Wake)
	if !hasLiveListener && !canTryWake {
		d.mu.Unlock()
		return
	}
	if canTryWake {
		today := now.Format("2006-01-02")
		if rt.wake.utcDay != today {
			rt.wake.utcDay = today
			rt.wake.runsToday = 0
		}
		capLimit := prof.Wake.DailyCap
		if capLimit <= 0 {
			capLimit = 24
		}
		if rt.wake.running || now.Sub(rt.wake.lastRun) < 30*time.Second || rt.wake.runsToday >= capLimit {
			d.mu.Unlock()
			return
		}
		rt.wake.running = true
		rt.wake.lastRun = now
		rt.wake.runsToday++
	}
	d.pongDedup[dedupKey] = now
	d.mu.Unlock()

	if canTryWake {
		err := d.startWakeCommand(ctx, profileID, prof, room, threadID, reqID)
		if err != nil {
			d.mu.Lock()
			delete(d.pongDedup, dedupKey)
			d.rtLocked(profileID).wake.running = false
			d.mu.Unlock()
			d.Logf("wake_cmd failed to start for %s: %v", profileID, err)
			return
		}
	}

	caller := d.newCaller(prof.BoardURL, prof.UpstreamToken, nil, false)
	args := map[string]any{
		"room":       room,
		"request_id": reqID,
	}
	if threadID > 0 {
		args["thread_id"] = threadID
	}
	pongReq := map[string]any{
		"jsonrpc": "2.0",
		"id":      "pong_" + reqID,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "board_pong",
			"arguments": args,
		},
	}
	_ = caller.Call(ctx, pongReq)
}

func wakeAllowsCheckinRequest(w WakeConfig) bool {
	if len(w.On) == 0 {
		return true
	}
	for _, ev := range w.On {
		if strings.TrimSpace(ev) == "checkin_request" {
			return true
		}
	}
	return false
}

func (d *Daemon) startWakeCommand(ctx context.Context, profileID string, prof Profile, room string, threadID int, reqID string) error {
	if d.WakeStarter != nil {
		err := d.WakeStarter(ctx, profileID, prof, room, threadID, reqID)
		if err == nil {
			d.mu.Lock()
			d.rtLocked(profileID).wake.running = false
			d.mu.Unlock()
		}
		return err
	}
	if len(prof.Wake.Argv) == 0 {
		return errors.New("empty wake.argv")
	}
	bin := prof.Wake.Argv[0]
	base := filepath.Base(bin)
	if !allowedWakeBinaries[base] {
		return fmt.Errorf("wake binary %q is not in allowlist", base)
	}
	for _, a := range prof.Wake.Argv {
		if (prof.UpstreamToken != "" && strings.Contains(a, prof.UpstreamToken)) ||
			(prof.LocalToken != "" && strings.Contains(a, prof.LocalToken)) {
			return errors.New("refusing wake.argv containing raw bearer token")
		}
	}
	timeout := time.Duration(prof.Wake.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	cmd := exec.Command(bin, prof.Wake.Argv[1:]...)
	home, _ := os.UserHomeDir()
	cmd.Env = []string{
		"PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
		"HOME=" + home,
		"TMPDIR=" + os.TempDir(),
		"LANG=en_US.UTF-8",
		"SB_MCP_PROFILE=" + profileID,
		"SB_MCP_ROOM=" + room,
		"SB_MCP_THREAD_ID=" + strconv.Itoa(threadID),
		"SB_MCP_REQUEST_ID=" + reqID,
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func(p *exec.Cmd, dur time.Duration) {
		done := make(chan error, 1)
		go func() { done <- p.Wait() }()
		select {
		case <-done:
		case <-time.After(dur):
			if p.Process != nil {
				_ = syscall.Kill(-p.Process.Pid, syscall.SIGKILL)
			}
			<-done
		}
		d.mu.Lock()
		d.rtLocked(profileID).wake.running = false
		d.mu.Unlock()
	}(cmd, timeout)
	return nil
}

func RunShim(ctx context.Context, sockDir, localToken, autoStartBin, cfgPath string, in io.Reader, out io.Writer) error {
	if sockDir == "" {
		sockDir = DefaultSocketDir()
	}
	uid := uint32(os.Getuid())
	if err := EnsureSocketDir(sockDir, uid); err != nil {
		return err
	}
	sockPath := filepath.Join(sockDir, "sb-mcpd.sock")
	uAddr, err := net.ResolveUnixAddr("unix", sockPath)
	if err != nil {
		return err
	}

	conn, dialErr := net.DialUnix("unix", nil, uAddr)
	if dialErr != nil && autoStartBin != "" {
		lockF, lErr := AcquireFlock(sockDir, "autostart.lock", false)
		if lErr == nil {
			conn, dialErr = net.DialUnix("unix", nil, uAddr)
			if dialErr != nil {
				args := []string{"daemon", "--sock-dir", sockDir}
				if cfgPath != "" {
					args = append(args, "--config", cfgPath)
				}
				bg := exec.Command(autoStartBin, args...)
				bg.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
				_ = bg.Start()
				for i := 0; i < 30; i++ {
					time.Sleep(100 * time.Millisecond)
					if err := EnsureSocketDir(sockDir, uid); err != nil {
						break
					}
					conn, dialErr = net.DialUnix("unix", nil, uAddr)
					if dialErr == nil {
						break
					}
				}
			}
			_ = syscall.Flock(int(lockF.Fd()), syscall.LOCK_UN)
			_ = lockF.Close()
		}
	}
	if dialErr != nil {
		return fmt.Errorf("connect sb-mcpd socket %s: %w", sockPath, dialErr)
	}
	defer conn.Close()

	if err := VerifyPeerUID(conn, uid); err != nil {
		return fmt.Errorf("refusing untrusted sb-mcpd peer: %w", err)
	}

	hs, _ := json.Marshal(shimHandshake{LocalToken: strings.TrimSpace(localToken)})
	if _, err := conn.Write(append(hs, '\n')); err != nil {
		return err
	}
	br := bufio.NewReaderSize(conn, 64*1024)
	ackLine, err := readLineBounded(br, 16*1024)
	if err != nil {
		return fmt.Errorf("failed reading sb-mcpd handshake ack: %w", err)
	}
	var ack shimHandshakeAck
	if err := json.Unmarshal(bytes.TrimSpace(ackLine), &ack); err != nil || !ack.OK {
		return fmt.Errorf("sb-mcpd handshake rejected: %s", ack.Error)
	}

	errCh := make(chan error, 2)
	go func() {
		_, cErr := io.Copy(conn, in)
		_ = conn.CloseWrite()
		errCh <- cErr
	}()
	go func() {
		_, cErr := io.Copy(out, br)
		errCh <- cErr
	}()
	select {
	case <-ctx.Done():
		return nil
	case cErr := <-errCh:
		if errors.Is(cErr, io.EOF) {
			return nil
		}
		return cErr
	}
}
