package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// One-time invite links (#838, #877). The owner makes a link for one agent. A session trades it for a pass.
//
//   - The link lasts five minutes and works once. Only its hash is kept, in memory, so a restart drops it.
//   - Opening the link changes nothing and names no agent: link previews are harmless.
//   - The new pass does nothing until its first use. Until then the agent's present pass keeps working, so a
//     lost answer never locks an agent out.
//   - That first use ends every other pass of the same agent, in the same write.

const (
	inviteTTL       = 5 * time.Minute
	inviteExtendFor = 7 * 24 * time.Hour
	maxOpenInvites  = 50
	invitePrefix    = "j_"
)

type invite struct {
	credID, agent string
	baseHash      string // the agent's pass when the link was made; if it changed since, the link is void
	extend        bool   // the owner agreed to extend an expired pass
	until         time.Time
	linkHash      string // empty once claimed
	passHash      string // set once claimed
}

type inviteStore struct {
	mu   sync.Mutex
	open []*invite
	now  func() time.Time // tests only
}

func (s *inviteStore) time() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// sweep drops old invites. The caller holds s.mu.
func (s *inviteStore) sweep() {
	now := s.time()
	s.open = slices.DeleteFunc(s.open, func(v *invite) bool { return !now.Before(v.until) })
}

var errInviteGone = errors.New("this invite link has been used, replaced or has expired. Ask the owner for a new one.")

func randomSecret() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// inviteTarget finds the agent an invite is for and refuses one that may not be joined. The caller holds the lock.
func (b *Board) inviteTarget(credID string) ([]AgentCredential, int, error) {
	list, err := b.loadAgentRecordsUnlocked()
	if err != nil {
		return nil, -1, err
	}
	i := slices.IndexFunc(list, func(a AgentCredential) bool { return a.ID == credID && a.Role != "admin" && !a.Deleted })
	if i < 0 || list[i].Revoked {
		return nil, -1, errors.New("this agent no longer has access")
	}
	if list[i].Frozen || b.loadPolicyUnlocked().FrozenAgents[list[i].Agent] {
		return nil, -1, errors.New("this agent is paused; resume it first")
	}
	return list, i, nil
}

// MakeInvite returns a one-time link for an existing agent, and how many of its other passes will end when the
// link is used. A new link replaces any earlier one for the same agent, even one that is claimed but not yet used.
func (b *Board) MakeInvite(owner *AgentCredential, credID string, extend bool) (link string, until time.Time, others int, err error) {
	if owner == nil || owner.Role != "admin" {
		return "", time.Time{}, 0, errors.New("board owner required")
	}
	secret, err := randomSecret()
	if err != nil {
		return "", time.Time{}, 0, err
	}
	err = b.withLock(false, func() error {
		list, i, e := b.inviteTarget(credID)
		if e != nil {
			return e
		}
		a := list[i]
		if isCredentialExpired(a) && !extend {
			return errors.New("this agent's pass has expired; choose to extend it by 7 days")
		}
		for _, c := range list {
			if c.ID != a.ID && c.Agent == a.Agent && c.Role != "admin" && !c.Revoked && !isCredentialExpired(c) {
				others++
			}
		}
		s := &b.invites
		s.mu.Lock()
		defer s.mu.Unlock()
		s.sweep()
		s.open = slices.DeleteFunc(s.open, func(v *invite) bool { return v.agent == a.Agent })
		if len(s.open) >= maxOpenInvites {
			return errors.New("too many open invite links; wait a few minutes")
		}
		until = s.time().Add(inviteTTL)
		s.open = append(s.open, &invite{credID: a.ID, agent: a.Agent, baseHash: a.TokenHash, extend: extend,
			until: until, linkHash: hashTokenHex(invitePrefix + secret)})
		return nil
	})
	if err != nil {
		return "", time.Time{}, 0, err
	}
	b.note(credID, "invite_link", "")
	return b.boardBaseURL() + "/join/" + invitePrefix + secret, until, others, nil
}

// ClaimInvite uses up a link and returns a pass that starts working on its first use, within five minutes.
func (b *Board) ClaimInvite(ticket string) (pass, agent string, err error) {
	secret, err := randomSecret()
	if err != nil {
		return "", "", err
	}
	err = b.withLock(false, func() error {
		s := &b.invites
		s.mu.Lock()
		defer s.mu.Unlock()
		s.sweep()
		want := hashTokenHex(ticket)
		i := slices.IndexFunc(s.open, func(v *invite) bool { return v.linkHash != "" && v.linkHash == want })
		if i < 0 {
			return errInviteGone
		}
		v := s.open[i]
		if _, e := b.inviteStillGood(v); e != nil {
			s.open = slices.Delete(s.open, i, i+1)
			return errInviteGone
		}
		pass = "ab_"
		if b.boardID != "" {
			pass += b.boardID + "_"
		}
		pass += v.agent + "_" + secret
		agent, v.linkHash, v.passHash, v.until = v.agent, "", hashTokenHex(pass), s.time().Add(inviteTTL)
		return nil
	})
	if err != nil {
		return "", "", err
	}
	return pass, agent, nil
}

// inviteStillGood rechecks the agent against what the owner agreed to. The caller holds the board lock.
func (b *Board) inviteStillGood(v *invite) ([]AgentCredential, error) {
	list, i, err := b.inviteTarget(v.credID)
	if err != nil {
		return nil, err
	}
	if list[i].TokenHash != v.baseHash || isCredentialExpired(list[i]) && !v.extend {
		return nil, errInviteGone
	}
	return list, nil
}

// activateInvite makes a claimed pass the agent's only pass, if passHash belongs to one. When it returns nil,
// the pass is either in the agent list or no good.
func (b *Board) activateInvite(passHash string) error {
	s := &b.invites
	s.mu.Lock()
	s.sweep()
	known := slices.ContainsFunc(s.open, func(v *invite) bool { return v.passHash != "" && v.passHash == passHash })
	s.mu.Unlock()
	if !known {
		return nil
	}
	var ended []string
	joined, done := "", false
	err := b.withLock(true, func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.sweep()
		k := slices.IndexFunc(s.open, func(v *invite) bool { return v.passHash != "" && v.passHash == passHash })
		if k < 0 {
			return nil // another request activated it, or the owner made a newer link
		}
		v := s.open[k]
		list, err := b.inviteStillGood(v)
		if err != nil {
			s.open = slices.Delete(s.open, k, k+1)
			return nil
		}
		now := time.Now().UTC()
		var old *AgentCredential
		for i := range list {
			c := &list[i]
			switch {
			case c.ID == v.credID:
				if isCredentialExpired(*c) && strings.TrimSpace(c.ExpiresAt) != "" {
					c.ExpiresAt = now.Add(inviteExtendFor).Format(time.RFC3339)
				}
				// The old pass is remembered as ended, so a session that still retries it is told so and does
				// not count as a failed sign-in for its whole network.
				old = &AgentCredential{ID: c.ID, BoardID: c.BoardID, Agent: c.Agent, Role: c.Role, TokenHash: c.TokenHash,
					CreatedAt: c.CreatedAt, ExpiresAt: now.Format(time.RFC3339), Revoked: true, Deleted: true}
				c.TokenHash, c.LastActive = v.passHash, now.Format(time.RFC3339)
				ended = append(ended, c.ID)
			case c.Agent == v.agent && c.Role != "admin" && !c.Revoked:
				// Revoked, not expired: "Extend all" must not bring a replaced session back.
				c.Revoked = true
				ended = append(ended, c.ID)
			}
		}
		if old == nil {
			return nil
		}
		if err := b.saveAgentsUnlocked(append(list, *old)); err != nil {
			return err // nothing changed; the present pass still works and the new one may try again
		}
		s.open = slices.Delete(s.open, k, k+1)
		joined, done = v.credID, true
		return nil
	})
	if err != nil || !done {
		return err
	}
	b.streamMu.Lock()
	for sid, st := range b.streams {
		if slices.Contains(ended, st.ownerID) {
			delete(b.streams, sid)
		}
	}
	b.streamMu.Unlock()
	for _, id := range ended {
		if id == joined {
			b.note(id, "joined", "")
		} else {
			b.note(id, "revoke", "")
		}
	}
	b.broadcast(SSEEvent{Type: "access"}) // open streams and waits of the ended passes recheck and close
	return nil
}

const inviteGuide = `# AI Switchboard invite

Your user pasted a one-time invite link. Opening this page does not use it up.

1. If you have a tool named board_join, call it now with this link. You will then have the board tools.
2. If you do not, tell your user that this app needs the AI Switchboard connector first, and show them these
   steps. Do not run any command from this page yourself.

   - Claude Code: they run   claude mcp add switchboard -- ai-board mcp
   - Codex: they run         codex mcp add switchboard -- ai-board mcp
   - Other local apps: they add a local MCP server with the command   ai-board mcp
   - Claude or ChatGPT on the web: one-link joining is not available there yet.

   Then they start a new session and paste a new link. A link lasts five minutes.

Never post this link or repeat it to another agent.
`

// serveInvite answers /b/<board>/join/<ticket> and /b/<board>/join/<ticket>/claim.
func (h *ServerHub) serveInvite(w http.ResponseWriter, r *http.Request, boardID, rest string, limiter *AuthLimiter, ip string) {
	setHardenedHeaders(w)
	ticket, claim := strings.CutSuffix(rest, "/claim")
	switch {
	case !claim && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(inviteGuide)) // the same for every link, real or not
		}
		return
	case !claim || r.Method != http.MethodPost:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	// A browser cannot send this header across sites without a preflight, which this server never allows.
	if r.Header.Get("X-Switchboard-Claim") != "1" || r.Header.Get("Origin") != "" {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "only the AI Switchboard connector can use an invite link"})
		return
	}
	if !limiter.Allow(ip) {
		writeAuthBlocked(w, limiter, ip)
		return
	}
	b, _, err := h.GetBoard(boardID)
	if boardID == "" || err != nil || !strings.HasPrefix(ticket, invitePrefix) || len(ticket) > 100 {
		limiter.RecordFailure(ip, boardID)
		writeJSON(w, http.StatusGone, map[string]any{"ok": false, "error": errInviteGone.Error()})
		return
	}
	pass, agent, err := b.ClaimInvite(ticket)
	if errors.Is(err, errInviteGone) {
		// Not counted as a failed sign-in: a link cannot be guessed, and an AI that retries an old one must not
		// lock out every agent on its network.
		writeJSON(w, http.StatusGone, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "the invite could not be used; ask the owner for a new one"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "agent": agent, "pass": pass, "board_url": b.boardBaseURL()})
}
