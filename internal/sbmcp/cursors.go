package sbmcp

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type DrainProposal struct {
	ProposalID     string    `json:"proposal_id"`
	BoardID        string    `json:"board_id"`
	ProfileID      string    `json:"profile_id"`
	ProfileGen     uint64    `json:"profile_gen"`
	Room           string    `json:"room"`
	ThreadFilter   int       `json:"thread_filter"`
	BaseCursor     int       `json:"base_cursor"`
	ProposedCursor int       `json:"proposed_cursor"`
	CreatedAt      time.Time `json:"created_at"`
}

type CursorStore struct {
	mu        sync.Mutex
	path      string
	cursors   map[string]int
	proposals map[string]DrainProposal
}

func cursorKey(boardID, profileID, room string, threadFilter int) string {
	if boardID == "" {
		boardID = "default"
	}
	room = strings.TrimPrefix(strings.TrimSpace(room), "#")
	if room == "" {
		room = "general"
	}
	return fmt.Sprintf("%s|%s|%s|%d", boardID, profileID, room, threadFilter)
}

func NewCursorStore(path string) (*CursorStore, error) {
	cs := &CursorStore{
		path:      path,
		cursors:   map[string]int{},
		proposals: map[string]DrainProposal{},
	}
	if path != "" {
		if err := cs.loadLocked(); err != nil {
			return nil, err
		}
	}
	return cs, nil
}

func (cs *CursorStore) loadLocked() error {
	fi, err := os.Lstat(cs.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink cursor file %s", cs.path)
	}
	raw, err := os.ReadFile(cs.path)
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	return json.Unmarshal(raw, &cs.cursors)
}

func (cs *CursorStore) saveLocked() error {
	if cs.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(cs.path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cs.cursors, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := fmt.Sprintf("%s.tmp.%d", cs.path, os.Getpid())
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	_ = f.Chmod(0o600)
	_ = f.Sync()
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, cs.path)
}

func (cs *CursorStore) Get(boardID, profileID, room string, threadFilter int) int {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return cs.cursors[cursorKey(boardID, profileID, room, threadFilter)]
}

func (cs *CursorStore) ListForProfile(boardID, profileID, roomFilter string) map[string]int {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	prefix := fmt.Sprintf("%s|%s|", boardID, profileID)
	out := map[string]int{}
	for k, v := range cs.cursors {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		rest := strings.TrimPrefix(k, prefix)
		if roomFilter != "" && !strings.HasPrefix(rest, strings.TrimPrefix(roomFilter, "#")+"|") {
			continue
		}
		out[rest] = v
	}
	return out
}

// CreateProposal records a drain proposal WITHOUT advancing the stored cursor (#836).
func (cs *CursorStore) CreateProposal(boardID, profileID string, profileGen uint64, room string, threadFilter, proposedCursor int) (DrainProposal, error) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	now := time.Now().UTC()
	for id, p := range cs.proposals {
		if now.Sub(p.CreatedAt) > 30*time.Minute || len(cs.proposals) >= 256 {
			delete(cs.proposals, id)
		}
	}
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return DrainProposal{}, err
	}
	key := cursorKey(boardID, profileID, room, threadFilter)
	base := cs.cursors[key]
	if proposedCursor < base {
		proposedCursor = base
	}
	prop := DrainProposal{
		ProposalID:     "drn_" + hex.EncodeToString(b[:]),
		BoardID:        boardID,
		ProfileID:      profileID,
		ProfileGen:     profileGen,
		Room:           strings.TrimPrefix(strings.TrimSpace(room), "#"),
		ThreadFilter:   threadFilter,
		BaseCursor:     base,
		ProposedCursor: proposedCursor,
		CreatedAt:      now,
	}
	cs.proposals[prop.ProposalID] = prop
	return prop, nil
}

// AckProposal commits a drain proposal via Compare-And-Swap (#846 §2):
// rejects if profile generation changed or if stored cursor != proposal.BaseCursor.
func (cs *CursorStore) AckProposal(proposalID, expectProfileID string, currentGen uint64) (int, error) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	prop, ok := cs.proposals[strings.TrimSpace(proposalID)]
	if !ok {
		return 0, errors.New("UNKNOWN_PROPOSAL: proposal_id not found or expired")
	}
	if expectProfileID != "" && prop.ProfileID != expectProfileID {
		return 0, errors.New("PROPOSAL_PROFILE_MISMATCH: proposal belongs to a different profile")
	}
	if prop.ProfileGen != currentGen {
		delete(cs.proposals, prop.ProposalID)
		return 0, fmt.Errorf("PROFILE_GENERATION_MISMATCH: proposal gen %d != current gen %d", prop.ProfileGen, currentGen)
	}
	key := cursorKey(prop.BoardID, prop.ProfileID, prop.Room, prop.ThreadFilter)
	cur := cs.cursors[key]
	if cur != prop.BaseCursor {
		delete(cs.proposals, prop.ProposalID)
		return cur, fmt.Errorf("CURSOR_CAS_CONFLICT: stored cursor is %d, proposal expected base %d", cur, prop.BaseCursor)
	}
	if prop.ProposedCursor > cur {
		cs.cursors[key] = prop.ProposedCursor
		cur = prop.ProposedCursor
	}
	delete(cs.proposals, prop.ProposalID)
	if err := cs.saveLocked(); err != nil {
		return cur, err
	}
	return cur, nil
}
