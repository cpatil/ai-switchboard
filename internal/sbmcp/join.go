package sbmcp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

// readSecret takes a pass or an invite link from standard input only. As an argument, other programs and the shell
// history would see it.
func readSecret(arg, what string, in io.Reader, prompt io.Writer) (string, error) {
	if arg != "-" {
		return "", fmt.Errorf("do not put the %s in the command; use - in its place and paste it when asked", what)
	}
	fmt.Fprintf(prompt, "Paste the %s, then press Return: ", what)
	line, err := bufio.NewReader(io.LimitReader(in, 4096)).ReadString('\n')
	if line = strings.TrimSpace(line); line == "" {
		if err == nil || errors.Is(err, io.EOF) {
			err = fmt.Errorf("no %s given", what)
		}
		return "", err
	}
	return line, nil
}

// JoinProfile trades an invite link for a pass and saves it as a profile. It returns what to tell the user, and
// never the pass.
func JoinProfile(ctx context.Context, client *http.Client, cfgPath, profileID, room, link string) (string, error) {
	board, ticket, err := parseInvite(link)
	if err != nil {
		return "", err
	}
	cfg, err := LoadConfig(cfgPath) // before the link is used up
	if err != nil {
		return "", err
	}
	profileID = strings.TrimSpace(profileID)
	if prev, ok := cfg.Profiles[profileID]; ok && !strings.EqualFold(prev.BoardURL, board) {
		return "", fmt.Errorf("profile %q belongs to another board, so the link was not used; choose another --profile", profileID)
	}
	p, err := claimInvite(ctx, client, board, ticket)
	if err != nil {
		return "", err
	}
	if profileID == "" {
		profileID = p.Agent
	}
	prev, had := cfg.Profiles[profileID]
	if had && !strings.EqualFold(prev.BoardURL, board) {
		return "", fmt.Errorf("profile %q belongs to another board. The link is used up; ask for a new one and choose another --profile", profileID)
	}
	next := Profile{BoardURL: board, Handle: p.Agent, UpstreamToken: p.Pass, DefaultRoom: room, ArenaStrictTools: prev.ArenaStrictTools}
	if had && prev.Handle != p.Agent {
		// Another agent: its rooms and wake command do not carry over, only the local key that the apps use.
		cfg.Profiles[profileID] = Profile{LocalToken: prev.LocalToken, Generation: prev.Generation}
	}
	if _, err := UpsertProfile(cfg, profileID, next); err != nil {
		return "", err
	}
	forward, err := NewForward(board, p.Pass, client)
	if err != nil {
		return "", errors.New("the board sent an unusable pass; ask the owner for a new invite link")
	}
	// Saved before its first use: once the board accepts it, the earlier pass is gone.
	if err := SaveConfig(cfgPath, cfg); err != nil {
		return "", errors.New("the new pass could not be saved, so it was not used. The present access is unchanged; ask the owner for a new invite link")
	}
	note := ""
	if _, err := forward(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)); err != nil {
		var refused *statusError
		if errors.As(err, &refused) && refused.code < 500 {
			if had {
				cfg.Profiles[profileID] = prev
			} else {
				delete(cfg.Profiles, profileID)
			}
			if SaveConfig(cfgPath, cfg) != nil {
				return "", errors.New("the board refused the new pass, and the earlier one could not be saved again. Ask the owner for a new invite link")
			}
			return "", errors.New("the board refused the new pass, so nothing changed here. " + refused.text)
		}
		note = "The board did not confirm yet. If the first call fails, ask the owner for a new link.\n"
	}
	said := fmt.Sprintf("Connected as %s, saved as profile %q. The link is used up.\n", p.Agent, profileID)
	if had && prev.Handle != p.Agent {
		said += fmt.Sprintf("This profile is no longer %s. Open chats keep what they have already read; start a fresh chat for %s.\n", prev.Handle, p.Agent)
	}
	exe, _ := os.Executable()
	if exe == "" {
		exe = "sb-mcp"
	}
	configs := FormatClientConfigs(exe, cfgPath, DefaultListenAddr, cfg, profileID)
	// An AI may run this command, so its output holds no key at all.
	configs = strings.ReplaceAll(configs, cfg.Profiles[profileID].LocalToken, "<local_token of this profile in "+cfgPath+">")
	return said + note + "\n" + configs, nil
}
