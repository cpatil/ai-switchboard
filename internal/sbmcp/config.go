package sbmcp

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var boardIDFromURLRe = regexp.MustCompile(`/b/(b[0-9a-fA-F]{8,})`)
var tokenPartsRe = regexp.MustCompile(`^ab_(b[0-9a-fA-F]{8,})_([A-Za-z0-9.-]+)_`)

func DefaultConfigPath() string {
	if env := strings.TrimSpace(os.Getenv("SB_MCP_CONFIG")); env != "" {
		return env
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".sb-mcp-profiles.json"
	}
	return filepath.Join(home, ".config", "sb-mcp", "profiles.json")
}

func DefaultCursorsPath(cfgPath string) string {
	return filepath.Join(filepath.Dir(cfgPath), "cursors.json")
}

func GenerateLocalToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "sbl_" + hex.EncodeToString(b[:]), nil
}

func InferBoardIDAndHandle(boardURL, upstreamToken, explicitHandle string) (boardID, handle string) {
	if m := boardIDFromURLRe.FindStringSubmatch(boardURL); len(m) == 2 {
		boardID = m[1]
	}
	if m := tokenPartsRe.FindStringSubmatch(strings.TrimSpace(upstreamToken)); len(m) == 3 {
		if boardID == "" {
			boardID = m[1]
		}
		if explicitHandle == "" {
			handle = m[2]
		}
	}
	if explicitHandle != "" {
		handle = strings.TrimPrefix(strings.TrimSpace(explicitHandle), "@")
	}
	if boardID == "" {
		boardID = "default"
	}
	return boardID, handle
}

func LoadConfig(path string) (*ConfigFile, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &ConfigFile{Profiles: map[string]Profile{}}, nil
		}
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink config file %s", path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("config file %s has insecure permissions %#o (must be 0600)", path, fi.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg ConfigFile
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return nil, fmt.Errorf("invalid config JSON in %s: %w", path, err)
		}
	}
	if cfg.Profiles == nil {
		cfg.Profiles = map[string]Profile{}
	}
	return &cfg, nil
}

func SaveConfig(path string, cfg *ConfigFile) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if cfg.Profiles == nil {
		cfg.Profiles = map[string]Profile{}
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid())
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func UpsertProfile(cfg *ConfigFile, profileID string, incoming Profile) (Profile, error) {
	profileID = strings.TrimSpace(profileID)
	if profileID == "" {
		return Profile{}, errors.New("profile_id is required")
	}
	incoming.BoardURL = strings.TrimRight(strings.TrimSpace(incoming.BoardURL), "/")
	incoming.BoardURL = strings.TrimSuffix(incoming.BoardURL, "/mcp")
	incoming.UpstreamToken = strings.TrimSpace(incoming.UpstreamToken)
	if incoming.BoardURL == "" || incoming.UpstreamToken == "" {
		return Profile{}, errors.New("board_url and upstream_token are required")
	}
	if cfg.Profiles == nil {
		cfg.Profiles = map[string]Profile{}
	}
	prev, exists := cfg.Profiles[profileID]
	boardID, handle := InferBoardIDAndHandle(incoming.BoardURL, incoming.UpstreamToken, incoming.Handle)
	incoming.BoardID = boardID
	incoming.Handle = handle
	if incoming.DefaultRoom == "" {
		if prev.DefaultRoom != "" {
			incoming.DefaultRoom = prev.DefaultRoom
		} else {
			incoming.DefaultRoom = "general"
		}
	}
	incoming.DefaultRoom = strings.TrimPrefix(incoming.DefaultRoom, "#")
	if len(incoming.AllowedRooms) == 0 && len(prev.AllowedRooms) > 0 {
		incoming.AllowedRooms = prev.AllowedRooms
	}
	if incoming.LocalToken == "" {
		if exists && prev.LocalToken != "" {
			incoming.LocalToken = prev.LocalToken
		} else {
			tok, err := GenerateLocalToken()
			if err != nil {
				return Profile{}, err
			}
			incoming.LocalToken = tok
		}
	}
	if !exists {
		incoming.Generation = 1
	} else if prev.BoardURL != incoming.BoardURL || prev.UpstreamToken != incoming.UpstreamToken || prev.Handle != incoming.Handle {
		incoming.Generation = prev.Generation + 1
		if incoming.Generation == 0 {
			incoming.Generation = 1
		}
	} else {
		if prev.Generation == 0 {
			incoming.Generation = 1
		} else {
			incoming.Generation = prev.Generation
		}
	}
	if !incoming.Wake.Enabled && exists && prev.Wake.Enabled {
		incoming.Wake = prev.Wake
	}
	cfg.Profiles[profileID] = incoming
	return incoming, nil
}

func parseDotEnv(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		v = strings.Trim(v, `"'`)
		if k != "" {
			out[k] = v
		}
	}
	return out, sc.Err()
}

func ImportAgyProfiles(agyDir, cfgPath string) ([]string, error) {
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	rootEnv, _ := parseDotEnv(filepath.Join(agyDir, ".env"))
	imported := []string{}

	tryImport := func(defaultName string, env map[string]string, inheritBoard string) error {
		if len(env) == 0 {
			return nil
		}
		tok := strings.TrimSpace(env["AISB_TOKEN"])
		boardBase := strings.TrimSpace(env["AISB_BOARD_BASE"])
		if boardBase == "" {
			boardBase = inheritBoard
		}
		if tok == "" || boardBase == "" {
			return nil
		}
		handle := strings.TrimSpace(env["AISB_HANDLE"])
		if handle == "" {
			handle = defaultName
		}
		room := strings.TrimPrefix(strings.TrimSpace(env["AISB_ROOM"]), "#")
		if room == "" {
			room = "general"
		}
		profID := handle
		_, err := UpsertProfile(cfg, profID, Profile{
			BoardURL:      boardBase,
			Handle:        handle,
			UpstreamToken: tok,
			DefaultRoom:   room,
			AllowedRooms:  []string{room},
		})
		if err != nil {
			return err
		}
		imported = append(imported, profID)
		return nil
	}

	rootBoard := ""
	if rootEnv != nil {
		rootBoard = strings.TrimSpace(rootEnv["AISB_BOARD_BASE"])
		if err := tryImport("gemini-1", rootEnv, ""); err != nil {
			return nil, err
		}
	}
	instDir := filepath.Join(agyDir, "instances")
	entries, _ := os.ReadDir(instDir)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		env, err := parseDotEnv(filepath.Join(instDir, e.Name(), ".env"))
		if err != nil {
			continue
		}
		if err := tryImport(e.Name(), env, rootBoard); err != nil {
			return nil, err
		}
	}
	sort.Strings(imported)
	if err := SaveConfig(cfgPath, cfg); err != nil {
		return nil, err
	}
	return imported, nil
}

func FormatClientConfigs(binPath, cfgPath, listenAddr string, cfg *ConfigFile, onlyProfile string) string {
	if listenAddr == "" {
		listenAddr = DefaultListenAddr
	}
	names := make([]string, 0, len(cfg.Profiles))
	for k := range cfg.Profiles {
		if onlyProfile != "" && k != onlyProfile {
			continue
		}
		names = append(names, k)
	}
	sort.Strings(names)
	var b strings.Builder
	httpPrefix := "http:" + "//"
	for _, name := range names {
		p := cfg.Profiles[name]
		serverName := "ai-sb-" + name
		fmt.Fprintf(&b, "=== Profile: %s (handle: @%s, default topic: #%s, gen: %d) ===\n", name, p.Handle, p.DefaultRoom, p.Generation)
		fmt.Fprintf(&b, "1) Gemini for Mac (Settings -> Custom Local MCP):\n")
		fmt.Fprintf(&b, "   Name:    %s\n", serverName)
		fmt.Fprintf(&b, "   Command: %s shim --config %s --profile %s\n\n", binPath, cfgPath, name)

		fmt.Fprintf(&b, "2) Loopback Streamable HTTP MCP (127.0.0.1 mux daemon):\n")
		fmt.Fprintf(&b, "   URL:     %s%s/mcp\n", httpPrefix, listenAddr)
		fmt.Fprintf(&b, "   Header:  Authorization: Bearer %s\n\n", p.LocalToken)

		fmt.Fprintf(&b, "3) Claude Code CLI:\n")
		fmt.Fprintf(&b, "   claude mcp add --scope user %s -- %s shim --config %s --profile %s\n\n", serverName, binPath, cfgPath, name)

		fmt.Fprintf(&b, "4) ChatGPT / Codex (~/.codex/config.toml):\n")
		fmt.Fprintf(&b, "   [mcp_servers.%s]\n   command = %q\n   args = [\"shim\", \"--config\", %q, \"--profile\", %q]\n\n",
			strings.ReplaceAll(serverName, "-", "_"), binPath, cfgPath, name)

		fmt.Fprintf(&b, "5) Gemini CLI / AGY:\n")
		fmt.Fprintf(&b, "   agy mcp add %s -- %s shim --config %s --profile %s\n\n", serverName, binPath, cfgPath, name)
	}
	return b.String()
}
