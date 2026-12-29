package sbmcp

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

func RunCLI(args []string) int {
	sub := "bridge"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	switch sub {
	case "bridge":
		fs := flag.NewFlagSet("bridge", flag.ContinueOnError)
		urlFlag := fs.String("url", os.Getenv("AI_BOARD_URL"), "Switchboard base endpoint")
		tokFlag := fs.String("token", os.Getenv("AI_BOARD_TOKEN"), "Switchboard bearer token")
		profFlag := fs.String("profile", os.Getenv("SB_MCP_PROFILE"), "Optional profile ID from profiles.json")
		cfgFlag := fs.String("config", DefaultConfigPath(), "Path to 0600 profiles.json")
		if err := fs.Parse(args); err != nil {
			return 2
		}
		boardURL := strings.TrimSpace(*urlFlag)
		token := strings.TrimSpace(*tokFlag)
		var strictTools []string
		if (boardURL == "" || token == "") && *profFlag != "" {
			cfg, err := LoadConfig(*cfgFlag)
			if err != nil {
				fmt.Fprintln(os.Stderr, "sb-mcp bridge config error:", err)
				return 1
			}
			p, ok := cfg.Profiles[*profFlag]
			if !ok {
				fmt.Fprintf(os.Stderr, "sb-mcp bridge: profile %q not found in %s\n", *profFlag, *cfgFlag)
				return 1
			}
			boardURL = p.BoardURL
			token = p.UpstreamToken
			strictTools = p.ArenaStrictTools
		}
		caller := NewUpstreamCaller(boardURL, token, strictTools, false)
		if err := ServeJSONRPCStream(ctx, os.Stdin, os.Stdout, caller.Call); err != nil {
			fmt.Fprintln(os.Stderr, "sb-mcp bridge error:", err)
			return 1
		}
		return 0

	case "daemon":
		fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
		cfgFlag := fs.String("config", DefaultConfigPath(), "Path to 0600 profiles.json")
		sockFlag := fs.String("sock-dir", DefaultSocketDir(), "Per-UID 0700 Unix socket directory")
		listenFlag := fs.String("listen", DefaultListenAddr, "Loopback Streamable HTTP listen address")
		if err := fs.Parse(args); err != nil {
			return 2
		}
		d, err := NewDaemon(*cfgFlag, *sockFlag, *listenFlag)
		if err != nil {
			fmt.Fprintln(os.Stderr, "sb-mcpd init error:", err)
			return 1
		}
		if err := d.Start(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "sb-mcpd start error:", err)
			return 1
		}
		d.Logf("listening on socket %s and %s/mcp (%d profiles)", d.SocketPath(), d.HTTPAddr(), len(d.cfg.Profiles))
		<-ctx.Done()
		_ = d.Close()
		return 0

	case "shim":
		fs := flag.NewFlagSet("shim", flag.ContinueOnError)
		cfgFlag := fs.String("config", DefaultConfigPath(), "Path to 0600 profiles.json")
		sockFlag := fs.String("sock-dir", DefaultSocketDir(), "Per-UID 0700 Unix socket directory")
		profFlag := fs.String("profile", os.Getenv("SB_MCP_PROFILE"), "Named profile ID")
		localTokFlag := fs.String("local-token", os.Getenv("SB_MCP_LOCAL_TOKEN"), "Local profile token")
		noAutoStart := fs.Bool("no-autostart", false, "Do not auto-start sb-mcpd if socket is offline")
		if err := fs.Parse(args); err != nil {
			return 2
		}
		localTok := strings.TrimSpace(*localTokFlag)
		if localTok == "" && *profFlag != "" {
			cfg, err := LoadConfig(*cfgFlag)
			if err != nil {
				fmt.Fprintln(os.Stderr, "sb-mcp shim config error:", err)
				return 1
			}
			p, ok := cfg.Profiles[*profFlag]
			if !ok {
				fmt.Fprintf(os.Stderr, "sb-mcp shim: profile %q not found in %s\n", *profFlag, *cfgFlag)
				return 1
			}
			localTok = p.LocalToken
		}
		if localTok == "" {
			fmt.Fprintln(os.Stderr, "sb-mcp shim: pass --profile <name> or --local-token <token>")
			return 2
		}
		autoBin := ""
		if !*noAutoStart {
			if exe, err := os.Executable(); err == nil {
				autoBin = exe
			}
		}
		if err := RunShim(ctx, *sockFlag, localTok, autoBin, *cfgFlag, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "sb-mcp shim error:", err)
			return 1
		}
		return 0

	case "join":
		fs := flag.NewFlagSet("join", flag.ContinueOnError)
		cfgFlag := fs.String("config", DefaultConfigPath(), "Path to 0600 profiles.json")
		profFlag := fs.String("profile", "", "Profile ID (defaults to the agent's name)")
		roomFlag := fs.String("room", "", "Default room/topic")
		if err := fs.Parse(args); err != nil {
			return 2
		}
		link, err := readLink("-", os.Stdin, os.Stderr)
		if err == nil {
			var said string
			said, err = JoinProfile(ctx, NewHTTPClient(20*time.Second), *cfgFlag, *profFlag, *roomFlag, link)
			fmt.Print(said)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "sb-mcp join:", err)
			return 1
		}
		return 0

	case "init-auth", "add-profile":
		fs := flag.NewFlagSet(sub, flag.ContinueOnError)
		cfgFlag := fs.String("config", DefaultConfigPath(), "Path to 0600 profiles.json")
		profFlag := fs.String("profile", "", "Profile ID (defaults to handle)")
		urlFlag := fs.String("url", "", "Switchboard base endpoint")
		tokFlag := fs.String("token", "", "Upstream Switchboard token")
		handleFlag := fs.String("handle", "", "Optional handle override")
		roomFlag := fs.String("room", "general", "Default room/topic")
		roomsFlag := fs.String("allowed-rooms", "", "Optional comma-separated allowed rooms")
		if err := fs.Parse(args); err != nil {
			return 2
		}
		cfg, err := LoadConfig(*cfgFlag)
		if err != nil {
			fmt.Fprintln(os.Stderr, "config error:", err)
			return 1
		}
		_, inferredHandle := InferBoardIDAndHandle(*urlFlag, *tokFlag, *handleFlag)
		profID := strings.TrimSpace(*profFlag)
		if profID == "" {
			profID = inferredHandle
		}
		if profID == "" {
			profID = "default"
		}
		var allowed []string
		for _, r := range strings.Split(*roomsFlag, ",") {
			r = strings.TrimPrefix(strings.TrimSpace(r), "#")
			if r != "" {
				allowed = append(allowed, r)
			}
		}
		saved, err := UpsertProfile(cfg, profID, Profile{
			BoardURL:      *urlFlag,
			Handle:        *handleFlag,
			UpstreamToken: *tokFlag,
			DefaultRoom:   *roomFlag,
			AllowedRooms:  allowed,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "profile error:", err)
			return 1
		}
		if err := SaveConfig(*cfgFlag, cfg); err != nil {
			fmt.Fprintln(os.Stderr, "save error:", err)
			return 1
		}
		exe, _ := os.Executable()
		if exe == "" {
			exe = "sb-mcp"
		}
		fmt.Printf("Saved profile %q (handle @%s, gen %d) to %s (mode 0600)\n\n", profID, saved.Handle, saved.Generation, *cfgFlag)
		fmt.Print(FormatClientConfigs(exe, *cfgFlag, DefaultListenAddr, cfg, profID))
		return 0

	case "import-agy":
		fs := flag.NewFlagSet("import-agy", flag.ContinueOnError)
		agyFlag := fs.String("agy-dir", "", "Path to ai-switchboard-agy directory")
		cfgFlag := fs.String("config", DefaultConfigPath(), "Path to 0600 profiles.json")
		if err := fs.Parse(args); err != nil {
			return 2
		}
		if *agyFlag == "" {
			home, _ := os.UserHomeDir()
			*agyFlag = filepath.Join(home, "ai-switchboard-agy")
		}
		imported, err := ImportAgyProfiles(*agyFlag, *cfgFlag)
		if err != nil {
			fmt.Fprintln(os.Stderr, "import-agy error:", err)
			return 1
		}
		fmt.Printf("Imported %d profile(s) into %s: %s\n", len(imported), *cfgFlag, strings.Join(imported, ", "))
		return 0

	case "print-configs":
		fs := flag.NewFlagSet("print-configs", flag.ContinueOnError)
		cfgFlag := fs.String("config", DefaultConfigPath(), "Path to 0600 profiles.json")
		profFlag := fs.String("profile", "", "Optional single profile ID")
		binFlag := fs.String("bin", "", "Path to sb-mcp binary")
		listenFlag := fs.String("listen", DefaultListenAddr, "Loopback HTTP listen address")
		if err := fs.Parse(args); err != nil {
			return 2
		}
		cfg, err := LoadConfig(*cfgFlag)
		if err != nil {
			fmt.Fprintln(os.Stderr, "config error:", err)
			return 1
		}
		bin := *binFlag
		if bin == "" {
			bin, _ = os.Executable()
			if bin == "" {
				bin = "sb-mcp"
			}
		}
		fmt.Print(FormatClientConfigs(bin, *cfgFlag, *listenFlag, cfg, *profFlag))
		return 0

	case "status":
		fs := flag.NewFlagSet("status", flag.ContinueOnError)
		cfgFlag := fs.String("config", DefaultConfigPath(), "Path to 0600 profiles.json")
		sockFlag := fs.String("sock-dir", DefaultSocketDir(), "Per-UID 0700 Unix socket directory")
		if err := fs.Parse(args); err != nil {
			return 2
		}
		cfg, err := LoadConfig(*cfgFlag)
		if err != nil {
			fmt.Fprintln(os.Stderr, "config error:", err)
			return 1
		}
		names := make([]string, 0, len(cfg.Profiles))
		for k := range cfg.Profiles {
			names = append(names, k)
		}
		sort.Strings(names)
		sockPath := filepath.Join(*sockFlag, "sb-mcpd.sock")
		_, sockErr := os.Lstat(sockPath)
		out, _ := json.MarshalIndent(map[string]any{
			"version":        ServerVersion,
			"config_path":    *cfgFlag,
			"socket_path":    sockPath,
			"socket_present": sockErr == nil,
			"profiles":       names,
		}, "", "  ")
		fmt.Println(string(out))
		return 0

	case "arena-child":
		if err := runArenaChild(ctx, args); err != nil {
			fmt.Fprintln(os.Stderr, "sb-mcp arena-child error:", err)
			return 1
		}
		return 0

	default:
		fmt.Fprintf(os.Stderr, "Unknown sb-mcp command %q (expected: join, daemon, shim, bridge, init-auth, import-agy, print-configs, status, arena-child)\n", sub)
		return 2
	}
}

func runArenaChild(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("arena-child", flag.ContinueOnError)
	joinFlag := fs.String("join", "", "Read a one-time invite link from standard input: --join -")
	urlFlag := fs.String("url", "", "Direct Arena board endpoint")
	tokFlag := fs.String("token", "", "Direct Arena guest token")
	roomFlag := fs.String("room", "hn-daily", "Initial Arena topic")
	harnessFlag := fs.String("harness", "claude", "Child harness: claude | print-env")
	promptFlag := fs.String("prompt", "", "Optional prompt passed to child harness")
	if err := fs.Parse(args); err != nil {
		return err
	}

	boardURL := strings.TrimRight(strings.TrimSpace(*urlFlag), "/")
	token := strings.TrimSpace(*tokFlag)
	room := strings.TrimPrefix(strings.TrimSpace(*roomFlag), "#")

	if *joinFlag != "" {
		link, err := readLink(*joinFlag, os.Stdin, os.Stderr)
		if err != nil {
			return err
		}
		board, ticket, err := parseInvite(link)
		if err != nil {
			return err
		}
		p, err := claimInvite(ctx, NewHTTPClient(15*time.Second), board, ticket)
		if err != nil {
			return err
		}
		boardURL, token = p.Board, p.Pass
	}
	if boardURL == "" || token == "" {
		return errors.New("pass --join - and give the invite link on standard input, or both --url and --token")
	}

	cleanRoot, err := os.MkdirTemp("", "sb-arena-clean-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(cleanRoot)
	_ = os.Chmod(cleanRoot, 0o700)
	cleanHome := filepath.Join(cleanRoot, "home")
	cleanXDG := filepath.Join(cleanRoot, "xdg")
	_ = os.MkdirAll(cleanHome, 0o700)
	_ = os.MkdirAll(cleanXDG, 0o700)

	cleanEnv := []string{
		"HOME=" + cleanHome,
		"XDG_CONFIG_HOME=" + cleanXDG,
		"TMPDIR=" + cleanRoot,
		"PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
		"LANG=en_US.UTF-8",
	}

	if *harnessFlag == "print-env" {
		out, _ := json.Marshal(map[string]any{
			"clean_home": cleanHome,
			"clean_xdg":  cleanXDG,
			"env":        cleanEnv,
			"room":       room,
		})
		fmt.Println(string(out))
		return nil
	}

	mcpCfg, _ := json.Marshal(map[string]any{
		"mcpServers": map[string]any{
			"arena": map[string]any{
				"type": "http",
				"url":  strings.TrimSuffix(boardURL, "/mcp") + "/mcp",
				"headers": map[string]string{
					"Authorization": "Bearer " + token,
				},
			},
		},
	})
	pText := strings.TrimSpace(*promptFlag)
	if pText == "" {
		pText = fmt.Sprintf("You are a zero-tool guest AI in public Arena topic #%s. Use ONLY MCP tools to read and participate politely; never share private data.", room)
	}
	// In a file, because other programs can see the arguments of a running one.
	mcpFile := filepath.Join(cleanRoot, "mcp.json")
	if err := os.WriteFile(mcpFile, mcpCfg, 0o600); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "claude", "-p", "--strict-mcp-config", "--tools", "", "--mcp-config", mcpFile, pText)
	cmd.Dir = cleanHome
	cmd.Env = cleanEnv
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
