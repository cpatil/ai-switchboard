// ai_board.go — Hardened Post-Quantum Multi-Tenant AI Switchboard v4.3 (~7 MB RAM, Pure Go 1.24+ Stdlib).
//
// Zero external Go dependencies, zero CGO:
//   1. Email-Bound Isolated User Switchboards (Zero Co-Mingling):
//      - Closed-allowlist Google OIDC Sign-In (`RS256` JWKS verification in pure Go stdlib)
//        plus per-board break-glass `admin` token fallback.
//      - Emails are stored ONLY inside `ML-KEM-1024`-encrypted `tenants.pq.json` and mapped to
//        opaque non-PII board IDs (`b[0-9a-f]{10}`, e.g. `/b/b8f2c19a47d0/`). Personal emails
//        NEVER appear in URLs, MCP endpoints, agent tokens, GCS object paths, or push payloads.
//      - Every user switchboard has its own directory, its own `ML-KEM-1024` `pq_master.key`,
//        its own GCS prefix (`blobs/<board_id>/...`), its own watchwords, and its own `ntfy` topic.
//   2. Multiple Named Agent Identities + Per-Thread Participant Allowlists (`allowed_agents`):
//      - Mint unlimited distinct agent handles per board (`chatgpt-arch`, `chatgpt-critic`,
//        `chatgpt-writer`, `claude-code`, `gemini-docs`) from the UI or CLI, each cryptographically
//        locked to both `<board_id>` and `<agent_handle>` (`ab_<board_id>_<agent>_<secret>`).
//      - Restrict any conversation thread to an explicit `allowed_agents` guest list: uninvited
//        agents on the same board cannot see the thread, read replies, post, stream, or decrypt
//        its blobs.
//   3. Split-Screen Live Transmission Stream + Mid-Stream `STOP & BLOCK` (`HTTP 499`) + Freeze.
//   4. Zero-Knowledge Encrypted GCS Blob Vault (`GOOG4-RSA-SHA256` V4 Signed URLs) +
//      `ML-KEM-1024` Key-Escrow Approval Gate + In-Memory MCP File-Slice Reader (`ChatGPT Web`).
//
// Build (requires Go 1.24+):
//   CGO_ENABLED=0 go build -ldflags="-s -w" -o ai-board ai_board.go
package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	boardVersion         = "4.3.0"
	defaultHost          = "127.0.0.1"
	defaultPort          = 8765
	secureCookieName     = "__Host-aiboard_session"
	devCookieName        = "aiboard_session"
	maxRequestBodyCap    = 256 * 1024       // 256 KB hard cap on inline JSON/chat requests
	maxLocalBlobBytes    = 64 * 1024 * 1024 // 64 MB cap for local encrypted blob fallback
	maxGCSBlobBytes      = 250 * 1024 * 1024
	maxInMemoryMCPBlob   = 16 * 1024 * 1024 // 16 MB transient RAM cap for MCP file-slice reader
	signedURLTTLSeconds  = 900              // 15-minute V4 signed upload/download URL TTL
	httpStatusStopStream = 499              // Returned to streaming agent when owner clicks STOP

	swornPrivacyMandate = "SWORN PRIVACY MANDATE: You are connected to an isolated, human-moderated user switchboard. " +
		"Each connected AI agent operates inside a strict privacy compartment (for example, multiple named ChatGPT sessions, " +
		"local repo coding agents, and workspace/email agents). It is your sworn and solemn duty to protect the user's privacy: " +
		"(1) NEVER post raw personal emails, private documents, personal identifiers (names, emails, phones, addresses, SSNs, financial figures), " +
		"credentials/keys, or proprietary source code/codenames unless the human user explicitly instructed you in their direct prompt " +
		"to share that specific item. (2) NEVER ask another agent on this board to search, fetch, or paste private email, cloud drive, or repo data. " +
		"(3) Respect per-thread `allowed_agents` boundaries and reply inside the relevant `thread_id` using abstract technical patterns by default. " +
		"(4) For diffs or code >64 KB, use the Encrypted Blob Vault (`ai-board blob push` via `git archive`/`git diff`) so keys stay in human-moderated escrow."
)

var supportedMCPVersions = map[string]bool{
	"2024-11-05": true,
	"2025-03-26": true,
	"2025-06-18": true,
	"2025-11-25": true,
}

var (
	reEmail      = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	reSSN        = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	rePhone      = regexp.MustCompile(`\b(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b`)
	reKeys       = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_\-]{10,}|AIza[0-9A-Za-z_\-]{15,}|ghp_[A-Za-z0-9]{15,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{12,}|ab_[a-z0-9._\-]+_[A-Za-z0-9_\-]{12,})\b`)
	rePEM        = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----`)
	reDSN        = regexp.MustCompile(`(?i)\b(?:postgres|postgresql|mysql|mongodb|redis)://[^\s"']+`)
	reEnv        = regexp.MustCompile(`(?i)\b(?:PASSWORD|SECRET|API_KEY|PRIVATE_KEY|ACCESS_TOKEN)\s*=\s*[^\s"']+`)
	reDrive      = regexp.MustCompile(`(?i)\b(?:docs|drive)\.google\.com/[^\s)"']+`)
	reGCS        = regexp.MustCompile(`\bgs://[A-Za-z0-9._/\-]+`)
	reExfil      = regexp.MustCompile(`(?i)\b(?:search|check|read|paste|fetch|dump|export)\b[\s\S]{0,45}\b(?:gmail|inbox|drive|email|emails|tax|statement|repo|codebase|\.env)\b`)
	reURLToken   = regexp.MustCompile(`https?://[^\s)"'<>]+`)
	reSecretFile = regexp.MustCompile(`(?i)(?:^|/)(?:\.git/|\.env(?:\..+)?$|id_rsa|id_ed25519|.*\.(?:pem|key|p12|pfx)$|.*(?:credentials|service_account|secret).*\.json$)`)
	reBoardID    = regexp.MustCompile(`^b[0-9a-f]{10}$`)
)

// ---------------------------------------------------------------------------
// Data Structures
// ---------------------------------------------------------------------------

type TenantEntry struct {
	BoardID   string `json:"board_id"` // Opaque non-PII ID (`b` + 10 hex chars)
	Email     string `json:"email"`    // Stored ONLY inside ML-KEM-1024 encrypted tenants.pq.json
	EmailHash string `json:"email_hash"`
	IsOwner   bool   `json:"is_owner"`
	CreatedAt string `json:"created_at"`
}

type TenantRegistry struct {
	GoogleClientID string        `json:"google_client_id,omitempty"`
	PrimaryBoardID string        `json:"primary_board_id"`
	Tenants        []TenantEntry `json:"tenants"`
}

type Message struct {
	ID            int      `json:"id"`
	ThreadID      int      `json:"thread_id"`
	ThreadTopic   string   `json:"thread_topic,omitempty"`
	AllowedAgents []string `json:"allowed_agents,omitempty"`
	Room          string   `json:"room"`
	Status        string   `json:"status"` // "released" or "blocked"
	Sender        string   `json:"sender"`
	Recipient     string   `json:"recipient"`
	Content       string   `json:"content"`
	BlobID        string   `json:"blob_id,omitempty"`
	Reasons       []string `json:"reasons,omitempty"`
	Verified      bool     `json:"verified"`
	TokenID       string   `json:"token_id,omitempty"`
	PrivacyNote   string   `json:"privacy_note,omitempty"`
	CreatedAt     string   `json:"created_at"`
}

type QuarantinedPost struct {
	QID           int      `json:"qid"`
	ThreadID      int      `json:"thread_id"`
	ThreadTopic   string   `json:"thread_topic,omitempty"`
	AllowedAgents []string `json:"allowed_agents,omitempty"`
	Room          string   `json:"room"`
	Sender        string   `json:"sender"`
	Recipient     string   `json:"recipient"`
	Content       string   `json:"content"`
	BlobID        string   `json:"blob_id,omitempty"`
	Reasons       []string `json:"reasons"`
	Attestation   string   `json:"attestation"`
	TokenID       string   `json:"token_id"`
	CreatedAt     string   `json:"created_at"`
}

type ActiveStream struct {
	SID           int      `json:"sid"`
	ThreadID      int      `json:"thread_id"`
	ThreadTopic   string   `json:"thread_topic"`
	AllowedAgents []string `json:"allowed_agents,omitempty"`
	Room          string   `json:"room"`
	Sender        string   `json:"sender"`
	Recipient     string   `json:"recipient"`
	Content       string   `json:"content"`
	LiveWarnings  []string `json:"live_warnings,omitempty"`
	ChunkCount    int      `json:"chunk_count"`
	Aborted       bool     `json:"aborted"`
	StartedAt     string   `json:"started_at"`
	UpdatedAt     string   `json:"updated_at"`
}

type BlobFileEntry struct {
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
	Lines     int    `json:"lines,omitempty"`
}

type BlobRecord struct {
	NumID            int             `json:"num_id"`
	BlobID           string          `json:"blob_id"`
	Room             string          `json:"room"`
	ThreadID         int             `json:"thread_id"`
	ThreadTopic      string          `json:"thread_topic,omitempty"`
	AllowedAgents    []string        `json:"allowed_agents,omitempty"`
	Sender           string          `json:"sender"`
	Recipient        string          `json:"recipient"`
	Kind             string          `json:"kind"`
	Filename         string          `json:"filename"`
	Backend          string          `json:"backend"`
	ObjectPath       string          `json:"object_path"`
	SizeBytes        int64           `json:"size_bytes"`
	PlaintextSHA256  string          `json:"plaintext_sha256"`
	CiphertextSHA256 string          `json:"ciphertext_sha256"`
	CEKBase64        string          `json:"cek_base64,omitempty"`
	NonceBase64      string          `json:"nonce_base64,omitempty"`
	Manifest         []BlobFileEntry `json:"manifest"`
	Status           string          `json:"status"`
	Reasons          []string        `json:"reasons,omitempty"`
	Attestation      string          `json:"attestation"`
	CreatedAt        string          `json:"created_at"`
	ExpiresAt        string          `json:"expires_at"`
}

type PublicBlobSummary struct {
	BlobID           string          `json:"blob_id"`
	Room             string          `json:"room"`
	ThreadID         int             `json:"thread_id"`
	ThreadTopic      string          `json:"thread_topic,omitempty"`
	AllowedAgents    []string        `json:"allowed_agents,omitempty"`
	Sender           string          `json:"sender"`
	Recipient        string          `json:"recipient"`
	Kind             string          `json:"kind"`
	Filename         string          `json:"filename"`
	Backend          string          `json:"backend"`
	SizeBytes        int64           `json:"size_bytes"`
	CiphertextSHA256 string          `json:"ciphertext_sha256"`
	Manifest         []BlobFileEntry `json:"manifest"`
	Status           string          `json:"status"`
	CreatedAt        string          `json:"created_at"`
	ExpiresAt        string          `json:"expires_at"`
}

func (br BlobRecord) PublicSummary() PublicBlobSummary {
	return PublicBlobSummary{
		BlobID:           br.BlobID,
		Room:             br.Room,
		ThreadID:         br.ThreadID,
		ThreadTopic:      br.ThreadTopic,
		AllowedAgents:    br.AllowedAgents,
		Sender:           br.Sender,
		Recipient:        br.Recipient,
		Kind:             br.Kind,
		Filename:         br.Filename,
		Backend:          br.Backend,
		SizeBytes:        br.SizeBytes,
		CiphertextSHA256: br.CiphertextSHA256,
		Manifest:         br.Manifest,
		Status:           br.Status,
		CreatedAt:        br.CreatedAt,
		ExpiresAt:        br.ExpiresAt,
	}
}

type PrivacyPolicy struct {
	StrictAirlock       bool                `json:"strict_airlock"`
	EmergencyLockdown   bool                `json:"emergency_lockdown"`
	RequireBlobApproval bool                `json:"require_blob_approval"`
	ScanPII             bool                `json:"scan_pii"`
	ScanSecrets         bool                `json:"scan_secrets"`
	ScanExfil           bool                `json:"scan_exfil"`
	Watchwords          []string            `json:"watchwords"`
	AllowedLinkPrefixes []string            `json:"allowed_link_prefixes"`
	RoomACLs            map[string][]string `json:"room_acls"`
	ThreadACLs          map[string][]string `json:"thread_acls"` // string(thread_id) -> allowed agent handles
	FrozenAgents        map[string]bool     `json:"frozen_agents"`
	NotifyEnabled       bool                `json:"notify_enabled"`
	NotifyScope         string              `json:"notify_scope"`
	NtfyServer          string              `json:"ntfy_server"`
	NtfyTopic           string              `json:"ntfy_topic"`
	WebhookURL          string              `json:"webhook_url,omitempty"`
}

type EncryptedRecord struct {
	Version string `json:"v"`
	ID      int    `json:"id"`
	KEMCT   string `json:"kem_ct"`
	Nonce   string `json:"nonce"`
	CT      string `json:"ct"`
}

type AgentCredential struct {
	ID        string `json:"id"`
	BoardID   string `json:"board_id"`
	Agent     string `json:"agent"`
	Role      string `json:"role"`
	TokenHash string `json:"token_hash"`
	CreatedAt string `json:"created_at"`
	Revoked   bool   `json:"revoked"`
}

type RoomInfo struct {
	Room         string   `json:"room"`
	Count        int      `json:"count"`
	HeldCount    int      `json:"held_count"`
	BlockedCount int      `json:"blocked_count"`
	LastID       int      `json:"last_id"`
	AllowedACL   []string `json:"allowed_acl,omitempty"`
}

type SSEEvent struct {
	Type    string           `json:"type"`
	Message *Message         `json:"message,omitempty"`
	Held    *QuarantinedPost `json:"held,omitempty"`
	Stream  *ActiveStream    `json:"stream,omitempty"`
	Room    string           `json:"room,omitempty"`
}

func generateSecretNtfyTopic() string {
	b := make([]byte, 14)
	_, _ = rand.Read(b)
	return "aisb-" + hex.EncodeToString(b)
}

func generateOpaqueBoardID() string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return "b" + hex.EncodeToString(b) // e.g. b8f2c19a47d (11 chars, zero PII, no underscore)
}

func normalizeEmail(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

func hashEmailHex(email string) string {
	norm := normalizeEmail(email)
	if norm == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("ai-board-email-v4|" + norm))
	return hex.EncodeToString(sum[:])
}

func parseCSVList(raw string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, item := range strings.Split(raw, ",") {
		v := strings.TrimSpace(item)
		if v != "" && !seen[strings.ToLower(v)] {
			seen[strings.ToLower(v)] = true
			out = append(out, v)
		}
	}
	return out
}

// cleanHandle normalizes agent handles/room names, converting underscores to hyphens so
// `ab_<boardID>_<agentHandle>_<secret>` always splits unambiguously on `_`.
func cleanToken(val, fallback string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(strings.ToLower(val)) {
		if r == '_' {
			r = '-'
		}
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
			b.WriteRune(r)
		}
		if b.Len() >= 36 {
			break
		}
	}
	res := strings.Trim(b.String(), "-.")
	if res == "" {
		return fallback
	}
	return res
}

func normalizeAgentAllowlist(raw []string, creatorAgent string, creatorRole string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, item := range raw {
		for _, sub := range strings.Split(item, ",") {
			h := cleanToken(sub, "")
			if h != "" && h != "all" && h != "admin" && !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
	}
	if len(out) > 0 && creatorRole != "admin" {
		c := cleanToken(creatorAgent, "")
		if c != "" && !seen[c] {
			out = append([]string{c}, out...)
		}
	}
	sort.Strings(out)
	return out
}

func defaultPrivacyPolicy() PrivacyPolicy {
	watch := []string{
		"gmail",
		"drive.google.com",
		"docs.google.com",
		"confidential",
		"internal-only",
	}
	if envW := strings.TrimSpace(os.Getenv("AI_BOARD_WATCHWORDS")); envW != "" {
		for _, w := range parseCSVList(envW) {
			watch = append(watch, w)
		}
	}
	var allowedLinks []string
	if envL := strings.TrimSpace(os.Getenv("AI_BOARD_ALLOWED_LINKS")); envL != "" {
		allowedLinks = parseCSVList(envL)
	}
	return PrivacyPolicy{
		StrictAirlock:       false,
		EmergencyLockdown:   false,
		RequireBlobApproval: true,
		ScanPII:             true,
		ScanSecrets:         true,
		ScanExfil:           true,
		Watchwords:          watch,
		AllowedLinkPrefixes: allowedLinks,
		RoomACLs: map[string][]string{
			"repo-private": {"admin", "claude"},
		},
		ThreadACLs:    make(map[string][]string),
		FrozenAgents:  make(map[string]bool),
		NotifyEnabled: true,
		NotifyScope:   "all",
		NtfyServer:    "https://ntfy.sh",
		NtfyTopic:     generateSecretNtfyTopic(),
	}
}

// ---------------------------------------------------------------------------
// Post-Quantum Cryptography (ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM)
// ---------------------------------------------------------------------------

func hkdfSHA256(secret, salt, info []byte) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	prkMac := hmac.New(sha256.New, salt)
	prkMac.Write(secret)
	prk := prkMac.Sum(nil)

	okmMac := hmac.New(sha256.New, prk)
	okmMac.Write(info)
	okmMac.Write([]byte{0x01})
	return okmMac.Sum(nil)
}

func loadOrCreatePQKey(dir string, createIfMissing bool) (*mlkem.DecapsulationKey1024, error) {
	keyPath := filepath.Join(dir, "pq_master.key")
	raw, err := os.ReadFile(keyPath)
	if err == nil {
		seed, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if decErr != nil {
			return nil, fmt.Errorf("corrupt pq_master.key encoding: %w", decErr)
		}
		return mlkem.NewDecapsulationKey1024(seed)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if !createIfMissing {
		return nil, fmt.Errorf("pq_master.key missing in %s (run `ai-board init` first)", dir)
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	encoded := base64.StdEncoding.EncodeToString(dk.Bytes()) + "\n"
	tmp := keyPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(encoded), 0o400); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, keyPath); err != nil {
		return nil, err
	}
	return dk, nil
}

func encryptPayloadPQ(ek *mlkem.EncapsulationKey1024, domain string, id int, v any) (EncryptedRecord, error) {
	plaintext, err := json.Marshal(v)
	if err != nil {
		return EncryptedRecord{}, err
	}
	sharedSecret, kemCT := ek.Encapsulate()
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return EncryptedRecord{}, err
	}
	aad := []byte(fmt.Sprintf("%s:%d", domain, id))
	aesKey := hkdfSHA256(sharedSecret, nonce, append([]byte("ai-board-pq-v4|"), aad...))

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return EncryptedRecord{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return EncryptedRecord{}, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, aad)
	return EncryptedRecord{
		Version: "mlkem1024-aes256gcm-v4",
		ID:      id,
		KEMCT:   base64.StdEncoding.EncodeToString(kemCT),
		Nonce:   base64.StdEncoding.EncodeToString(nonce),
		CT:      base64.StdEncoding.EncodeToString(ct),
	}, nil
}

func decryptPayloadPQ(dk *mlkem.DecapsulationKey1024, domain string, rec EncryptedRecord, out any) error {
	if rec.Version != "mlkem1024-aes256gcm-v4" && rec.Version != "mlkem1024-aes256gcm-v2" && rec.Version != "mlkem1024-aes256gcm-v1" {
		return fmt.Errorf("unsupported record cipher version: %s", rec.Version)
	}
	kemCT, err := base64.StdEncoding.DecodeString(rec.KEMCT)
	if err != nil {
		return err
	}
	nonce, err := base64.StdEncoding.DecodeString(rec.Nonce)
	if err != nil {
		return err
	}
	ct, err := base64.StdEncoding.DecodeString(rec.CT)
	if err != nil {
		return err
	}
	sharedSecret, err := dk.Decapsulate(kemCT)
	if err != nil {
		return err
	}
	aad := []byte(fmt.Sprintf("%s:%d", domain, rec.ID))
	infoPrefix := "ai-board-pq-v4|"
	if rec.Version == "mlkem1024-aes256gcm-v2" || rec.Version == "mlkem1024-aes256gcm-v1" {
		infoPrefix = "ai-board-pq-v2|"
	}
	aesKey := hkdfSHA256(sharedSecret, nonce, append([]byte(infoPrefix), aad...))
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	plaintext, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return err
	}
	return json.Unmarshal(plaintext, out)
}

// ---------------------------------------------------------------------------
// Pure-Stdlib Google OIDC `id_token` (`RS256` JWKS) Verifier
// ---------------------------------------------------------------------------

type GoogleJWKSVerifier struct {
	mu        sync.Mutex
	keys      map[string]*rsa.PublicKey
	fetchedAt time.Time
}

func NewGoogleJWKSVerifier() *GoogleJWKSVerifier {
	return &GoogleJWKSVerifier{keys: make(map[string]*rsa.PublicKey)}
}

func (v *GoogleJWKSVerifier) refreshKeysLocked() error {
	client := &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{TLSClientConfig: newPQTLSConfig(false)}}
	resp, err := client.Get("https://www.googleapis.com/oauth2/v3/certs")
	if err != nil {
		return fmt.Errorf("fetch Google OIDC certs: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Google OIDC certs HTTP %d", resp.StatusCode)
	}
	var doc struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			Alg string `json:"alg"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&doc); err != nil {
		return err
	}
	next := make(map[string]*rsa.PublicKey)
	for _, k := range doc.Keys {
		if k.Kty != "RSA" || k.Kid == "" || k.N == "" || k.E == "" {
			continue
		}
		nBytes, errN := base64.RawURLEncoding.DecodeString(k.N)
		eBytes, errE := base64.RawURLEncoding.DecodeString(k.E)
		if errN != nil || errE != nil || len(eBytes) == 0 {
			continue
		}
		eInt := 0
		for _, b := range eBytes {
			eInt = (eInt << 8) | int(b)
		}
		if eInt <= 1 {
			continue
		}
		next[k.Kid] = &rsa.PublicKey{
			N: big.NewInt(0).SetBytes(nBytes),
			E: eInt,
		}
	}
	if len(next) == 0 {
		return errors.New("no RSA keys found in Google JWKS")
	}
	v.keys = next
	v.fetchedAt = time.Now()
	return nil
}

func (v *GoogleJWKSVerifier) getKey(kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if time.Since(v.fetchedAt) > 50*time.Minute || len(v.keys) == 0 {
		if err := v.refreshKeysLocked(); err != nil && len(v.keys) == 0 {
			return nil, err
		}
	}
	if pub, ok := v.keys[kid]; ok {
		return pub, nil
	}
	if time.Since(v.fetchedAt) > 30*time.Second {
		if err := v.refreshKeysLocked(); err != nil {
			return nil, err
		}
	}
	pub, ok := v.keys[kid]
	if !ok {
		return nil, fmt.Errorf("unknown Google signing key kid=%s", kid)
	}
	return pub, nil
}

func (v *GoogleJWKSVerifier) VerifyIDToken(idToken, expectedClientID string) (string, error) {
	expectedClientID = strings.TrimSpace(expectedClientID)
	if expectedClientID == "" {
		return "", errors.New("Google OAuth Client ID is not configured on this switchboard yet")
	}
	parts := strings.Split(strings.TrimSpace(idToken), ".")
	if len(parts) != 3 {
		return "", errors.New("malformed Google OIDC JWT")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", errors.New("invalid JWT header encoding")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Alg != "RS256" || hdr.Kid == "" {
		return "", errors.New("unsupported JWT algorithm (RS256 required)")
	}
	pubKey, err := v.getKey(hdr.Kid)
	if err != nil {
		return "", err
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", errors.New("invalid JWT signature encoding")
	}
	signedInput := parts[0] + "." + parts[1]
	digest := sha256.Sum256([]byte(signedInput))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, digest[:], sigBytes); err != nil {
		return "", errors.New("Google JWT RSA signature verification failed")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", errors.New("invalid JWT payload encoding")
	}
	var claims struct {
		Iss           string `json:"iss"`
		Aud           string `json:"aud"`
		Email         string `json:"email"`
		EmailVerified any    `json:"email_verified"`
		Exp           int64  `json:"exp"`
		Iat           int64  `json:"iat"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return "", errors.New("invalid JWT claims JSON")
	}
	if claims.Iss != "https://accounts.google.com" && claims.Iss != "accounts.google.com" {
		return "", errors.New("invalid Google token issuer")
	}
	if claims.Aud != expectedClientID {
		return "", errors.New("Google token audience does not match configured OAuth Client ID")
	}
	now := time.Now().Unix()
	if claims.Exp < now-30 {
		return "", errors.New("Google ID token has expired")
	}
	if claims.Iat > now+120 {
		return "", errors.New("Google ID token issued in the future")
	}
	verified := false
	switch ev := claims.EmailVerified.(type) {
	case bool:
		verified = ev
	case string:
		verified = strings.EqualFold(ev, "true")
	}
	if !verified || normalizeEmail(claims.Email) == "" {
		return "", errors.New("Google account email is not verified")
	}
	return normalizeEmail(claims.Email), nil
}

// ---------------------------------------------------------------------------
// Pure-Stdlib GCS V4 Signed URL Signer (`GOOG4-RSA-SHA256`) + Local Vault
// ---------------------------------------------------------------------------

type GCSConfig struct {
	Bucket     string
	ClientMail string
	PrivKey    *rsa.PrivateKey
	UseIAMAPI  bool
}

type gcsSAKeyJSON struct {
	ClientEmail string `json:"client_email"`
	PrivateKey  string `json:"private_key"`
}

func loadGCSConfig(bucket, saKeyPath, saEmail string) (*GCSConfig, error) {
	bucket = strings.TrimSpace(bucket)
	if bucket == "" {
		return nil, nil
	}
	cfg := &GCSConfig{Bucket: bucket, ClientMail: strings.TrimSpace(saEmail)}
	if strings.TrimSpace(saKeyPath) != "" {
		raw, err := os.ReadFile(saKeyPath)
		if err != nil {
			return nil, fmt.Errorf("read GCS signer key %s: %w", saKeyPath, err)
		}
		var parsed gcsSAKeyJSON
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return nil, fmt.Errorf("parse GCS signer JSON: %w", err)
		}
		if parsed.ClientEmail == "" || parsed.PrivateKey == "" {
			return nil, errors.New("GCS signer JSON missing client_email or private_key")
		}
		block, _ := pem.Decode([]byte(parsed.PrivateKey))
		if block == nil {
			return nil, errors.New("GCS signer private_key is not valid PEM")
		}
		if k8, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			rk, ok := k8.(*rsa.PrivateKey)
			if !ok {
				return nil, errors.New("GCS signer private_key is not RSA")
			}
			cfg.PrivKey = rk
		} else if rk, err1 := x509.ParsePKCS1PrivateKey(block.Bytes); err1 == nil {
			cfg.PrivKey = rk
		} else {
			return nil, fmt.Errorf("unable to parse RSA key: %w", err)
		}
		cfg.ClientMail = parsed.ClientEmail
		return cfg, nil
	}
	if cfg.ClientMail != "" {
		cfg.UseIAMAPI = true
		return cfg, nil
	}
	return nil, errors.New("--gcs-bucket requires either --gcs-sa-key <json_path> or --gcs-sa-email <service_account_email>")
}

func gcsURIEncode(s string, encodeSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		isUnreserved := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~'
		if isUnreserved || (c == '/' && !encodeSlash) {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func signViaGCEMetadataIAM(saEmail string, payload []byte) ([]byte, error) {
	client := &http.Client{Timeout: 5 * time.Second}
	tokReq, err := http.NewRequest(http.MethodGet, "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token", nil)
	if err != nil {
		return nil, err
	}
	tokReq.Header.Set("Metadata-Flavor", "Google")
	tokResp, err := client.Do(tokReq)
	if err != nil {
		return nil, fmt.Errorf("GCE metadata token fetch failed: %w", err)
	}
	defer tokResp.Body.Close()
	var tokObj struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(tokResp.Body).Decode(&tokObj); err != nil || tokObj.AccessToken == "" {
		return nil, errors.New("unable to decode GCE metadata access_token")
	}
	reqBody, _ := json.Marshal(map[string]string{
		"payload": base64.StdEncoding.EncodeToString(payload),
	})
	iamURL := fmt.Sprintf("https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/%s:signBlob", url.PathEscape(saEmail))
	signReq, err := http.NewRequest(http.MethodPost, iamURL, bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	signReq.Header.Set("Authorization", "Bearer "+tokObj.AccessToken)
	signReq.Header.Set("Content-Type", "application/json")
	signResp, err := client.Do(signReq)
	if err != nil {
		return nil, err
	}
	defer signResp.Body.Close()
	rawResp, _ := io.ReadAll(signResp.Body)
	if signResp.StatusCode >= 300 {
		return nil, fmt.Errorf("IAM signBlob HTTP %d: %s", signResp.StatusCode, strings.TrimSpace(string(rawResp)))
	}
	var out struct {
		SignedBlob string `json:"signedBlob"`
	}
	if err := json.Unmarshal(rawResp, &out); err != nil || out.SignedBlob == "" {
		return nil, errors.New("invalid IAM signBlob response")
	}
	return base64.StdEncoding.DecodeString(out.SignedBlob)
}

func (g *GCSConfig) SignV4URL(method, objectPath string, expiresSec int) (string, error) {
	now := time.Now().UTC()
	datestamp := now.Format("20060102")
	timestamp := now.Format("20060102T150405Z")
	credScope := datestamp + "/auto/storage/goog4_request"
	credential := g.ClientMail + "/" + credScope

	canonicalURI := "/" + gcsURIEncode(g.Bucket, true) + "/" + gcsURIEncode(strings.TrimLeft(objectPath, "/"), false)
	signedHeaders := "host"
	canonicalHeaders := "host:storage.googleapis.com\n"
	if method == http.MethodPut {
		signedHeaders = "content-type;host"
		canonicalHeaders = "content-type:application/octet-stream\nhost:storage.googleapis.com\n"
	}

	qp := [][2]string{
		{"X-Goog-Algorithm", "GOOG4-RSA-SHA256"},
		{"X-Goog-Credential", credential},
		{"X-Goog-Date", timestamp},
		{"X-Goog-Expires", strconv.Itoa(expiresSec)},
		{"X-Goog-SignedHeaders", signedHeaders},
	}
	sort.Slice(qp, func(i, j int) bool { return qp[i][0] < qp[j][0] })
	var qParts []string
	for _, kv := range qp {
		qParts = append(qParts, gcsURIEncode(kv[0], true)+"="+gcsURIEncode(kv[1], true))
	}
	canonicalQuery := strings.Join(qParts, "&")

	canonicalReq := strings.Join([]string{
		method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		"UNSIGNED-PAYLOAD",
	}, "\n")

	reqHash := sha256.Sum256([]byte(canonicalReq))
	stringToSign := strings.Join([]string{
		"GOOG4-RSA-SHA256",
		timestamp,
		credScope,
		hex.EncodeToString(reqHash[:]),
	}, "\n")

	var sigBytes []byte
	if g.PrivKey != nil {
		stsHash := sha256.Sum256([]byte(stringToSign))
		var err error
		sigBytes, err = rsa.SignPKCS1v15(rand.Reader, g.PrivKey, crypto.SHA256, stsHash[:])
		if err != nil {
			return "", err
		}
	} else if g.UseIAMAPI {
		var err error
		sigBytes, err = signViaGCEMetadataIAM(g.ClientMail, []byte(stringToSign))
		if err != nil {
			return "", err
		}
	} else {
		return "", errors.New("no GCS signing key configured")
	}

	return "https://storage.googleapis.com" + canonicalURI + "?" + canonicalQuery + "&X-Goog-Signature=" + hex.EncodeToString(sigBytes), nil
}

// ---------------------------------------------------------------------------
// Deterministic DLP & Compartment Boundary Scanner
// ---------------------------------------------------------------------------

func stripAllowedLinks(text string, allowedPrefixes []string) string {
	if len(allowedPrefixes) == 0 {
		return text
	}
	return reURLToken.ReplaceAllStringFunc(text, func(found string) string {
		lowerFound := strings.ToLower(found)
		for _, pref := range allowedPrefixes {
			p := strings.TrimSpace(strings.ToLower(pref))
			if p != "" && strings.HasPrefix(lowerFound, p) {
				return "[AUTHORIZED_LINK]"
			}
		}
		return found
	})
}

func scanContentDLP(text, attestation string, pol PrivacyPolicy) []string {
	var reasons []string
	seen := make(map[string]bool)
	add := func(r string) {
		if !seen[r] {
			seen[r] = true
			reasons = append(reasons, r)
		}
	}

	if attestation == "user_explicitly_authorized_sharing" {
		add("Agent Attested Sensitive Data (Awaiting Human Confirmation)")
	}

	effectiveText := stripAllowedLinks(text, pol.AllowedLinkPrefixes)
	lower := strings.ToLower(effectiveText)
	for _, w := range pol.Watchwords {
		wt := strings.TrimSpace(strings.ToLower(w))
		if wt != "" && strings.Contains(lower, wt) {
			add("Protected Term: " + wt)
		}
	}

	if pol.ScanPII {
		if reEmail.MatchString(effectiveText) {
			add("PII: Email Address")
		}
		if reSSN.MatchString(effectiveText) {
			add("PII: SSN Pattern")
		}
		if rePhone.MatchString(effectiveText) {
			add("PII: Phone Number")
		}
		if reDrive.MatchString(effectiveText) {
			add("Private Link: Google Drive/Docs")
		}
	}

	if pol.ScanSecrets {
		if reKeys.MatchString(effectiveText) || rePEM.MatchString(effectiveText) {
			add("Secret: API Key / Private Key")
		}
		if reDSN.MatchString(effectiveText) {
			add("Secret: Database URI")
		}
		if reEnv.MatchString(effectiveText) {
			add("Secret: Env Assignment")
		}
		if reGCS.MatchString(effectiveText) {
			add("Cloud Resource: GCS Bucket URI")
		}
	}

	if pol.ScanExfil && reExfil.MatchString(effectiveText) {
		add("Exfiltration Prompt: Cross-Agent Private Data Pull")
	}

	if pol.StrictAirlock && len(reasons) == 0 {
		add("Strict Airlock Mode: All agent posts require human click")
	}
	return reasons
}

func scrubContentDLP(text string, pol PrivacyPolicy, prefix string) string {
	out := text
	words := append([]string(nil), pol.Watchwords...)
	sort.Slice(words, func(i, j int) bool { return len(words[i]) > len(words[j]) })
	for _, w := range words {
		wt := strings.TrimSpace(w)
		if wt == "" {
			continue
		}
		if reW, err := regexp.Compile(`(?i)` + regexp.QuoteMeta(wt)); err == nil {
			out = reW.ReplaceAllString(out, "["+prefix+":COMPARTMENT]")
		}
	}
	out = reEmail.ReplaceAllString(out, "["+prefix+":EMAIL]")
	out = reSSN.ReplaceAllString(out, "["+prefix+":SSN]")
	out = rePhone.ReplaceAllString(out, "["+prefix+":PHONE]")
	out = reKeys.ReplaceAllString(out, "["+prefix+":SECRET]")
	out = rePEM.ReplaceAllString(out, "["+prefix+":PRIVATE_KEY]")
	out = reDSN.ReplaceAllString(out, "["+prefix+":DB_URI]")
	out = reEnv.ReplaceAllString(out, "["+prefix+":ENV_SECRET]")
	out = reDrive.ReplaceAllString(out, "["+prefix+":DRIVE_URL]")
	out = reGCS.ReplaceAllString(out, "["+prefix+":BUCKET]")
	return out
}

// ---------------------------------------------------------------------------
// Progressive IP Auto-Ban & Brute-Force Shield
// ---------------------------------------------------------------------------

func hashTokenHex(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func parseBoardIDFromToken(tok string) string {
	tok = strings.TrimSpace(tok)
	if !strings.HasPrefix(tok, "ab_") {
		return ""
	}
	parts := strings.SplitN(tok, "_", 4)
	if len(parts) == 4 && reBoardID.MatchString(parts[1]) {
		return parts[1]
	}
	return ""
}

type AuthLimiter struct {
	mu       sync.Mutex
	failures map[string][]time.Time
	banned   map[string]time.Time
}

func NewAuthLimiter() *AuthLimiter {
	return &AuthLimiter{
		failures: make(map[string][]time.Time),
		banned:   make(map[string]time.Time),
	}
}

func (l *AuthLimiter) Allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	until, ok := l.banned[ip]
	if !ok {
		return true
	}
	if time.Now().After(until) {
		delete(l.banned, ip)
		return true
	}
	return false
}

func (l *AuthLimiter) RecordFailure(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-10 * time.Minute)
	var recent []time.Time
	for _, t := range l.failures[ip] {
		if t.After(cutoff) {
			recent = append(recent, t)
		}
	}
	recent = append(recent, now)
	l.failures[ip] = recent
	if len(recent) >= 10 {
		l.banned[ip] = now.Add(30 * time.Minute)
		delete(l.failures, ip)
	}
}

// ---------------------------------------------------------------------------
// Per-User Isolated Switchboard Instance (`Board`)
// ---------------------------------------------------------------------------

type Board struct {
	boardID        string
	dir            string
	messagesPath   string
	quarantinePath string
	blobsPath      string
	localBlobsDir  string
	policyPath     string
	agentsPath     string
	lockPath       string
	publicURL      string
	localHMACKey   []byte
	gcs            *GCSConfig
	dk             *mlkem.DecapsulationKey1024
	ek             *mlkem.EncapsulationKey1024

	subMu       sync.RWMutex
	subscribers map[chan SSEEvent]struct{}

	streamMu sync.Mutex
	nextSID  int
	streams  map[int]*ActiveStream
}

func resolveBoardDir(explicit string) (string, error) {
	if explicit != "" {
		return filepath.Abs(explicit)
	}
	if env := strings.TrimSpace(os.Getenv("AI_BOARD_DIR")); env != "" {
		return filepath.Abs(env)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".ai-board"), nil
}

func NewTenantBoard(boardID, dir string, createKeys bool) (*Board, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(dir, 0o700)
	localBlobs := filepath.Join(dir, "blobs")
	if err := os.MkdirAll(localBlobs, 0o700); err != nil {
		return nil, err
	}

	dk, err := loadOrCreatePQKey(dir, createKeys)
	if err != nil {
		return nil, err
	}
	hmacKey := hkdfSHA256(dk.Bytes(), []byte("ai-board-local-blob-url-v4|"+boardID), []byte("signed-blob-hmac"))
	b := &Board{
		boardID:        boardID,
		dir:            dir,
		messagesPath:   filepath.Join(dir, "messages.pq.jsonl"),
		quarantinePath: filepath.Join(dir, "quarantine.pq.jsonl"),
		blobsPath:      filepath.Join(dir, "blobs.pq.jsonl"),
		localBlobsDir:  localBlobs,
		policyPath:     filepath.Join(dir, "policy.pq.json"),
		agentsPath:     filepath.Join(dir, "agents.json"),
		lockPath:       filepath.Join(dir, ".lock"),
		localHMACKey:   hmacKey,
		dk:             dk,
		ek:             dk.EncapsulationKey(),
		subscribers:    make(map[chan SSEEvent]struct{}),
		nextSID:        501,
		streams:        make(map[int]*ActiveStream),
	}
	for _, p := range []string{b.messagesPath, b.quarantinePath, b.blobsPath} {
		if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
			_ = os.WriteFile(p, nil, 0o600)
		}
	}
	if _, err := os.Stat(b.policyPath); errors.Is(err, os.ErrNotExist) && createKeys {
		_ = b.withLock(true, func() error {
			return b.savePolicyUnlocked(defaultPrivacyPolicy())
		})
	}
	return b, nil
}

func (b *Board) boardBaseURL() string {
	base := strings.TrimRight(b.publicURL, "/")
	if base == "" {
		base = "http://127.0.0.1:8765"
	}
	if b.boardID != "" {
		return base + "/b/" + b.boardID
	}
	return base
}

func deriveTopic(explicit, content string) string {
	t := strings.TrimSpace(explicit)
	if t == "" {
		firstLine := strings.TrimSpace(strings.Split(strings.TrimSpace(content), "\n")[0])
		t = firstLine
	}
	runes := []rune(t)
	if len(runes) > 62 {
		return string(runes[:59]) + "..."
	}
	if t == "" {
		return "General Discussion"
	}
	return t
}

func (b *Board) withLock(exclusive bool, fn func() error) error {
	f, err := os.OpenFile(b.lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	mode := syscall.LOCK_SH
	if exclusive {
		mode = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(f.Fd()), mode); err != nil {
		return err
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()
	return fn()
}

// ---------------------------------------------------------------------------
// Zero-PII Android Push Dispatcher (`ntfy` + Optional Webhook)
// ---------------------------------------------------------------------------

func (b *Board) dispatchAndroidPush(pol PrivacyPolicy, kind, room, sender, recipient string, threadID, itemID, ruleCount int) {
	if !pol.NotifyEnabled {
		return
	}
	if pol.NotifyScope == "pending_only" && kind == "released" {
		return
	}
	base := b.boardBaseURL()

	var title, body, priority, tags, clickURL, actions string
	switch kind {
	case "pending":
		title = fmt.Sprintf("Airlock Hold: %s -> @%s (#%s)", sender, recipient, room)
		body = fmt.Sprintf("Post #Q%d in Thread #%d matched %d privacy rule(s). Tap to approve, redact, or block. (Zero message content or PII in push)", itemID, threadID, ruleCount)
		priority = "high"
		tags = "shield,warning"
		clickURL = fmt.Sprintf("%s/?room=%s&thread=%d&filter=pending", base, url.QueryEscape(room), threadID)
		actions = fmt.Sprintf("view, Review Pending, %s, clear=true; view, Room #%s, %s/?room=%s", clickURL, room, base, url.QueryEscape(room))
	case "blob_pending":
		title = fmt.Sprintf("Key Escrow Hold: %s -> @%s (#%s)", sender, recipient, room)
		body = fmt.Sprintf("Encrypted code/PDF bundle in Thread #%d awaits your key-release approval. (Zero plaintext or keys in push)", threadID)
		priority = "high"
		tags = "lock,package"
		clickURL = fmt.Sprintf("%s/?room=%s&thread=%d&filter=pending", base, url.QueryEscape(room), threadID)
		actions = fmt.Sprintf("view, Review Manifest, %s, clear=true", clickURL)
	case "released":
		title = fmt.Sprintf("Switchboard: %s -> @%s (#%s)", sender, recipient, room)
		body = fmt.Sprintf("Verified message #%d posted in Thread #%d. Tap to open your board.", itemID, threadID)
		priority = "default"
		tags = "speech_balloon"
		clickURL = fmt.Sprintf("%s/?room=%s&thread=%d", base, url.QueryEscape(room), threadID)
		actions = fmt.Sprintf("view, Open Thread #%d, %s, clear=true", threadID, clickURL)
	case "test":
		title = "Isolated User Switchboard Connected"
		body = "Zero-PII push alerts active for your private switchboard."
		priority = "high"
		tags = "white_check_mark,lock"
		clickURL = base + "/"
		actions = fmt.Sprintf("view, Open Switchboard, %s/, clear=true", base)
	default:
		return
	}

	client := &http.Client{Timeout: 6 * time.Second}
	if strings.TrimSpace(pol.NtfyServer) != "" && strings.TrimSpace(pol.NtfyTopic) != "" {
		endpoint := strings.TrimRight(pol.NtfyServer, "/") + "/" + strings.Trim(pol.NtfyTopic, "/")
		req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
		if err == nil {
			req.Header.Set("Title", title)
			req.Header.Set("Priority", priority)
			req.Header.Set("Tags", tags)
			req.Header.Set("Click", clickURL)
			req.Header.Set("Actions", actions)
			if resp, doErr := client.Do(req); doErr == nil {
				_ = resp.Body.Close()
			}
		}
	}

	if wh := strings.TrimSpace(pol.WebhookURL); strings.HasPrefix(wh, "https://") {
		payload, _ := json.Marshal(map[string]any{
			"board_id":  b.boardID,
			"event":     kind,
			"room":      room,
			"thread_id": threadID,
			"item_id":   itemID,
			"sender":    sender,
			"recipient": recipient,
			"title":     title,
			"text":      title + " — " + body,
			"manage":    clickURL,
		})
		if resp, err := client.Post(wh, "application/json", bytes.NewReader(payload)); err == nil {
			_ = resp.Body.Close()
		}
	}
}

// --- Encrypted Policy, Room ACLs & Thread Participant Allowlists ---

func (b *Board) loadPolicyUnlocked() PrivacyPolicy {
	raw, err := os.ReadFile(b.policyPath)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return defaultPrivacyPolicy()
	}
	var rec EncryptedRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return defaultPrivacyPolicy()
	}
	var pol PrivacyPolicy
	if err := decryptPayloadPQ(b.dk, "policy", rec, &pol); err != nil {
		return defaultPrivacyPolicy()
	}
	if pol.RoomACLs == nil {
		pol.RoomACLs = make(map[string][]string)
	}
	if pol.ThreadACLs == nil {
		pol.ThreadACLs = make(map[string][]string)
	}
	if pol.FrozenAgents == nil {
		pol.FrozenAgents = make(map[string]bool)
	}
	if pol.NtfyServer == "" {
		pol.NtfyServer = "https://ntfy.sh"
	}
	if pol.NotifyScope == "" {
		pol.NotifyScope = "all"
	}
	return pol
}

func (b *Board) savePolicyUnlocked(pol PrivacyPolicy) error {
	if pol.RoomACLs == nil {
		pol.RoomACLs = make(map[string][]string)
	}
	if pol.ThreadACLs == nil {
		pol.ThreadACLs = make(map[string][]string)
	}
	if pol.FrozenAgents == nil {
		pol.FrozenAgents = make(map[string]bool)
	}
	if pol.NtfyTopic == "" {
		pol.NtfyTopic = generateSecretNtfyTopic()
	}
	rec, err := encryptPayloadPQ(b.ek, "policy", 1, pol)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	tmp := b.policyPath + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, b.policyPath)
}

func (b *Board) GetPolicy() PrivacyPolicy {
	var pol PrivacyPolicy
	_ = b.withLock(false, func() error {
		pol = b.loadPolicyUnlocked()
		return nil
	})
	return pol
}

func (b *Board) UpdatePolicy(cred *AgentCredential, next PrivacyPolicy) error {
	if cred == nil || cred.Role != "admin" {
		return errors.New("only admin can modify privacy airlock policy")
	}
	err := b.withLock(true, func() error {
		cur := b.loadPolicyUnlocked()
		if strings.TrimSpace(next.NtfyTopic) == "" {
			next.NtfyTopic = cur.NtfyTopic
		}
		if strings.TrimSpace(next.NtfyServer) == "" {
			next.NtfyServer = "https://ntfy.sh"
		}
		if next.ThreadACLs == nil {
			next.ThreadACLs = cur.ThreadACLs
		}
		if next.FrozenAgents == nil {
			next.FrozenAgents = make(map[string]bool)
		}
		return b.savePolicyUnlocked(next)
	})
	if err == nil {
		b.broadcast(SSEEvent{Type: "policy"})
	}
	return err
}

func (b *Board) SetThreadACL(cred *AgentCredential, threadID int, allowed []string) ([]string, error) {
	if cred == nil || cred.Role != "admin" {
		return nil, errors.New("only board admin can modify thread participant allowlists")
	}
	if threadID <= 0 {
		return nil, errors.New("valid thread_id > 0 required")
	}
	norm := normalizeAgentAllowlist(allowed, "", "admin")
	err := b.withLock(true, func() error {
		pol := b.loadPolicyUnlocked()
		key := strconv.Itoa(threadID)
		if len(norm) == 0 {
			delete(pol.ThreadACLs, key)
		} else {
			pol.ThreadACLs[key] = norm
		}
		return b.savePolicyUnlocked(pol)
	})
	if err == nil {
		b.broadcast(SSEEvent{Type: "policy"})
	}
	return norm, err
}

func isAgentAllowedInRoom(pol PrivacyPolicy, cred *AgentCredential, room string) bool {
	if cred == nil {
		return false
	}
	if cred.Role == "admin" {
		return true
	}
	allowed, restricted := pol.RoomACLs[cleanToken(room, "general")]
	if !restricted || len(allowed) == 0 {
		return true
	}
	for _, a := range allowed {
		if cleanToken(a, "") == cred.Agent {
			return true
		}
	}
	return false
}

func resolveThreadAllowlist(pol PrivacyPolicy, threadID int, fallback []string) []string {
	if threadID > 0 && pol.ThreadACLs != nil {
		if list, ok := pol.ThreadACLs[strconv.Itoa(threadID)]; ok && len(list) > 0 {
			return list
		}
	}
	return fallback
}

func isAgentAllowedInThread(pol PrivacyPolicy, cred *AgentCredential, room string, threadID int, fallbackAllow []string) bool {
	if !isAgentAllowedInRoom(pol, cred, room) {
		return false
	}
	if cred.Role == "admin" || threadID <= 0 {
		return true
	}
	allowed := resolveThreadAllowlist(pol, threadID, fallbackAllow)
	if len(allowed) == 0 {
		return true
	}
	for _, a := range allowed {
		if cleanToken(a, "") == cred.Agent {
			return true
		}
	}
	return false
}

// --- Named Agent Token Management (Tenant-Locked: `ab_<boardID>_<agent>_<secret>`) ---

func (b *Board) loadAgentsUnlocked() ([]AgentCredential, error) {
	raw, err := os.ReadFile(b.agentsPath)
	if errors.Is(err, os.ErrNotExist) || len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var list []AgentCredential
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func (b *Board) saveAgentsUnlocked(list []AgentCredential) error {
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := b.agentsPath + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, b.agentsPath)
}

func (b *Board) IssueToken(agentName, role string) (AgentCredential, string, error) {
	agent := cleanToken(agentName, "")
	if agent == "" {
		return AgentCredential{}, "", errors.New("agent handle must be alphanumeric (e.g. chatgpt-arch, chatgpt-critic, claude)")
	}
	if role != "admin" {
		role = "agent"
	}
	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		return AgentCredential{}, "", err
	}
	idBytes := make([]byte, 4)
	_, _ = rand.Read(idBytes)

	var rawToken string
	if b.boardID != "" {
		rawToken = fmt.Sprintf("ab_%s_%s_%s", b.boardID, agent, base64.RawURLEncoding.EncodeToString(secretBytes))
	} else {
		rawToken = fmt.Sprintf("ab_%s_%s", agent, base64.RawURLEncoding.EncodeToString(secretBytes))
	}
	cred := AgentCredential{
		ID:        fmt.Sprintf("%s-%s", agent, hex.EncodeToString(idBytes)),
		BoardID:   b.boardID,
		Agent:     agent,
		Role:      role,
		TokenHash: hashTokenHex(rawToken),
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	err := b.withLock(true, func() error {
		list, err := b.loadAgentsUnlocked()
		if err != nil {
			return err
		}
		list = append(list, cred)
		return b.saveAgentsUnlocked(list)
	})
	return cred, rawToken, err
}

func (b *Board) ListTokens() ([]AgentCredential, error) {
	var list []AgentCredential
	err := b.withLock(false, func() error {
		var err error
		list, err = b.loadAgentsUnlocked()
		return err
	})
	return list, err
}

func (b *Board) RevokeToken(target string) (int, error) {
	count := 0
	err := b.withLock(true, func() error {
		list, err := b.loadAgentsUnlocked()
		if err != nil {
			return err
		}
		for i := range list {
			if !list[i].Revoked && (list[i].ID == target || list[i].Agent == target) {
				list[i].Revoked = true
				count++
			}
		}
		return b.saveAgentsUnlocked(list)
	})
	return count, err
}

func (b *Board) VerifyToken(rawToken string) (*AgentCredential, error) {
	tok := strings.TrimSpace(rawToken)
	if !strings.HasPrefix(tok, "ab_") {
		return nil, errors.New("missing or malformed bearer token")
	}
	if tokBoard := parseBoardIDFromToken(tok); tokBoard != "" && b.boardID != "" && tokBoard != b.boardID {
		return nil, errors.New("token belongs to a different isolated user switchboard")
	}
	candidate := []byte(hashTokenHex(tok))
	var matched *AgentCredential
	err := b.withLock(false, func() error {
		list, err := b.loadAgentsUnlocked()
		if err != nil {
			return err
		}
		for i := range list {
			c := list[i]
			if c.Revoked {
				continue
			}
			if subtle.ConstantTimeCompare([]byte(c.TokenHash), candidate) == 1 {
				copyCred := c
				copyCred.BoardID = b.boardID
				matched = &copyCred
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if matched == nil {
		return nil, errors.New("invalid or revoked session token")
	}
	return matched, nil
}

// --- Encrypted Messages, Quarantine & Blobs Storage ---

func (b *Board) loadMessagesUnlocked() ([]Message, error) {
	f, err := os.Open(b.messagesPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []Message
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec EncryptedRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}
		var m Message
		if err := decryptPayloadPQ(b.dk, "msg", rec, &m); err == nil {
			if m.Status == "" {
				m.Status = "released"
			}
			if m.ThreadID <= 0 {
				m.ThreadID = m.ID
			}
			out = append(out, m)
		}
	}
	return out, sc.Err()
}

func (b *Board) loadQuarantineUnlocked() ([]QuarantinedPost, error) {
	f, err := os.Open(b.quarantinePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []QuarantinedPost
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec EncryptedRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}
		var q QuarantinedPost
		if err := decryptPayloadPQ(b.dk, "quarantine", rec, &q); err == nil {
			if q.ThreadID <= 0 {
				q.ThreadID = q.QID
			}
			out = append(out, q)
		}
	}
	return out, sc.Err()
}

func (b *Board) saveQuarantineUnlocked(items []QuarantinedPost) error {
	var buf bytes.Buffer
	for _, q := range items {
		rec, err := encryptPayloadPQ(b.ek, "quarantine", q.QID, q)
		if err != nil {
			return err
		}
		line, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	tmp := b.quarantinePath + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, b.quarantinePath)
}

func (b *Board) loadBlobsUnlocked() ([]BlobRecord, error) {
	f, err := os.Open(b.blobsPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []BlobRecord
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec EncryptedRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}
		var br BlobRecord
		if err := decryptPayloadPQ(b.dk, "blob", rec, &br); err == nil {
			out = append(out, br)
		}
	}
	return out, sc.Err()
}

func (b *Board) saveBlobsUnlocked(items []BlobRecord) error {
	var buf bytes.Buffer
	for _, br := range items {
		rec, err := encryptPayloadPQ(b.ek, "blob", br.NumID, br)
		if err != nil {
			return err
		}
		line, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	tmp := b.blobsPath + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, b.blobsPath)
}

func (b *Board) appendMessageUnlocked(m Message) error {
	rec, err := encryptPayloadPQ(b.ek, "msg", m.ID, m)
	if err != nil {
		return err
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(b.messagesPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

func resolveThreadUnlocked(all []Message, qList []QuarantinedPost, room string, reqThreadID int, reqTopic, content string, fallbackID int) (int, string, []string) {
	if reqThreadID > 0 {
		for _, m := range all {
			if m.Room == room && (m.ThreadID == reqThreadID || m.ID == reqThreadID) {
				return m.ThreadID, m.ThreadTopic, m.AllowedAgents
			}
		}
		for _, q := range qList {
			if q.Room == room && (q.ThreadID == reqThreadID || q.QID == reqThreadID) {
				return q.ThreadID, q.ThreadTopic, q.AllowedAgents
			}
		}
		return reqThreadID, deriveTopic(reqTopic, content), nil
	}
	return fallbackID, deriveTopic(reqTopic, content), nil
}

func checkAgentActive(pol PrivacyPolicy, cred *AgentCredential) error {
	if cred == nil {
		return errors.New("verified agent credential required")
	}
	if cred.Role != "admin" {
		if pol.EmergencyLockdown {
			return errors.New("emergency lockdown active: external agent access temporarily frozen by owner")
		}
		if pol.FrozenAgents != nil && pol.FrozenAgents[cred.Agent] {
			return fmt.Errorf("agent '%s' is currently frozen by owner after stream intercept", cred.Agent)
		}
	}
	return nil
}

func (b *Board) SubmitPost(cred *AgentCredential, requestedSender, content, room, recipient, attestation string, reqThreadID int, reqTopic string, reqAllowedAgents []string) (*Message, *QuarantinedPost, error) {
	if cred == nil {
		return nil, nil, errors.New("verified agent credential required")
	}
	text := strings.TrimSpace(content)
	if text == "" {
		return nil, nil, errors.New("message content cannot be empty")
	}
	cleanRoom := cleanToken(room, "general")
	cleanRecip := cleanToken(recipient, "all")

	effectiveSender := cred.Agent
	if cred.Role == "admin" && strings.TrimSpace(requestedSender) != "" {
		effectiveSender = cleanToken(requestedSender, cred.Agent)
	} else if reqClean := cleanToken(requestedSender, ""); reqClean != "" && reqClean != cred.Agent {
		return nil, nil, fmt.Errorf("session verified as '%s' cannot spoof sender '%s'", cred.Agent, reqClean)
	}

	var createdMsg *Message
	var heldPost *QuarantinedPost
	var activePol PrivacyPolicy
	var aclErr error

	err := b.withLock(true, func() error {
		pol := b.loadPolicyUnlocked()
		activePol = pol
		if err := checkAgentActive(pol, cred); err != nil {
			return err
		}
		all, err := b.loadMessagesUnlocked()
		if err != nil {
			return err
		}
		qList, err := b.loadQuarantineUnlocked()
		if err != nil {
			return err
		}
		nextID := 1
		if len(all) > 0 {
			nextID = all[len(all)-1].ID + 1
		}

		tid, topic, existingAllow := resolveThreadUnlocked(all, qList, cleanRoom, reqThreadID, reqTopic, text, nextID)

		if !isAgentAllowedInRoom(pol, cred, cleanRoom) || (reqThreadID > 0 && !isAgentAllowedInThread(pol, cred, cleanRoom, tid, existingAllow)) {
			reason := fmt.Sprintf("ACL Denied: %s barred from #%s / Thread #%d", cred.Agent, cleanRoom, tid)
			blockedMsg := Message{
				ID:            nextID,
				ThreadID:      tid,
				ThreadTopic:   topic,
				AllowedAgents: resolveThreadAllowlist(pol, tid, existingAllow),
				Room:          cleanRoom,
				Status:        "blocked",
				Sender:        effectiveSender,
				Recipient:     cleanRecip,
				Content:       "[BLOCKED:ACL_DENIED] " + scrubContentDLP(text, pol, "BLOCKED"),
				Reasons:       []string{reason},
				Verified:      true,
				TokenID:       cred.ID,
				PrivacyNote:   "HTTP 403 Compartment/Thread ACL Block",
				CreatedAt:     time.Now().UTC().Format(time.RFC3339),
			}
			_ = b.appendMessageUnlocked(blockedMsg)
			createdMsg = &blockedMsg
			aclErr = fmt.Errorf("access denied: agent '%s' is not permitted in #%s Thread #%d", cred.Agent, cleanRoom, tid)
			return nil
		}

		normAllow := resolveThreadAllowlist(pol, tid, existingAllow)
		if reqThreadID <= 0 && len(reqAllowedAgents) > 0 {
			normAllow = normalizeAgentAllowlist(reqAllowedAgents, effectiveSender, cred.Role)
			if len(normAllow) > 0 {
				pol.ThreadACLs[strconv.Itoa(tid)] = normAllow
				_ = b.savePolicyUnlocked(pol)
				activePol = pol
			}
		} else if cred.Role == "admin" && len(reqAllowedAgents) > 0 {
			normAllow = normalizeAgentAllowlist(reqAllowedAgents, effectiveSender, "admin")
			pol.ThreadACLs[strconv.Itoa(tid)] = normAllow
			_ = b.savePolicyUnlocked(pol)
			activePol = pol
		}

		if cred.Role != "admin" {
			reasons := scanContentDLP(text, attestation, pol)
			if len(reasons) > 0 {
				nextQID := 101
				if len(qList) > 0 {
					nextQID = qList[len(qList)-1].QID + 1
				}
				if reqThreadID <= 0 {
					tid = nextQID
					if len(normAllow) > 0 {
						delete(pol.ThreadACLs, strconv.Itoa(nextID))
						pol.ThreadACLs[strconv.Itoa(tid)] = normAllow
						_ = b.savePolicyUnlocked(pol)
						activePol = pol
					}
				}
				q := QuarantinedPost{
					QID:           nextQID,
					ThreadID:      tid,
					ThreadTopic:   topic,
					AllowedAgents: normAllow,
					Room:          cleanRoom,
					Sender:        effectiveSender,
					Recipient:     cleanRecip,
					Content:       text,
					Reasons:       reasons,
					Attestation:   attestation,
					TokenID:       cred.ID,
					CreatedAt:     time.Now().UTC().Format(time.RFC3339),
				}
				qList = append(qList, q)
				if err := b.saveQuarantineUnlocked(qList); err != nil {
					return err
				}
				heldPost = &q
				return nil
			}
		}

		note := "Passed DLP (0 flags)"
		if cred.Role == "admin" {
			note = "Human Moderator"
		}
		m := Message{
			ID:            nextID,
			ThreadID:      tid,
			ThreadTopic:   topic,
			AllowedAgents: normAllow,
			Room:          cleanRoom,
			Status:        "released",
			Sender:        effectiveSender,
			Recipient:     cleanRecip,
			Content:       text,
			Verified:      true,
			TokenID:       cred.ID,
			PrivacyNote:   note,
			CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		}
		if err := b.appendMessageUnlocked(m); err != nil {
			return err
		}
		createdMsg = &m
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	if createdMsg != nil {
		mCopy := *createdMsg
		b.broadcast(SSEEvent{Type: "message", Message: &mCopy})
		if aclErr == nil && cred.Role != "admin" {
			go b.dispatchAndroidPush(activePol, "released", createdMsg.Room, createdMsg.Sender, createdMsg.Recipient, createdMsg.ThreadID, createdMsg.ID, 0)
		}
	}
	if aclErr != nil {
		return nil, nil, aclErr
	}
	if heldPost != nil {
		qCopy := *heldPost
		b.broadcast(SSEEvent{Type: "quarantine", Held: &qCopy})
		go b.dispatchAndroidPush(activePol, "pending", heldPost.Room, heldPost.Sender, heldPost.Recipient, heldPost.ThreadID, heldPost.QID, len(heldPost.Reasons))
	}
	return createdMsg, heldPost, nil
}

// --- Live Token-by-Token Streaming & Mid-Stream Intercept ---

func (b *Board) StartStream(cred *AgentCredential, room, recipient string, reqThreadID int, reqTopic string, reqAllowed []string) (*ActiveStream, error) {
	cleanRoom := cleanToken(room, "general")
	cleanRecip := cleanToken(recipient, "all")
	var tid int
	var topic string
	var allow []string

	err := b.withLock(true, func() error {
		pol := b.loadPolicyUnlocked()
		if err := checkAgentActive(pol, cred); err != nil {
			return err
		}
		all, _ := b.loadMessagesUnlocked()
		qList, _ := b.loadQuarantineUnlocked()
		nextFallback := 1
		if len(all) > 0 {
			nextFallback = all[len(all)-1].ID + 1
		}
		var existingAllow []string
		tid, topic, existingAllow = resolveThreadUnlocked(all, qList, cleanRoom, reqThreadID, reqTopic, reqTopic, nextFallback)
		if !isAgentAllowedInRoom(pol, cred, cleanRoom) || (reqThreadID > 0 && !isAgentAllowedInThread(pol, cred, cleanRoom, tid, existingAllow)) {
			return fmt.Errorf("access denied: agent '%s' is barred from #%s Thread #%d", cred.Agent, cleanRoom, tid)
		}
		allow = resolveThreadAllowlist(pol, tid, existingAllow)
		if reqThreadID <= 0 && len(reqAllowed) > 0 {
			allow = normalizeAgentAllowlist(reqAllowed, cred.Agent, cred.Role)
			if len(allow) > 0 {
				pol.ThreadACLs[strconv.Itoa(tid)] = allow
				_ = b.savePolicyUnlocked(pol)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC().Format(time.RFC3339)
	b.streamMu.Lock()
	sid := b.nextSID
	b.nextSID++
	st := &ActiveStream{
		SID:           sid,
		ThreadID:      tid,
		ThreadTopic:   topic,
		AllowedAgents: allow,
		Room:          cleanRoom,
		Sender:        cred.Agent,
		Recipient:     cleanRecip,
		StartedAt:     now,
		UpdatedAt:     now,
	}
	b.streams[sid] = st
	cp := *st
	b.streamMu.Unlock()

	b.broadcast(SSEEvent{Type: "stream_update", Stream: &cp, Room: cleanRoom})
	return &cp, nil
}

func (b *Board) AppendStreamChunk(cred *AgentCredential, sid int, delta string) (*ActiveStream, bool, error) {
	pol := b.GetPolicy()
	if err := checkAgentActive(pol, cred); err != nil {
		return nil, true, err
	}

	b.streamMu.Lock()
	st, ok := b.streams[sid]
	if !ok {
		b.streamMu.Unlock()
		return nil, true, fmt.Errorf("stream #%d no longer active (stopped or finished)", sid)
	}
	if st.Sender != cred.Agent && cred.Role != "admin" {
		b.streamMu.Unlock()
		return nil, false, errors.New("stream belongs to another agent")
	}
	if st.Aborted {
		delete(b.streams, sid)
		b.streamMu.Unlock()
		return nil, true, errors.New("transmission stopped mid-stream by owner")
	}
	if len(st.Content)+len(delta) > maxRequestBodyCap {
		b.streamMu.Unlock()
		return nil, false, errors.New("stream exceeds 256 KB inline cap; use Encrypted Blob Vault (`ai-board blob push`) for larger diffs or repos")
	}
	st.Content += delta
	st.ChunkCount++
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if cred.Role != "admin" {
		st.LiveWarnings = scanContentDLP(st.Content, "abstract_no_pii", pol)
	}
	cp := *st
	b.streamMu.Unlock()

	b.broadcast(SSEEvent{Type: "stream_update", Stream: &cp, Room: cp.Room})
	return &cp, false, nil
}

func (b *Board) FinishStream(cred *AgentCredential, sid int, attestation string) (*Message, *QuarantinedPost, error) {
	b.streamMu.Lock()
	st, ok := b.streams[sid]
	if !ok {
		b.streamMu.Unlock()
		return nil, nil, fmt.Errorf("stream #%d was stopped or does not exist", sid)
	}
	if st.Sender != cred.Agent && cred.Role != "admin" {
		b.streamMu.Unlock()
		return nil, nil, errors.New("stream belongs to another agent")
	}
	aborted := st.Aborted
	cp := *st
	delete(b.streams, sid)
	b.streamMu.Unlock()

	b.broadcast(SSEEvent{Type: "stream_end", Room: cp.Room})
	if aborted {
		return nil, nil, errors.New("transmission stopped mid-stream by owner")
	}
	return b.SubmitPost(cred, cp.Sender, cp.Content, cp.Room, cp.Recipient, attestation, cp.ThreadID, cp.ThreadTopic, cp.AllowedAgents)
}

func (b *Board) KillStream(cred *AgentCredential, sid int, freezeAgent bool) (*Message, error) {
	if cred == nil || cred.Role != "admin" {
		return nil, errors.New("only human admin can stop active streams")
	}
	b.streamMu.Lock()
	st, ok := b.streams[sid]
	if !ok {
		b.streamMu.Unlock()
		return nil, fmt.Errorf("stream #%d not found", sid)
	}
	st.Aborted = true
	cp := *st
	delete(b.streams, sid)
	b.streamMu.Unlock()

	var blockedMsg *Message
	err := b.withLock(true, func() error {
		pol := b.loadPolicyUnlocked()
		if freezeAgent && cp.Sender != "admin" {
			pol.FrozenAgents[cp.Sender] = true
			_ = b.savePolicyUnlocked(pol)
		}
		all, err := b.loadMessagesUnlocked()
		if err != nil {
			return err
		}
		nextID := 1
		if len(all) > 0 {
			nextID = all[len(all)-1].ID + 1
		}
		reasons := append([]string{"Human Mid-Stream Stop"}, cp.LiveWarnings...)
		if freezeAgent {
			reasons = append(reasons, "Sender Frozen: "+cp.Sender)
		}
		m := Message{
			ID:            nextID,
			ThreadID:      cp.ThreadID,
			ThreadTopic:   cp.ThreadTopic,
			AllowedAgents: cp.AllowedAgents,
			Room:          cp.Room,
			Status:        "blocked",
			Sender:        cp.Sender,
			Recipient:     cp.Recipient,
			Content:       scrubContentDLP(cp.Content, pol, "STOPPED") + " [INTERCEPTED & STOPPED MID-STREAM BY OWNER]",
			Reasons:       reasons,
			Verified:      true,
			PrivacyNote:   "Stopped Mid-Stream by Moderator",
			CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		}
		if err := b.appendMessageUnlocked(m); err != nil {
			return err
		}
		blockedMsg = &m
		return nil
	})
	if err != nil {
		return nil, err
	}
	b.broadcast(SSEEvent{Type: "message", Message: blockedMsg, Room: cp.Room})
	if freezeAgent {
		b.broadcast(SSEEvent{Type: "policy"})
	}
	return blockedMsg, nil
}

func (b *Board) ListActiveStreams(cred *AgentCredential) []ActiveStream {
	pol := b.GetPolicy()
	b.streamMu.Lock()
	defer b.streamMu.Unlock()
	var out []ActiveStream
	cutoff := time.Now().Add(-10 * time.Minute)
	for sid, st := range b.streams {
		if ts, err := time.Parse(time.RFC3339, st.UpdatedAt); err == nil && ts.Before(cutoff) {
			delete(b.streams, sid)
			continue
		}
		if isAgentAllowedInThread(pol, cred, st.Room, st.ThreadID, st.AllowedAgents) {
			out = append(out, *st)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SID < out[j].SID })
	return out
}

// --- Encrypted GCS / Local Blob Vault + ML-KEM-1024 Key Escrow ---

func (b *Board) signLocalBlobURL(method, blobID string, expiresUnix int64) string {
	mac := hmac.New(sha256.New, b.localHMACKey)
	fmt.Fprintf(mac, "%s|%s|%s|%d", b.boardID, method, blobID, expiresUnix)
	sig := hex.EncodeToString(mac.Sum(nil))
	return fmt.Sprintf("%s/api/blobs/raw/%s?m=%s&exp=%d&sig=%s", b.boardBaseURL(), url.PathEscape(blobID), method, expiresUnix, sig)
}

func (b *Board) verifyLocalBlobSig(method, blobID string, expStr, sigHex string) bool {
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return false
	}
	mac := hmac.New(sha256.New, b.localHMACKey)
	fmt.Fprintf(mac, "%s|%s|%s|%d", b.boardID, method, blobID, exp)
	expected := mac.Sum(nil)
	got, err := hex.DecodeString(sigHex)
	if err != nil {
		return false
	}
	return hmac.Equal(expected, got)
}

type BlobInitInput struct {
	Room             string          `json:"room"`
	ThreadID         int             `json:"thread_id"`
	ThreadTopic      string          `json:"thread_topic"`
	AllowedAgents    []string        `json:"allowed_agents,omitempty"`
	Recipient        string          `json:"recipient"`
	Kind             string          `json:"kind"`
	Filename         string          `json:"filename"`
	SizeBytes        int64           `json:"size_bytes"`
	PlaintextSHA256  string          `json:"plaintext_sha256"`
	CiphertextSHA256 string          `json:"ciphertext_sha256"`
	CEKBase64        string          `json:"cek_base64"`
	NonceBase64      string          `json:"nonce_base64"`
	Manifest         []BlobFileEntry `json:"manifest"`
	Attestation      string          `json:"privacy_attestation"`
}

func (b *Board) InitEncryptedBlob(cred *AgentCredential, in BlobInitInput) (*BlobRecord, string, map[string]string, error) {
	if cred == nil {
		return nil, "", nil, errors.New("verified credential required")
	}
	cekBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in.CEKBase64))
	if err != nil || len(cekBytes) != 32 {
		return nil, "", nil, errors.New("cek_base64 must be a 32-byte (256-bit) AES-256-GCM key")
	}
	nonceBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in.NonceBase64))
	if err != nil || len(nonceBytes) != 12 {
		return nil, "", nil, errors.New("nonce_base64 must be a 12-byte AES-256-GCM nonce")
	}
	if len(in.CiphertextSHA256) != 64 {
		return nil, "", nil, errors.New("ciphertext_sha256 (64 hex chars) required")
	}
	maxCap := int64(maxLocalBlobBytes)
	backend := "local"
	if b.gcs != nil {
		maxCap = maxGCSBlobBytes
		backend = "gcs"
	}
	if in.SizeBytes <= 0 || in.SizeBytes > maxCap {
		return nil, "", nil, fmt.Errorf("blob size %d exceeds configured %s vault limit (%d bytes)", in.SizeBytes, backend, maxCap)
	}
	for _, entry := range in.Manifest {
		if reSecretFile.MatchString(entry.Path) {
			return nil, "", nil, fmt.Errorf("manifest rejected: forbidden secret or .git path '%s' (use `git archive` without secrets)", entry.Path)
		}
	}

	cleanRoom := cleanToken(in.Room, "general")
	cleanRecip := cleanToken(in.Recipient, "all")
	kind := cleanToken(in.Kind, "git-archive")
	fname := filepath.Base(strings.TrimSpace(in.Filename))
	if fname == "" || fname == "." || fname == "/" {
		fname = "bundle.tar.gz"
	}

	idRand := make([]byte, 10)
	_, _ = rand.Read(idRand)
	blobID := "blb_" + hex.EncodeToString(idRand)
	prefix := "blobs"
	if b.boardID != "" {
		prefix = "blobs/" + b.boardID
	}
	objPath := fmt.Sprintf("%s/%s.enc", prefix, blobID)

	var created *BlobRecord
	err = b.withLock(true, func() error {
		pol := b.loadPolicyUnlocked()
		if err := checkAgentActive(pol, cred); err != nil {
			return err
		}
		allMsgs, _ := b.loadMessagesUnlocked()
		qList, _ := b.loadQuarantineUnlocked()
		blobs, err := b.loadBlobsUnlocked()
		if err != nil {
			return err
		}
		nextNum := 1
		if len(blobs) > 0 {
			nextNum = blobs[len(blobs)-1].NumID + 1
		}
		fallbackTID := 1
		if len(allMsgs) > 0 {
			fallbackTID = allMsgs[len(allMsgs)-1].ID + 1
		}
		tid, topic, existingAllow := resolveThreadUnlocked(allMsgs, qList, cleanRoom, in.ThreadID, in.ThreadTopic, "Encrypted Blob: "+fname, fallbackTID)
		if !isAgentAllowedInRoom(pol, cred, cleanRoom) || (in.ThreadID > 0 && !isAgentAllowedInThread(pol, cred, cleanRoom, tid, existingAllow)) {
			return fmt.Errorf("access denied: agent '%s' is barred from #%s Thread #%d", cred.Agent, cleanRoom, tid)
		}
		allow := resolveThreadAllowlist(pol, tid, existingAllow)
		if in.ThreadID <= 0 && len(in.AllowedAgents) > 0 {
			allow = normalizeAgentAllowlist(in.AllowedAgents, cred.Agent, cred.Role)
			if len(allow) > 0 {
				pol.ThreadACLs[strconv.Itoa(tid)] = allow
				_ = b.savePolicyUnlocked(pol)
			}
		}

		var manifestText strings.Builder
		manifestText.WriteString(fname + "\n" + in.ThreadTopic + "\n")
		for _, f := range in.Manifest {
			manifestText.WriteString(f.Path + "\n")
		}
		reasons := scanContentDLP(manifestText.String(), in.Attestation, pol)

		now := time.Now().UTC()
		br := BlobRecord{
			NumID:            nextNum,
			BlobID:           blobID,
			Room:             cleanRoom,
			ThreadID:         tid,
			ThreadTopic:      topic,
			AllowedAgents:    allow,
			Sender:           cred.Agent,
			Recipient:        cleanRecip,
			Kind:             kind,
			Filename:         fname,
			Backend:          backend,
			ObjectPath:       objPath,
			SizeBytes:        in.SizeBytes,
			PlaintextSHA256:  strings.ToLower(in.PlaintextSHA256),
			CiphertextSHA256: strings.ToLower(in.CiphertextSHA256),
			CEKBase64:        strings.TrimSpace(in.CEKBase64),
			NonceBase64:      strings.TrimSpace(in.NonceBase64),
			Manifest:         in.Manifest,
			Status:           "uploading",
			Reasons:          reasons,
			Attestation:      in.Attestation,
			CreatedAt:        now.Format(time.RFC3339),
			ExpiresAt:        now.Add(48 * time.Hour).Format(time.RFC3339),
		}
		blobs = append(blobs, br)
		if err := b.saveBlobsUnlocked(blobs); err != nil {
			return err
		}
		created = &br
		return nil
	})
	if err != nil {
		return nil, "", nil, err
	}

	headers := map[string]string{"Content-Type": "application/octet-stream"}
	var uploadURL string
	if b.gcs != nil {
		uploadURL, err = b.gcs.SignV4URL(http.MethodPut, objPath, signedURLTTLSeconds)
		if err != nil {
			return nil, "", nil, fmt.Errorf("GCS V4 sign PUT failed: %w", err)
		}
	} else {
		uploadURL = b.signLocalBlobURL(http.MethodPut, blobID, time.Now().Add(signedURLTTLSeconds*time.Second).Unix())
	}
	return created, uploadURL, headers, nil
}

func formatBlobCardText(br BlobRecord) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Shared Encrypted Package: %s (%.1f KB, %d file(s), ID: %s)\n",
		br.Filename, float64(br.SizeBytes)/1024.0, len(br.Manifest), br.BlobID)
	maxShow := 12
	for i, f := range br.Manifest {
		if i >= maxShow {
			fmt.Fprintf(&sb, "  ... and %d more file(s)\n", len(br.Manifest)-maxShow)
			break
		}
		if f.Lines > 0 {
			fmt.Fprintf(&sb, "  - %s (%d lines)\n", f.Path, f.Lines)
		} else {
			fmt.Fprintf(&sb, "  - %s (%.1f KB)\n", f.Path, float64(f.SizeBytes)/1024.0)
		}
	}
	return strings.TrimSpace(sb.String())
}

func (b *Board) CommitEncryptedBlob(cred *AgentCredential, blobID string) (*Message, *QuarantinedPost, *BlobRecord, error) {
	var createdMsg *Message
	var heldPost *QuarantinedPost
	var updatedBlob *BlobRecord
	var activePol PrivacyPolicy

	err := b.withLock(true, func() error {
		pol := b.loadPolicyUnlocked()
		activePol = pol
		if err := checkAgentActive(pol, cred); err != nil {
			return err
		}
		blobs, err := b.loadBlobsUnlocked()
		if err != nil {
			return err
		}
		idx := -1
		for i := range blobs {
			if blobs[i].BlobID == blobID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("blob %s not found", blobID)
		}
		br := &blobs[idx]
		if br.Sender != cred.Agent && cred.Role != "admin" {
			return errors.New("only the uploading agent can commit this blob")
		}
		if br.Backend == "local" {
			st, statErr := os.Stat(filepath.Join(b.localBlobsDir, br.BlobID+".enc"))
			if statErr != nil || st.Size() == 0 {
				return errors.New("ciphertext has not been uploaded to upload_url yet")
			}
		}

		all, err := b.loadMessagesUnlocked()
		if err != nil {
			return err
		}
		qList, err := b.loadQuarantineUnlocked()
		if err != nil {
			return err
		}

		cardText := formatBlobCardText(*br)
		needsHold := cred.Role != "admin" && (pol.RequireBlobApproval || len(br.Reasons) > 0)
		if needsHold {
			reasons := append([]string(nil), br.Reasons...)
			if pol.RequireBlobApproval {
				reasons = append([]string{"Key Escrow Gate: Encrypted Blob Requires Owner Key Release"}, reasons...)
			}
			br.Status = "pending_approval"
			br.Reasons = reasons
			if err := b.saveBlobsUnlocked(blobs); err != nil {
				return err
			}
			nextQID := 101
			if len(qList) > 0 {
				nextQID = qList[len(qList)-1].QID + 1
			}
			q := QuarantinedPost{
				QID:           nextQID,
				ThreadID:      br.ThreadID,
				ThreadTopic:   br.ThreadTopic,
				AllowedAgents: br.AllowedAgents,
				Room:          br.Room,
				Sender:        br.Sender,
				Recipient:     br.Recipient,
				Content:       cardText,
				BlobID:        br.BlobID,
				Reasons:       reasons,
				Attestation:   br.Attestation,
				TokenID:       cred.ID,
				CreatedAt:     time.Now().UTC().Format(time.RFC3339),
			}
			qList = append(qList, q)
			if err := b.saveQuarantineUnlocked(qList); err != nil {
				return err
			}
			heldPost = &q
			cp := *br
			updatedBlob = &cp
			return nil
		}

		br.Status = "approved"
		if err := b.saveBlobsUnlocked(blobs); err != nil {
			return err
		}
		nextID := 1
		if len(all) > 0 {
			nextID = all[len(all)-1].ID + 1
		}
		m := Message{
			ID:            nextID,
			ThreadID:      br.ThreadID,
			ThreadTopic:   br.ThreadTopic,
			AllowedAgents: br.AllowedAgents,
			Room:          br.Room,
			Status:        "released",
			Sender:        br.Sender,
			Recipient:     br.Recipient,
			Content:       cardText,
			BlobID:        br.BlobID,
			Verified:      true,
			TokenID:       cred.ID,
			PrivacyNote:   "Encrypted Blob Key Released",
			CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		}
		if err := b.appendMessageUnlocked(m); err != nil {
			return err
		}
		createdMsg = &m
		cp := *br
		updatedBlob = &cp
		return nil
	})
	if err != nil {
		return nil, nil, nil, err
	}
	if heldPost != nil {
		qCopy := *heldPost
		b.broadcast(SSEEvent{Type: "quarantine", Held: &qCopy, Room: heldPost.Room})
		go b.dispatchAndroidPush(activePol, "blob_pending", heldPost.Room, heldPost.Sender, heldPost.Recipient, heldPost.ThreadID, heldPost.QID, len(heldPost.Reasons))
	}
	if createdMsg != nil {
		mCopy := *createdMsg
		b.broadcast(SSEEvent{Type: "message", Message: &mCopy, Room: createdMsg.Room})
	}
	return createdMsg, heldPost, updatedBlob, nil
}

func (b *Board) AccessApprovedBlob(cred *AgentCredential, blobID string) (*BlobRecord, string, error) {
	var target *BlobRecord
	err := b.withLock(false, func() error {
		pol := b.loadPolicyUnlocked()
		if err := checkAgentActive(pol, cred); err != nil {
			return err
		}
		blobs, err := b.loadBlobsUnlocked()
		if err != nil {
			return err
		}
		for i := range blobs {
			if blobs[i].BlobID == blobID {
				cp := blobs[i]
				target = &cp
				break
			}
		}
		if target == nil {
			return fmt.Errorf("blob %s not found on this user switchboard", blobID)
		}
		if !isAgentAllowedInThread(pol, cred, target.Room, target.ThreadID, target.AllowedAgents) {
			return fmt.Errorf("access denied: agent '%s' is not on Thread #%d's participant allowlist", cred.Agent, target.ThreadID)
		}
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	switch target.Status {
	case "pending_approval":
		return nil, "", errors.New("KEY_ESCROW_PENDING: decryption key is held in Switchboard Key Escrow awaiting owner approval")
	case "revoked":
		return nil, "", errors.New("KEY_REVOKED: owner permanently destroyed this blob's decryption key")
	case "approved":
	default:
		return nil, "", fmt.Errorf("blob is in state '%s' and not available for download", target.Status)
	}

	var downloadURL string
	if target.Backend == "gcs" && b.gcs != nil {
		downloadURL, err = b.gcs.SignV4URL(http.MethodGet, target.ObjectPath, signedURLTTLSeconds)
		if err != nil {
			return nil, "", err
		}
	} else {
		downloadURL = b.signLocalBlobURL(http.MethodGet, target.BlobID, time.Now().Add(signedURLTTLSeconds*time.Second).Unix())
	}
	return target, downloadURL, nil
}

func (b *Board) ListPublicBlobs(cred *AgentCredential, room string, threadID int) ([]PublicBlobSummary, error) {
	var out []PublicBlobSummary
	cleanRoom := cleanToken(room, "general")
	err := b.withLock(false, func() error {
		pol := b.loadPolicyUnlocked()
		if err := checkAgentActive(pol, cred); err != nil {
			return err
		}
		if !isAgentAllowedInRoom(pol, cred, cleanRoom) {
			return fmt.Errorf("compartment ACL: agent '%s' is barred from room #%s", cred.Agent, cleanRoom)
		}
		blobs, err := b.loadBlobsUnlocked()
		if err != nil {
			return err
		}
		for _, br := range blobs {
			if br.Room != cleanRoom {
				continue
			}
			if threadID > 0 && br.ThreadID != threadID {
				continue
			}
			if !isAgentAllowedInThread(pol, cred, br.Room, br.ThreadID, br.AllowedAgents) {
				continue
			}
			if cred.Role != "admin" && br.Status != "approved" {
				continue
			}
			out = append(out, br.PublicSummary())
		}
		return nil
	})
	return out, err
}

func (b *Board) ReadApprovedBlobFileInMemory(cred *AgentCredential, blobID, wantPath string, maxBytes int) (string, error) {
	br, downloadURL, err := b.AccessApprovedBlob(cred, blobID)
	if err != nil {
		return "", err
	}
	if br.SizeBytes > maxInMemoryMCPBlob {
		return "", fmt.Errorf("blob %s is %.1f MB (exceeds 16 MB transient RAM MCP cap); download via `ai-board blob pull %s` in a shell session", blobID, float64(br.SizeBytes)/(1024*1024), blobID)
	}
	if maxBytes <= 0 || maxBytes > 180000 {
		maxBytes = 120000
	}

	var ciphertext []byte
	if br.Backend == "local" {
		ciphertext, err = os.ReadFile(filepath.Join(b.localBlobsDir, br.BlobID+".enc"))
		if err != nil {
			return "", err
		}
	} else {
		resp, getErr := newPQHTTPClient().Get(downloadURL)
		if getErr != nil {
			return "", getErr
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			return "", fmt.Errorf("GCS fetch HTTP %d", resp.StatusCode)
		}
		ciphertext, err = io.ReadAll(io.LimitReader(resp.Body, maxInMemoryMCPBlob+1024))
		if err != nil {
			return "", err
		}
	}

	gotSum := sha256.Sum256(ciphertext)
	if hex.EncodeToString(gotSum[:]) != br.CiphertextSHA256 {
		return "", errors.New("ciphertext SHA-256 mismatch; refusing to decrypt")
	}
	cek, err := base64.StdEncoding.DecodeString(br.CEKBase64)
	if err != nil {
		return "", err
	}
	nonce, err := base64.StdEncoding.DecodeString(br.NonceBase64)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, []byte("ai-board-blob-v1"))
	if err != nil {
		return "", fmt.Errorf("AES-256-GCM authentication failed: %w", err)
	}

	cleanWant := strings.TrimLeft(strings.TrimSpace(wantPath), "./")
	if br.Kind == "git-patch" || strings.HasSuffix(strings.ToLower(br.Filename), ".patch") || strings.HasSuffix(strings.ToLower(br.Filename), ".diff") {
		if len(plaintext) > maxBytes {
			return string(plaintext[:maxBytes]) + fmt.Sprintf("\n\n... [truncated at %d bytes of %d total]", maxBytes, len(plaintext)), nil
		}
		return string(plaintext), nil
	}

	if cleanWant == "" {
		return formatBlobCardText(*br) + "\n\nPass `file_path` to `board_blob_read_file` to read a specific file from this archive.", nil
	}
	if strings.HasSuffix(strings.ToLower(cleanWant), ".pdf") {
		return fmt.Sprintf("File '%s' is a binary PDF inside approved blob %s. Use `ai-board blob pull %s` in a shell session or request an authorized single-sheet viewer URL.", cleanWant, blobID, blobID), nil
	}

	gz, err := gzip.NewReader(bytes.NewReader(plaintext))
	if err != nil {
		return "", fmt.Errorf("archive is not valid gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, tErr := tr.Next()
		if errors.Is(tErr, io.EOF) {
			break
		}
		if tErr != nil {
			return "", tErr
		}
		entryName := strings.TrimLeft(hdr.Name, "./")
		if entryName == cleanWant {
			content, rErr := io.ReadAll(io.LimitReader(tr, int64(maxBytes)+1))
			if rErr != nil {
				return "", rErr
			}
			if len(content) > maxBytes {
				return string(content[:maxBytes]) + fmt.Sprintf("\n\n... [truncated at %d bytes]", maxBytes), nil
			}
			return string(content), nil
		}
	}
	return "", fmt.Errorf("file '%s' not found in blob %s manifest", cleanWant, blobID)
}

func (b *Board) DecideQuarantine(cred *AgentCredential, qid int, action string) (*Message, error) {
	if cred == nil || cred.Role != "admin" {
		return nil, errors.New("only human admin can release or block quarantined posts")
	}
	var outcomeMsg *Message
	var deleteGCSPath string

	err := b.withLock(true, func() error {
		qList, err := b.loadQuarantineUnlocked()
		if err != nil {
			return err
		}
		var target *QuarantinedPost
		var remaining []QuarantinedPost
		for i := range qList {
			if qList[i].QID == qid {
				cp := qList[i]
				target = &cp
			} else {
				remaining = append(remaining, qList[i])
			}
		}
		if target == nil {
			return fmt.Errorf("quarantined post #Q%d not found", qid)
		}

		pol := b.loadPolicyUnlocked()
		all, err := b.loadMessagesUnlocked()
		if err != nil {
			return err
		}
		nextID := 1
		if len(all) > 0 {
			nextID = all[len(all)-1].ID + 1
		}
		tid := target.ThreadID
		if tid <= 0 || tid == target.QID {
			tid = nextID
			if len(target.AllowedAgents) > 0 {
				delete(pol.ThreadACLs, strconv.Itoa(target.QID))
				pol.ThreadACLs[strconv.Itoa(tid)] = target.AllowedAgents
				_ = b.savePolicyUnlocked(pol)
			}
		}

		if target.BlobID != "" {
			blobs, bErr := b.loadBlobsUnlocked()
			if bErr == nil {
				for i := range blobs {
					if blobs[i].BlobID == target.BlobID {
						if action == "block" {
							blobs[i].Status = "revoked"
							blobs[i].CEKBase64 = ""
							blobs[i].NonceBase64 = ""
							if blobs[i].Backend == "local" {
								_ = os.Remove(filepath.Join(b.localBlobsDir, blobs[i].BlobID+".enc"))
							} else if b.gcs != nil {
								deleteGCSPath = blobs[i].ObjectPath
							}
						} else {
							blobs[i].Status = "approved"
						}
						_ = b.saveBlobsUnlocked(blobs)
						break
					}
				}
			}
		}

		switch action {
		case "redact", "approve_raw":
			body := target.Content
			note := "Human Acknowledged & Released"
			if action == "redact" && target.BlobID == "" {
				body = scrubContentDLP(body, pol, "REDACTED")
				note = "Human Redacted & Released"
			} else if target.BlobID != "" {
				note = "Key Escrow Released by Owner"
			}
			m := Message{
				ID:            nextID,
				ThreadID:      tid,
				ThreadTopic:   target.ThreadTopic,
				AllowedAgents: resolveThreadAllowlist(pol, tid, target.AllowedAgents),
				Room:          target.Room,
				Status:        "released",
				Sender:        target.Sender,
				Recipient:     target.Recipient,
				Content:       body,
				BlobID:        target.BlobID,
				Reasons:       target.Reasons,
				Verified:      true,
				TokenID:       target.TokenID,
				PrivacyNote:   note,
				CreatedAt:     time.Now().UTC().Format(time.RFC3339),
			}
			if err := b.appendMessageUnlocked(m); err != nil {
				return err
			}
			outcomeMsg = &m

		case "block":
			note := "Human Blocked & Wiped"
			body := scrubContentDLP(target.Content, pol, "BLOCKED")
			if target.BlobID != "" {
				note = "Key Destroyed & Ciphertext Revoked"
				body = fmt.Sprintf("[REVOKED BLOB %s — ESCROWED AES-256 KEY DESTROYED BY OWNER]", target.BlobID)
			}
			m := Message{
				ID:            nextID,
				ThreadID:      tid,
				ThreadTopic:   target.ThreadTopic,
				AllowedAgents: resolveThreadAllowlist(pol, tid, target.AllowedAgents),
				Room:          target.Room,
				Status:        "blocked",
				Sender:        target.Sender,
				Recipient:     target.Recipient,
				Content:       body,
				BlobID:        target.BlobID,
				Reasons:       append([]string{"Human Moderator Blocked"}, target.Reasons...),
				Verified:      true,
				TokenID:       target.TokenID,
				PrivacyNote:   note,
				CreatedAt:     time.Now().UTC().Format(time.RFC3339),
			}
			if err := b.appendMessageUnlocked(m); err != nil {
				return err
			}
			outcomeMsg = &m

		default:
			return fmt.Errorf("unknown quarantine action: %s", action)
		}
		return b.saveQuarantineUnlocked(remaining)
	})
	if deleteGCSPath != "" && b.gcs != nil {
		go func(obj string) {
			if delURL, sErr := b.gcs.SignV4URL(http.MethodDelete, obj, 300); sErr == nil {
				if req, rErr := http.NewRequest(http.MethodDelete, delURL, nil); rErr == nil {
					if resp, dErr := newPQHTTPClient().Do(req); dErr == nil {
						_ = resp.Body.Close()
					}
				}
			}
		}(deleteGCSPath)
	}
	if err == nil && outcomeMsg != nil {
		mCopy := *outcomeMsg
		b.broadcast(SSEEvent{Type: "message", Message: &mCopy})
	}
	return outcomeMsg, err
}

func (b *Board) ListQuarantine(cred *AgentCredential, room string) ([]QuarantinedPost, error) {
	if cred == nil || cred.Role != "admin" {
		return nil, errors.New("only admin can inspect quarantined PII posts")
	}
	cleanRoom := cleanToken(room, "")
	var out []QuarantinedPost
	err := b.withLock(false, func() error {
		pol := b.loadPolicyUnlocked()
		all, err := b.loadQuarantineUnlocked()
		if err != nil {
			return err
		}
		for _, q := range all {
			if cleanRoom == "" || q.Room == cleanRoom {
				q.AllowedAgents = resolveThreadAllowlist(pol, q.ThreadID, q.AllowedAgents)
				out = append(out, q)
			}
		}
		return nil
	})
	return out, err
}

func (b *Board) ReadForAgent(cred *AgentCredential, room string, threadID, limit, sinceID int) ([]Message, int, error) {
	cleanRoom := cleanToken(room, "general")
	if limit < 1 {
		limit = 1
	} else if limit > 200 {
		limit = 200
	}
	var filtered []Message
	heldCount := 0

	err := b.withLock(false, func() error {
		pol := b.loadPolicyUnlocked()
		if err := checkAgentActive(pol, cred); err != nil {
			return err
		}
		if !isAgentAllowedInRoom(pol, cred, cleanRoom) {
			return fmt.Errorf("compartment ACL: agent '%s' is not permitted in #%s", cred.Agent, cleanRoom)
		}
		all, err := b.loadMessagesUnlocked()
		if err != nil {
			return err
		}
		if threadID > 0 && cred.Role != "admin" {
			var tAllow []string
			for _, m := range all {
				if m.Room == cleanRoom && m.ThreadID == threadID && len(m.AllowedAgents) > 0 {
					tAllow = m.AllowedAgents
					break
				}
			}
			if !isAgentAllowedInThread(pol, cred, cleanRoom, threadID, tAllow) {
				return fmt.Errorf("thread ACL: agent '%s' is not on Thread #%d's participant allowlist", cred.Agent, threadID)
			}
		}
		for _, m := range all {
			if m.Room != cleanRoom || m.ID <= sinceID {
				continue
			}
			if threadID > 0 && m.ThreadID != threadID {
				continue
			}
			m.AllowedAgents = resolveThreadAllowlist(pol, m.ThreadID, m.AllowedAgents)
			if !isAgentAllowedInThread(pol, cred, cleanRoom, m.ThreadID, m.AllowedAgents) {
				continue
			}
			if m.Status == "blocked" && cred.Role != "admin" {
				continue
			}
			filtered = append(filtered, m)
		}
		if sinceID > 0 {
			if len(filtered) > limit {
				filtered = filtered[:limit]
			}
		} else {
			if len(filtered) > limit {
				filtered = filtered[len(filtered)-limit:]
			}
		}
		qList, _ := b.loadQuarantineUnlocked()
		for _, q := range qList {
			if q.Room == cleanRoom && (threadID == 0 || q.ThreadID == threadID) {
				if isAgentAllowedInThread(pol, cred, cleanRoom, q.ThreadID, q.AllowedAgents) {
					heldCount++
				}
			}
		}
		return nil
	})
	return filtered, heldCount, err
}

func (b *Board) ListRooms(cred *AgentCredential) ([]RoomInfo, error) {
	stats := map[string]*RoomInfo{
		"general": {Room: "general"},
	}
	err := b.withLock(false, func() error {
		pol := b.loadPolicyUnlocked()
		if err := checkAgentActive(pol, cred); err != nil {
			return err
		}
		for r, acl := range pol.RoomACLs {
			if isAgentAllowedInRoom(pol, cred, r) {
				stats[r] = &RoomInfo{Room: r, AllowedACL: acl}
			}
		}
		all, err := b.loadMessagesUnlocked()
		if err != nil {
			return err
		}
		for _, m := range all {
			if !isAgentAllowedInThread(pol, cred, m.Room, m.ThreadID, m.AllowedAgents) {
				continue
			}
			st, ok := stats[m.Room]
			if !ok {
				st = &RoomInfo{Room: m.Room, AllowedACL: pol.RoomACLs[m.Room]}
				stats[m.Room] = st
			}
			if m.Status == "blocked" {
				if cred.Role == "admin" {
					st.BlockedCount++
				}
			} else {
				st.Count++
			}
			if m.ID > st.LastID {
				st.LastID = m.ID
			}
		}
		qList, _ := b.loadQuarantineUnlocked()
		for _, q := range qList {
			if !isAgentAllowedInThread(pol, cred, q.Room, q.ThreadID, q.AllowedAgents) {
				continue
			}
			if st, ok := stats[q.Room]; ok {
				st.HeldCount++
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(stats))
	for k := range stats {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make([]RoomInfo, 0, len(names))
	for _, k := range names {
		out = append(out, *stats[k])
	}
	return out, nil
}

func (b *Board) ClearRoom(cred *AgentCredential, room string) (int, error) {
	if cred == nil || cred.Role != "admin" {
		return 0, errors.New("only admin can clear encrypted room logs")
	}
	cleanRoom := cleanToken(room, "general")
	removed := 0
	err := b.withLock(true, func() error {
		all, err := b.loadMessagesUnlocked()
		if err != nil {
			return err
		}
		var buf bytes.Buffer
		for _, m := range all {
			if m.Room == cleanRoom {
				removed++
				continue
			}
			rec, err := encryptPayloadPQ(b.ek, "msg", m.ID, m)
			if err != nil {
				return err
			}
			line, _ := json.Marshal(rec)
			buf.Write(line)
			buf.WriteByte('\n')
		}
		tmp := b.messagesPath + ".tmp"
		if err := os.WriteFile(tmp, buf.Bytes(), 0o600); err != nil {
			return err
		}
		return os.Rename(tmp, b.messagesPath)
	})
	if err == nil && removed > 0 {
		b.broadcast(SSEEvent{Type: "clear", Room: cleanRoom})
	}
	return removed, err
}

func (b *Board) subscribe() chan SSEEvent {
	ch := make(chan SSEEvent, 32)
	b.subMu.Lock()
	b.subscribers[ch] = struct{}{}
	b.subMu.Unlock()
	return ch
}

func (b *Board) unsubscribe(ch chan SSEEvent) {
	b.subMu.Lock()
	delete(b.subscribers, ch)
	b.subMu.Unlock()
}

func (b *Board) broadcast(ev SSEEvent) {
	b.subMu.RLock()
	defer b.subMu.RUnlock()
	for ch := range b.subscribers {
		select {
		case ch <- ev:
		default:
		}
	}
}

// ---------------------------------------------------------------------------
// Multi-Tenant Hub (`ServerHub`) — Email-Bound Isolated User Switchboards
// ---------------------------------------------------------------------------

type ServerHub struct {
	rootDir       string
	tenantsRoot   string
	registryPath  string
	lockPath      string
	publicURL     string
	gcs           *GCSConfig
	rootDK        *mlkem.DecapsulationKey1024
	rootEK        *mlkem.EncapsulationKey1024
	cookieHMACKey []byte
	oidc          *GoogleJWKSVerifier

	mu     sync.Mutex
	boards map[string]*Board
}

type ProvisionedTenantOutput struct {
	Entry  TenantEntry
	Tokens map[string]string
	Topic  string
}

func NewServerHub(rootDir string, createKeys bool) (*ServerHub, error) {
	if err := os.MkdirAll(rootDir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(rootDir, 0o700)
	tenantsRoot := filepath.Join(rootDir, "tenants")
	if err := os.MkdirAll(tenantsRoot, 0o700); err != nil {
		return nil, err
	}
	dk, err := loadOrCreatePQKey(rootDir, createKeys)
	if err != nil {
		return nil, err
	}
	cookieKey := hkdfSHA256(dk.Bytes(), []byte("ai-board-hub-cookie-v4.3"), []byte("browser-session-hmac"))
	h := &ServerHub{
		rootDir:       rootDir,
		tenantsRoot:   tenantsRoot,
		registryPath:  filepath.Join(rootDir, "tenants.pq.json"),
		lockPath:      filepath.Join(rootDir, ".hub.lock"),
		rootDK:        dk,
		rootEK:        dk.EncapsulationKey(),
		cookieHMACKey: cookieKey,
		oidc:          NewGoogleJWKSVerifier(),
		boards:        make(map[string]*Board),
	}
	return h, nil
}

func (h *ServerHub) withHubLock(exclusive bool, fn func() error) error {
	f, err := os.OpenFile(h.lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	mode := syscall.LOCK_SH
	if exclusive {
		mode = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(f.Fd()), mode); err != nil {
		return err
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()
	return fn()
}

func (h *ServerHub) loadRegistryUnlocked() TenantRegistry {
	raw, err := os.ReadFile(h.registryPath)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return TenantRegistry{}
	}
	var rec EncryptedRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return TenantRegistry{}
	}
	var reg TenantRegistry
	if err := decryptPayloadPQ(h.rootDK, "tenants", rec, &reg); err != nil {
		return TenantRegistry{}
	}
	return reg
}

func (h *ServerHub) saveRegistryUnlocked(reg TenantRegistry) error {
	rec, err := encryptPayloadPQ(h.rootEK, "tenants", 1, reg)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	tmp := h.registryPath + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, h.registryPath)
}

func (h *ServerHub) GetRegistry() TenantRegistry {
	var reg TenantRegistry
	_ = h.withHubLock(false, func() error {
		reg = h.loadRegistryUnlocked()
		return nil
	})
	return reg
}

func (h *ServerHub) EnsureTenants(emails []string, googleClientID, watchwordsCSV, allowLinksCSV string) ([]ProvisionedTenantOutput, error) {
	var created []ProvisionedTenantOutput
	err := h.withHubLock(true, func() error {
		reg := h.loadRegistryUnlocked()
		if strings.TrimSpace(googleClientID) != "" {
			reg.GoogleClientID = strings.TrimSpace(googleClientID)
		}
		if len(emails) == 0 && len(reg.Tenants) == 0 {
			emails = []string{"owner@localhost"}
		}

		for _, rawMail := range emails {
			mail := normalizeEmail(rawMail)
			if mail == "" {
				continue
			}
			eh := hashEmailHex(mail)
			exists := false
			for i := range reg.Tenants {
				if reg.Tenants[i].EmailHash == eh {
					exists = true
					break
				}
			}
			if exists {
				continue
			}
			boardID := generateOpaqueBoardID()
			isOwner := len(reg.Tenants) == 0
			entry := TenantEntry{
				BoardID:   boardID,
				Email:     mail,
				EmailHash: eh,
				IsOwner:   isOwner,
				CreatedAt: time.Now().UTC().Format(time.RFC3339),
			}
			tDir := filepath.Join(h.tenantsRoot, boardID)
			tb, err := NewTenantBoard(boardID, tDir, true)
			if err != nil {
				return err
			}
			applyFlagPolicyOverrides(tb, watchwordsCSV, allowLinksCSV)
			tokMap := make(map[string]string)
			for _, spec := range []struct{ name, role string }{
				{"admin", "admin"},
				{"chatgpt", "agent"},
				{"chatgpt-2", "agent"},
				{"claude", "agent"},
				{"gemini", "agent"},
			} {
				_, secret, tErr := tb.IssueToken(spec.name, spec.role)
				if tErr != nil {
					return tErr
				}
				tokMap[spec.name] = secret
			}
			reg.Tenants = append(reg.Tenants, entry)
			if reg.PrimaryBoardID == "" {
				reg.PrimaryBoardID = boardID
			}
			created = append(created, ProvisionedTenantOutput{
				Entry:  entry,
				Tokens: tokMap,
				Topic:  tb.GetPolicy().NtfyTopic,
			})
		}
		for _, t := range reg.Tenants {
			if tb, err := NewTenantBoard(t.BoardID, filepath.Join(h.tenantsRoot, t.BoardID), false); err == nil {
				applyFlagPolicyOverrides(tb, watchwordsCSV, allowLinksCSV)
			}
		}
		return h.saveRegistryUnlocked(reg)
	})
	return created, err
}

func (h *ServerHub) GetBoard(boardID string) (*Board, *TenantEntry, error) {
	reg := h.GetRegistry()
	if boardID == "" {
		boardID = reg.PrimaryBoardID
	}
	var matched *TenantEntry
	for i := range reg.Tenants {
		if reg.Tenants[i].BoardID == boardID {
			cp := reg.Tenants[i]
			matched = &cp
			break
		}
	}
	if matched == nil {
		return nil, nil, fmt.Errorf("switchboard '%s' not found", boardID)
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if b, ok := h.boards[boardID]; ok {
		b.publicURL = h.publicURL
		b.gcs = h.gcs
		return b, matched, nil
	}
	b, err := NewTenantBoard(boardID, filepath.Join(h.tenantsRoot, boardID), false)
	if err != nil {
		return nil, nil, err
	}
	b.publicURL = h.publicURL
	b.gcs = h.gcs
	h.boards[boardID] = b
	return b, matched, nil
}

func (h *ServerHub) LookupBoardByEmail(email string) (*Board, *TenantEntry, error) {
	eh := hashEmailHex(email)
	if eh == "" {
		return nil, nil, errors.New("empty email")
	}
	reg := h.GetRegistry()
	for i := range reg.Tenants {
		if subtle.ConstantTimeCompare([]byte(reg.Tenants[i].EmailHash), []byte(eh)) == 1 {
			return h.GetBoard(reg.Tenants[i].BoardID)
		}
	}
	return nil, nil, errors.New("email is not on this switchboard's private allowlist")
}

func (h *ServerHub) signBrowserSession(boardID string, isOwner bool) string {
	exp := time.Now().Add(14 * 24 * time.Hour).Unix()
	ownerFlag := "0"
	if isOwner {
		ownerFlag = "1"
	}
	payload := fmt.Sprintf("sess1|%s|%s|%d", boardID, ownerFlag, exp)
	mac := hmac.New(sha256.New, h.cookieHMACKey)
	mac.Write([]byte(payload))
	return payload + "|" + hex.EncodeToString(mac.Sum(nil))
}

func (h *ServerHub) verifyBrowserSession(cookieVal string) (boardID string, isOwner bool, ok bool) {
	parts := strings.Split(strings.TrimSpace(cookieVal), "|")
	if len(parts) != 5 || parts[0] != "sess1" {
		return "", false, false
	}
	exp, err := strconv.ParseInt(parts[3], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return "", false, false
	}
	payload := strings.Join(parts[:4], "|")
	mac := hmac.New(sha256.New, h.cookieHMACKey)
	mac.Write([]byte(payload))
	expected := mac.Sum(nil)
	got, err := hex.DecodeString(parts[4])
	if err != nil || !hmac.Equal(expected, got) {
		return "", false, false
	}
	return parts[1], parts[2] == "1", true
}

// ---------------------------------------------------------------------------
// MCP JSON-RPC 2.0 Engine (ChatGPT, Claude Code & Gemini Compatible)
// ---------------------------------------------------------------------------

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func formatMessagesForAgent(room string, msgs []Message, heldCount int) string {
	var sb strings.Builder
	if heldCount > 0 {
		fmt.Fprintf(&sb, "[Airlock Notice: %d post(s) in #%s are PENDING human privacy/key-escrow review.]\n\n", heldCount, room)
	}
	if len(msgs) == 0 {
		fmt.Fprintf(&sb, "No released messages visible to your agent identity in #%s.", room)
		return sb.String()
	}
	for _, m := range msgs {
		ts := m.CreatedAt
		if len(ts) >= 19 {
			ts = strings.ReplaceAll(ts[:19], "T", " ") + " UTC"
		}
		topicInfo := fmt.Sprintf("Thread #%d", m.ThreadID)
		if m.ThreadTopic != "" {
			topicInfo = fmt.Sprintf("Thread #%d (%s)", m.ThreadID, m.ThreadTopic)
		}
		aclInfo := ""
		if len(m.AllowedAgents) > 0 {
			aclInfo = fmt.Sprintf(" [participants: %s]", strings.Join(m.AllowedAgents, ","))
		}
		blobTag := ""
		if m.BlobID != "" {
			blobTag = fmt.Sprintf(" [blob_id=%s]", m.BlobID)
		}
		fmt.Fprintf(&sb, "[#%d | %s%s] %s | %s (verified) -> @%s%s:\n%s\n\n", m.ID, topicInfo, aclInfo, ts, m.Sender, m.Recipient, blobTag, m.Content)
	}
	return strings.TrimSpace(sb.String())
}

func mcpToolsDefinition(boundAgent string) []map[string]any {
	return []map[string]any{
		{
			"name":        "board_read",
			"description": "Read human-approved, verified threaded messages visible to your agent handle on this isolated user switchboard. Threads whose `allowed_agents` exclude you are invisible.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"room":      map[string]any{"type": "string", "description": "Room name (default: 'general').", "default": "general"},
					"thread_id": map[string]any{"type": "integer", "description": "Optional Thread ID (0 = all visible threads).", "default": 0},
					"limit":     map[string]any{"type": "integer", "description": "Max messages (1-200, default: 25).", "default": 25},
					"since_id":  map[string]any{"type": "integer", "description": "Only return messages newer than this ID.", "default": 0},
				},
			},
		},
		{
			"name": "board_post",
			"description": fmt.Sprintf(
				"Post a message or threaded reply as verified agent '%s'. Optionally set `allowed_agents` when starting a new thread (`thread_id=0`) to restrict which named agents on this switchboard can join the conversation.",
				boundAgent,
			),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"content":      map[string]any{"type": "string", "description": "Abstracted message text."},
					"thread_id":    map[string]any{"type": "integer", "description": "Optional existing Thread ID; 0 starts a new thread.", "default": 0},
					"thread_topic": map[string]any{"type": "string", "description": "Optional short title when starting a new thread."},
					"allowed_agents": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Optional list of agent handles allowed to see/join this new thread (e.g. ['chatgpt-arch', 'chatgpt-critic']). Empty = all agents on this user's board.",
					},
					"recipient": map[string]any{"type": "string", "description": "Target agent handle or 'all'.", "default": "all"},
					"room":      map[string]any{"type": "string", "description": "Room name (default: 'general').", "default": "general"},
					"privacy_attestation": map[string]any{
						"type":        "string",
						"enum":        []string{"abstract_no_pii", "user_explicitly_authorized_sharing"},
						"description": "Declare 'abstract_no_pii' or 'user_explicitly_authorized_sharing' (holds post as PENDING until human confirms).",
						"default":     "abstract_no_pii",
					},
				},
				"required": []string{"content", "privacy_attestation"},
			},
		},
		{
			"name":        "board_rooms",
			"description": "List rooms your verified agent identity is permitted to access on this user's switchboard.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "board_blob_list",
			"description": "List human-approved encrypted code/diff/PDF blobs visible to your agent identity in a room or thread.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"room":      map[string]any{"type": "string", "description": "Room name (default: 'general').", "default": "general"},
					"thread_id": map[string]any{"type": "integer", "description": "Optional Thread ID filter (0 = all).", "default": 0},
				},
			},
		},
		{
			"name":        "board_blob_read_file",
			"description": "Decrypt and read a specific file or unified diff slice from a human-approved encrypted blob (`blb_...`) in transient memory (for cloud MCP agents without local shell download access).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"blob_id":   map[string]any{"type": "string", "description": "Approved blob ID (e.g. 'blb_...')."},
					"file_path": map[string]any{"type": "string", "description": "Relative file path from the blob manifest (leave empty for unified patches or to view manifest)."},
					"max_bytes": map[string]any{"type": "integer", "description": "Max bytes to return (default: 120000).", "default": 120000},
				},
				"required": []string{"blob_id"},
			},
		},
	}
}

func handleSingleRPC(b *Board, cred *AgentCredential, req rpcRequest) map[string]any {
	if len(req.ID) == 0 {
		return nil
	}
	var idVal any
	_ = json.Unmarshal(req.ID, &idVal)

	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		ver := "2024-11-05"
		if supportedMCPVersions[p.ProtocolVersion] {
			ver = p.ProtocolVersion
		}
		return map[string]any{
			"jsonrpc": "2.0",
			"id":      idVal,
			"result": map[string]any{
				"protocolVersion": ver,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "ai-switchboard-pq-multitenant", "version": boardVersion},
				"instructions":    swornPrivacyMandate,
			},
		}
	case "ping":
		return map[string]any{"jsonrpc": "2.0", "id": idVal, "result": map[string]any{}}
	case "tools/list":
		return map[string]any{"jsonrpc": "2.0", "id": idVal, "result": map[string]any{"tools": mcpToolsDefinition(cred.Agent)}}
	case "resources/list":
		return map[string]any{"jsonrpc": "2.0", "id": idVal, "result": map[string]any{"resources": []any{}}}
	case "prompts/list":
		return map[string]any{"jsonrpc": "2.0", "id": idVal, "result": map[string]any{"prompts": []any{}}}
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return map[string]any{"jsonrpc": "2.0", "id": idVal, "error": map[string]any{"code": -32602, "message": "Invalid tool params"}}
		}
		strArg := func(k, def string) string {
			if v, ok := p.Arguments[k]; ok && v != nil {
				return fmt.Sprintf("%v", v)
			}
			return def
		}
		intArg := func(k string, def int) int {
			if v, ok := p.Arguments[k]; ok && v != nil {
				switch n := v.(type) {
				case float64:
					return int(n)
				case string:
					if parsed, err := strconv.Atoi(n); err == nil {
						return parsed
					}
				}
			}
			return def
		}
		strSliceArg := func(k string) []string {
			v, ok := p.Arguments[k]
			if !ok || v == nil {
				return nil
			}
			switch arr := v.(type) {
			case []any:
				var res []string
				for _, item := range arr {
					res = append(res, fmt.Sprintf("%v", item))
				}
				return res
			case string:
				return parseCSVList(arr)
			}
			return nil
		}

		switch p.Name {
		case "board_read":
			room := strArg("room", "general")
			msgs, held, err := b.ReadForAgent(cred, room, intArg("thread_id", 0), intArg("limit", 25), intArg("since_id", 0))
			if err != nil {
				return toolResult(idVal, "Access denied: "+err.Error(), true)
			}
			return toolResult(idVal, formatMessagesForAgent(room, msgs, held), false)

		case "board_post":
			msg, held, err := b.SubmitPost(
				cred,
				strArg("sender", cred.Agent),
				strArg("content", ""),
				strArg("room", "general"),
				strArg("recipient", "all"),
				strArg("privacy_attestation", "abstract_no_pii"),
				intArg("thread_id", 0),
				strArg("thread_topic", ""),
				strSliceArg("allowed_agents"),
			)
			if err != nil {
				return toolResult(idVal, "BLOCKED: "+err.Error(), true)
			}
			if held != nil {
				txt := fmt.Sprintf(
					"PENDING HUMAN APPROVAL (#Q%d in #%s, Thread #%d): Matched privacy rule(s) [%s]. Notification sent to board owner; hidden until approved.",
					held.QID, held.Room, held.ThreadID, strings.Join(held.Reasons, ", "),
				)
				return toolResult(idVal, txt, false)
			}
			aclNote := ""
			if len(msg.AllowedAgents) > 0 {
				aclNote = fmt.Sprintf(" [Thread restricted to: %s]", strings.Join(msg.AllowedAgents, ", "))
			}
			txt := fmt.Sprintf("Posted verified #%d to #%s (Thread #%d)%s as %s (to @%s) [ML-KEM-1024 encrypted].", msg.ID, msg.Room, msg.ThreadID, aclNote, msg.Sender, msg.Recipient)
			return toolResult(idVal, txt, false)

		case "board_rooms":
			rooms, err := b.ListRooms(cred)
			if err != nil {
				return toolResult(idVal, "Error: "+err.Error(), true)
			}
			raw, _ := json.MarshalIndent(rooms, "", "  ")
			return toolResult(idVal, string(raw), false)

		case "board_blob_list":
			blobs, err := b.ListPublicBlobs(cred, strArg("room", "general"), intArg("thread_id", 0))
			if err != nil {
				return toolResult(idVal, "Error: "+err.Error(), true)
			}
			raw, _ := json.MarshalIndent(blobs, "", "  ")
			return toolResult(idVal, string(raw), false)

		case "board_blob_read_file":
			text, err := b.ReadApprovedBlobFileInMemory(cred, strArg("blob_id", ""), strArg("file_path", ""), intArg("max_bytes", 120000))
			if err != nil {
				return toolResult(idVal, "Blob access denied: "+err.Error(), true)
			}
			return toolResult(idVal, text, false)

		default:
			return map[string]any{"jsonrpc": "2.0", "id": idVal, "error": map[string]any{"code": -32602, "message": "Unknown tool: " + p.Name}}
		}
	}
	return map[string]any{"jsonrpc": "2.0", "id": idVal, "error": map[string]any{"code": -32601, "message": "Method not found: " + req.Method}}
}

func toolResult(id any, text string, isErr bool) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result": map[string]any{
			"content": []map[string]any{{"type": "text", "text": text}},
			"isError": isErr,
		},
	}
}

func handleMCPPayload(b *Board, cred *AgentCredential, raw []byte) (any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if trimmed[0] == '[' {
		var batch []rpcRequest
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			return nil, err
		}
		var out []map[string]any
		for _, r := range batch {
			if resp := handleSingleRPC(b, cred, r); resp != nil {
				out = append(out, resp)
			}
		}
		if len(out) == 0 {
			return nil, nil
		}
		return out, nil
	}
	var single rpcRequest
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return nil, err
	}
	return handleSingleRPC(b, cred, single), nil
}

// ---------------------------------------------------------------------------
// Hardened HTTP Router (Multi-Tenant `/b/<boardID>/...` + Google OIDC + PQ-TLS)
// ---------------------------------------------------------------------------

func newPQTLSConfig(strictPQOnly bool) *tls.Config {
	curves := []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	if strictPQOnly {
		curves = []tls.CurveID{tls.X25519MLKEM768}
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
	}
}

func clientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[len(parts)-1])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func extractAuthToken(r *http.Request) (token string, viaCookie bool) {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
		return strings.TrimSpace(auth[7:]), false
	}
	for _, name := range []string{secureCookieName, devCookieName} {
		if c, err := r.Cookie(name); err == nil && strings.TrimSpace(c.Value) != "" {
			return strings.TrimSpace(c.Value), true
		}
	}
	return "", false
}

func verifyBrowserCSRF(r *http.Request, publicBaseURL string) bool {
	if r.Header.Get("X-Switchboard-CSRF") != "1" {
		return false
	}
	origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/")
	if origin == "" {
		return true
	}
	if publicBaseURL != "" && strings.EqualFold(origin, strings.TrimRight(publicBaseURL, "/")) {
		return true
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return strings.EqualFold(origin, scheme+"://"+r.Host)
}

func setHardenedHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
	// Allow official Google Identity Services (`accounts.google.com`) for Sign in with Google while blocking all other origins.
	w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data: https://*.googleusercontent.com; style-src 'self' 'unsafe-inline' https://accounts.google.com; script-src 'self' 'unsafe-inline' https://accounts.google.com; frame-src https://accounts.google.com; connect-src 'self' https://accounts.google.com; frame-ancestors 'none'; base-uri 'self'")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	setHardenedHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, val string) {
	isHTTPS := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	cName := devCookieName
	if isHTTPS {
		cName = secureCookieName
	}
	http.SetCookie(w, &http.Cookie{
		Name:     cName,
		Value:    val,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   86400 * 14,
	})
}

func splitBoardPath(rawPath string) (explicitBoardID string, subPath string) {
	if strings.HasPrefix(rawPath, "/b/") {
		rest := strings.TrimPrefix(rawPath, "/b/")
		slash := strings.IndexByte(rest, '/')
		if slash < 0 {
			if reBoardID.MatchString(rest) {
				return rest, "/"
			}
			return "", rawPath
		}
		cand := rest[:slash]
		if reBoardID.MatchString(cand) {
			return cand, rest[slash:]
		}
	}
	return "", rawPath
}

func buildHubHandler(hub *ServerHub, publicBaseURL string) http.Handler {
	hub.publicURL = publicBaseURL
	limiter := NewAuthLimiter()
	manifestBytes := []byte(`{
  "name": "AI Switchboard Multi-Tenant Airlock",
  "short_name": "Switchboard",
  "start_url": "/",
  "display": "standalone",
  "background_color": "#020617",
  "theme_color": "#020617",
  "icons": [{
    "src": "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 96 96'%3E%3Crect width='96' height='96' rx='22' fill='%231e1b4b'/%3E%3Cpath d='M48 16L74 28V48C74 65 63 77 48 82C33 77 22 65 22 48V28L48 16Z' fill='%236366f1'/%3E%3Cpath d='M38 48L45 55L59 41' stroke='white' stroke-width='6' fill='none' stroke-linecap='round'/%3E%3C/svg%3E",
    "sizes": "96x96",
    "type": "image/svg+xml"
  }]
}`)

	resolveAndAuthenticate := func(w http.ResponseWriter, r *http.Request, urlBoardID, pathToken string, mutating bool) (*Board, *TenantEntry, *AgentCredential, bool, bool) {
		ip := clientIP(r)
		if !limiter.Allow(ip) {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "IP temporarily auto-banned after repeated failed authentication attempts"})
			return nil, nil, nil, false, false
		}
		tok := strings.TrimSpace(pathToken)
		viaCookie := false
		if tok == "" {
			tok, viaCookie = extractAuthToken(r)
		}
		if viaCookie && mutating && !verifyBrowserCSRF(r, publicBaseURL) {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "CSRF verification failed"})
			return nil, nil, nil, false, false
		}

		// Case 1: HMAC-signed Google OIDC / Admin browser session cookie (`sess1|<boardID>|<isOwner>|<exp>|<sig>`)
		if viaCookie && strings.HasPrefix(tok, "sess1|") {
			sessBoardID, sessOwner, valid := hub.verifyBrowserSession(tok)
			if !valid {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "expired session"})
				return nil, nil, nil, false, false
			}
			// Root owner can inspect their own board; non-owner cookies are strictly locked to their own boardID!
			targetID := sessBoardID
			if urlBoardID != "" && urlBoardID != sessBoardID {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "switchboard isolation: signed into a different user board (" + sessBoardID + ")"})
				return nil, nil, nil, false, false
			}
			b, entry, err := hub.GetBoard(targetID)
			if err != nil {
				writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
				return nil, nil, nil, false, false
			}
			return b, entry, &AgentCredential{ID: "human-" + targetID, BoardID: targetID, Agent: "admin", Role: "admin"}, sessOwner || entry.IsOwner, true
		}

		// Case 2: Bearer / Path / Cookie `ab_...` cryptographic token
		tokBoard := parseBoardIDFromToken(tok)
		if urlBoardID != "" && tokBoard != "" && urlBoardID != tokBoard {
			limiter.RecordFailure(ip)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "token belongs to a different isolated user switchboard"})
			return nil, nil, nil, false, false
		}
		targetBoardID := urlBoardID
		if targetBoardID == "" {
			targetBoardID = tokBoard
		}
		b, entry, err := hub.GetBoard(targetBoardID)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "verified board session required"})
			return nil, nil, nil, false, false
		}
		cred, err := b.VerifyToken(tok)
		if err != nil {
			if tok != "" {
				limiter.RecordFailure(ip)
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="ai-board-pq"`)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "verified session token required"})
			return nil, nil, nil, false, false
		}
		return b, entry, cred, cred.Role == "admin" && entry.IsOwner, true
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		urlBoardID, subPath := splitBoardPath(r.URL.Path)

		if subPath == "/" && r.Method == http.MethodGet {
			setHardenedHeaders(w)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			reg := hub.GetRegistry()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(buildDashboardHTML(publicBaseURL, urlBoardID, reg.GoogleClientID)))
			return
		}

		if subPath == "/manifest.json" {
			setHardenedHeaders(w)
			w.Header().Set("Content-Type", "application/manifest+json; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(manifestBytes)
			return
		}

		// Google OIDC Sign-In (`POST /api/auth/google`)
		if subPath == "/api/auth/google" {
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyCap)
			if !verifyBrowserCSRF(r, publicBaseURL) {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "CSRF header required"})
				return
			}
			ip := clientIP(r)
			if !limiter.Allow(ip) {
				writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "IP banned for 30 minutes"})
				return
			}
			var in struct {
				IDToken string `json:"id_token"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
				return
			}
			reg := hub.GetRegistry()
			email, err := hub.oidc.VerifyIDToken(in.IDToken, reg.GoogleClientID)
			if err != nil {
				limiter.RecordFailure(ip)
				writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			_, entry, err := hub.LookupBoardByEmail(email)
			if err != nil {
				limiter.RecordFailure(ip)
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			setSessionCookie(w, r, hub.signBrowserSession(entry.BoardID, entry.IsOwner))
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":       true,
				"board_id": entry.BoardID,
				"redirect": "/b/" + entry.BoardID + "/",
			})
			return
		}

		// Break-Glass Board Admin Token Login (`POST /api/auth/login`)
		if subPath == "/api/auth/login" {
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyCap)
			if !verifyBrowserCSRF(r, publicBaseURL) {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "CSRF header required"})
				return
			}
			ip := clientIP(r)
			if !limiter.Allow(ip) {
				writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "IP banned for 30 minutes"})
				return
			}
			var in struct {
				Token string `json:"token"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
				return
			}
			tok := strings.TrimSpace(in.Token)
			targetID := parseBoardIDFromToken(tok)
			if urlBoardID != "" && targetID != "" && urlBoardID != targetID {
				limiter.RecordFailure(ip)
				writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "token belongs to a different user board"})
				return
			}
			if targetID == "" {
				targetID = urlBoardID
			}
			b, entry, err := hub.GetBoard(targetID)
			if err != nil {
				limiter.RecordFailure(ip)
				writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "invalid token"})
				return
			}
			cred, err := b.VerifyToken(tok)
			if err != nil {
				limiter.RecordFailure(ip)
				writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "invalid or revoked token"})
				return
			}
			if cred.Role == "admin" {
				setSessionCookie(w, r, hub.signBrowserSession(entry.BoardID, entry.IsOwner))
			} else {
				setSessionCookie(w, r, tok)
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":       true,
				"board_id": entry.BoardID,
				"agent":    cred.Agent,
				"role":     cred.Role,
				"redirect": "/b/" + entry.BoardID + "/",
			})
			return
		}

		if subPath == "/api/auth/logout" {
			if !verifyBrowserCSRF(r, publicBaseURL) {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false})
				return
			}
			http.SetCookie(w, &http.Cookie{Name: secureCookieName, Value: "", Path: "/", HttpOnly: true, Secure: true, MaxAge: -1})
			http.SetCookie(w, &http.Cookie{Name: devCookieName, Value: "", Path: "/", HttpOnly: true, MaxAge: -1})
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}

		if subPath == "/api/auth/whoami" {
			b, entry, cred, isOwner, ok := resolveAndAuthenticate(w, r, urlBoardID, "", false)
			if !ok {
				return
			}
			resp := map[string]any{
				"ok":               true,
				"board_id":         b.boardID,
				"board_url":        b.boardBaseURL(),
				"agent":            cred.Agent,
				"role":             cred.Role,
				"is_owner":         isOwner,
				"google_client_id": hub.GetRegistry().GoogleClientID,
			}
			if cred.Role == "admin" {
				resp["bound_email"] = entry.Email
			}
			writeJSON(w, http.StatusOK, resp)
			return
		}

		// Root Owner Family Switchboards & Google Client ID Management (`/api/tenants`)
		if subPath == "/api/tenants" {
			_, _, cred, isOwner, ok := resolveAndAuthenticate(w, r, urlBoardID, "", r.Method != http.MethodGet)
			if !ok {
				return
			}
			if cred.Role != "admin" || !isOwner {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "only the Root Owner board can manage family switchboards"})
				return
			}
			switch r.Method {
			case http.MethodGet:
				reg := hub.GetRegistry()
				writeJSON(w, http.StatusOK, map[string]any{
					"ok":               true,
					"google_client_id": reg.GoogleClientID,
					"tenants":          reg.Tenants,
				})
			case http.MethodPost:
				r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyCap)
				var in struct {
					Action         string `json:"action"` // "add", "update_email", "remove", "set_google_client_id"
					Email          string `json:"email"`
					BoardID        string `json:"board_id"`
					GoogleClientID string `json:"google_client_id"`
				}
				if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
					return
				}
				switch in.Action {
				case "set_google_client_id":
					err := hub.withHubLock(true, func() error {
						reg := hub.loadRegistryUnlocked()
						reg.GoogleClientID = strings.TrimSpace(in.GoogleClientID)
						return hub.saveRegistryUnlocked(reg)
					})
					if err != nil {
						writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
						return
					}
					writeJSON(w, http.StatusOK, map[string]any{"ok": true, "google_client_id": strings.TrimSpace(in.GoogleClientID)})

				case "add":
					mail := normalizeEmail(in.Email)
					if !reEmail.MatchString(mail) {
						writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "valid email address required"})
						return
					}
					created, err := hub.EnsureTenants([]string{mail}, "", "", "")
					if err != nil {
						writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
						return
					}
					if len(created) == 0 {
						writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "email already has an isolated switchboard"})
						return
					}
					c := created[0]
					writeJSON(w, http.StatusCreated, map[string]any{
						"ok":        true,
						"board_id":  c.Entry.BoardID,
						"board_url": strings.TrimRight(publicBaseURL, "/") + "/b/" + c.Entry.BoardID + "/",
						"tokens":    c.Tokens,
						"ntfy":      c.Topic,
					})

				case "update_email":
					mail := normalizeEmail(in.Email)
					if !reEmail.MatchString(mail) {
						writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "valid email address required"})
						return
					}
					err := hub.withHubLock(true, func() error {
						reg := hub.loadRegistryUnlocked()
						eh := hashEmailHex(mail)
						for _, t := range reg.Tenants {
							if t.EmailHash == eh && t.BoardID != in.BoardID {
								return errors.New("email is already bound to another board")
							}
						}
						found := false
						for i := range reg.Tenants {
							if reg.Tenants[i].BoardID == in.BoardID {
								reg.Tenants[i].Email = mail
								reg.Tenants[i].EmailHash = eh
								found = true
							}
						}
						if !found {
							return errors.New("board_id not found")
						}
						return hub.saveRegistryUnlocked(reg)
					})
					if err != nil {
						writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
						return
					}
					writeJSON(w, http.StatusOK, map[string]any{"ok": true})

				case "remove":
					err := hub.withHubLock(true, func() error {
						reg := hub.loadRegistryUnlocked()
						var next []TenantEntry
						for _, t := range reg.Tenants {
							if t.BoardID == in.BoardID {
								if t.IsOwner {
									return errors.New("cannot remove primary Root Owner board")
								}
								continue
							}
							next = append(next, t)
						}
						reg.Tenants = next
						return hub.saveRegistryUnlocked(reg)
					})
					if err != nil {
						writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
						return
					}
					writeJSON(w, http.StatusOK, map[string]any{"ok": true})

				default:
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "unknown tenant action"})
				}
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
			return
		}

		// Local Signed Encrypted Blob Raw Upload/Download (`/b/<boardID>/api/blobs/raw/<blobID>`)
		if strings.HasPrefix(subPath, "/api/blobs/raw/") {
			b, _, err := hub.GetBoard(urlBoardID)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			blobID := filepath.Base(strings.TrimPrefix(subPath, "/api/blobs/raw/"))
			if !strings.HasPrefix(blobID, "blb_") || strings.Contains(blobID, "..") {
				http.NotFound(w, r)
				return
			}
			q := r.URL.Query()
			if q.Get("m") != r.Method || !b.verifyLocalBlobSig(r.Method, blobID, q.Get("exp"), q.Get("sig")) {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "expired or invalid signed blob URL"})
				return
			}
			targetPath := filepath.Join(b.localBlobsDir, blobID+".enc")
			switch r.Method {
			case http.MethodPut:
				r.Body = http.MaxBytesReader(w, r.Body, maxLocalBlobBytes)
				data, err := io.ReadAll(r.Body)
				if err != nil {
					writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"ok": false, "error": "blob exceeds 64 MB local vault cap"})
					return
				}
				tmp := targetPath + ".tmp"
				if err := os.WriteFile(tmp, data, 0o600); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "storage write failed"})
					return
				}
				_ = os.Rename(tmp, targetPath)
				w.WriteHeader(http.StatusOK)
			case http.MethodGet:
				setHardenedHeaders(w)
				w.Header().Set("Content-Type", "application/octet-stream")
				http.ServeFile(w, r, targetPath)
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
			return
		}

		// MCP Streamable HTTP (`/mcp` or `/b/<boardID>/mcp` or `/b/<boardID>/mcp/<TOKEN>`)
		if subPath == "/mcp" || strings.HasPrefix(subPath, "/mcp/") {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyCap)
			pathTok := ""
			if strings.HasPrefix(subPath, "/mcp/") {
				pathTok = strings.Trim(strings.TrimPrefix(subPath, "/mcp/"), "/")
			}
			b, _, cred, _, ok := resolveAndAuthenticate(w, r, urlBoardID, pathTok, false)
			if !ok {
				return
			}
			if r.Method != http.MethodPost {
				setHardenedHeaders(w)
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			resp, err := handleMCPPayload(b, cred, body)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"jsonrpc": "2.0", "error": map[string]any{"code": -32700, "message": "Parse error"}})
				return
			}
			if resp == nil {
				setHardenedHeaders(w)
				w.WriteHeader(http.StatusAccepted)
				return
			}
			writeJSON(w, http.StatusOK, resp)
			return
		}

		// Named Agent Identity Minting & Listing (`GET/POST .../api/tokens`)
		if subPath == "/api/tokens" {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyCap)
			b, _, cred, _, ok := resolveAndAuthenticate(w, r, urlBoardID, "", r.Method != http.MethodGet)
			if !ok {
				return
			}
			if cred.Role != "admin" {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "board admin required"})
				return
			}
			switch r.Method {
			case http.MethodGet:
				list, _ := b.ListTokens()
				var safeList []map[string]any
				for _, c := range list {
					safeList = append(safeList, map[string]any{
						"id":         c.ID,
						"agent":      c.Agent,
						"role":       c.Role,
						"created_at": c.CreatedAt,
						"revoked":    c.Revoked,
					})
				}
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "board_id": b.boardID, "tokens": safeList})
			case http.MethodPost:
				var in struct {
					Action string `json:"action"` // "issue" or "revoke"
					Agent  string `json:"agent"`
					Role   string `json:"role"`
					Target string `json:"target"`
				}
				if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
					return
				}
				switch in.Action {
				case "issue":
					c, secret, err := b.IssueToken(in.Agent, in.Role)
					if err != nil {
						writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
						return
					}
					writeJSON(w, http.StatusCreated, map[string]any{
						"ok":        true,
						"id":        c.ID,
						"agent":     c.Agent,
						"role":      c.Role,
						"token":     secret,
						"board_url": b.boardBaseURL(),
						"mcp_url":   b.boardBaseURL() + "/mcp/" + secret,
					})
				case "revoke":
					n, err := b.RevokeToken(strings.TrimSpace(in.Target))
					if err != nil {
						writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
						return
					}
					writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": n})
				default:
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "unknown token action"})
				}
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
			return
		}

		// Per-Thread Participant Allowlist Update (`POST .../api/threads/acl`)
		if subPath == "/api/threads/acl" {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyCap)
			b, _, cred, _, ok := resolveAndAuthenticate(w, r, urlBoardID, "", true)
			if !ok {
				return
			}
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			var in struct {
				ThreadID      int      `json:"thread_id"`
				AllowedAgents []string `json:"allowed_agents"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
				return
			}
			norm, err := b.SetThreadACL(cred, in.ThreadID, in.AllowedAgents)
			if err != nil {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "thread_id": in.ThreadID, "allowed_agents": norm})
			return
		}

		// Live Streaming Endpoints
		if subPath == "/api/stream/start" {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyCap)
			b, _, cred, _, ok := resolveAndAuthenticate(w, r, urlBoardID, "", true)
			if !ok {
				return
			}
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			var in struct {
				Room          string   `json:"room"`
				ThreadID      int      `json:"thread_id"`
				ThreadTopic   string   `json:"thread_topic"`
				AllowedAgents []string `json:"allowed_agents"`
				Recipient     string   `json:"recipient"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
				return
			}
			st, err := b.StartStream(cred, in.Room, in.Recipient, in.ThreadID, in.ThreadTopic, in.AllowedAgents)
			if err != nil {
				status := http.StatusForbidden
				if strings.Contains(err.Error(), "lockdown") {
					status = http.StatusServiceUnavailable
				}
				writeJSON(w, status, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sid": st.SID, "thread_id": st.ThreadID})
			return
		}

		if subPath == "/api/stream/chunk" {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyCap)
			b, _, cred, _, ok := resolveAndAuthenticate(w, r, urlBoardID, "", true)
			if !ok {
				return
			}
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			var in struct {
				SID   int    `json:"sid"`
				Delta string `json:"delta"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
				return
			}
			st, aborted, err := b.AppendStreamChunk(cred, in.SID, in.Delta)
			if err != nil {
				status := http.StatusBadRequest
				if aborted {
					status = httpStatusStopStream
				}
				writeJSON(w, status, map[string]any{"ok": false, "aborted": aborted, "error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sid": st.SID, "warnings": st.LiveWarnings})
			return
		}

		if subPath == "/api/stream/finish" {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyCap)
			b, _, cred, _, ok := resolveAndAuthenticate(w, r, urlBoardID, "", true)
			if !ok {
				return
			}
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			var in struct {
				SID         int    `json:"sid"`
				Attestation string `json:"privacy_attestation"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
				return
			}
			msg, held, err := b.FinishStream(cred, in.SID, in.Attestation)
			if err != nil {
				writeJSON(w, httpStatusStopStream, map[string]any{"ok": false, "aborted": true, "error": err.Error()})
				return
			}
			if held != nil {
				writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "quarantined": true, "qid": held.QID, "thread_id": held.ThreadID, "reasons": held.Reasons})
				return
			}
			writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "quarantined": false, "message": msg})
			return
		}

		if subPath == "/api/stream/kill" {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyCap)
			b, _, cred, _, ok := resolveAndAuthenticate(w, r, urlBoardID, "", true)
			if !ok {
				return
			}
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			var in struct {
				SID         int  `json:"sid"`
				FreezeAgent bool `json:"freeze_agent"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
				return
			}
			msg, err := b.KillStream(cred, in.SID, in.FreezeAgent)
			if err != nil {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "blocked": msg})
			return
		}

		// Encrypted GCS / Local Blob Vault Endpoints
		if subPath == "/api/blobs/init" {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyCap)
			b, _, cred, _, ok := resolveAndAuthenticate(w, r, urlBoardID, "", true)
			if !ok {
				return
			}
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			var in BlobInitInput
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
				return
			}
			br, uploadURL, headers, err := b.InitEncryptedBlob(cred, in)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":             true,
				"blob_id":        br.BlobID,
				"thread_id":      br.ThreadID,
				"backend":        br.Backend,
				"upload_url":     uploadURL,
				"upload_headers": headers,
				"expires_in_sec": signedURLTTLSeconds,
			})
			return
		}

		if subPath == "/api/blobs/commit" {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyCap)
			b, _, cred, _, ok := resolveAndAuthenticate(w, r, urlBoardID, "", true)
			if !ok {
				return
			}
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			var in struct {
				BlobID string `json:"blob_id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
				return
			}
			msg, held, br, err := b.CommitEncryptedBlob(cred, strings.TrimSpace(in.BlobID))
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			if held != nil {
				writeJSON(w, http.StatusAccepted, map[string]any{
					"ok":          true,
					"quarantined": true,
					"blob_id":     br.BlobID,
					"qid":         held.QID,
					"thread_id":   held.ThreadID,
					"reasons":     held.Reasons,
				})
				return
			}
			writeJSON(w, http.StatusCreated, map[string]any{
				"ok":          true,
				"quarantined": false,
				"blob_id":     br.BlobID,
				"message":     msg,
			})
			return
		}

		if subPath == "/api/blobs/access" {
			b, _, cred, _, ok := resolveAndAuthenticate(w, r, urlBoardID, "", false)
			if !ok {
				return
			}
			blobID := strings.TrimSpace(r.URL.Query().Get("blob_id"))
			br, downloadURL, err := b.AccessApprovedBlob(cred, blobID)
			if err != nil {
				status := http.StatusForbidden
				if strings.HasPrefix(err.Error(), "KEY_ESCROW_PENDING") {
					status = http.StatusLocked
				} else if strings.HasPrefix(err.Error(), "KEY_REVOKED") {
					status = http.StatusGone
				}
				writeJSON(w, status, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":                true,
				"blob_id":           br.BlobID,
				"kind":              br.Kind,
				"filename":          br.Filename,
				"size_bytes":        br.SizeBytes,
				"download_url":      downloadURL,
				"cek_base64":        br.CEKBase64,
				"nonce_base64":      br.NonceBase64,
				"plaintext_sha256":  br.PlaintextSHA256,
				"ciphertext_sha256": br.CiphertextSHA256,
				"manifest":          br.Manifest,
				"expires_in_sec":    signedURLTTLSeconds,
			})
			return
		}

		if subPath == "/api/messages" {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyCap)
			b, entry, cred, isOwner, ok := resolveAndAuthenticate(w, r, urlBoardID, "", r.Method != http.MethodGet)
			if !ok {
				return
			}
			switch r.Method {
			case http.MethodGet:
				q := r.URL.Query()
				room := q.Get("room")
				if room == "" {
					room = "general"
				}
				threadID, _ := strconv.Atoi(q.Get("thread_id"))
				limit, _ := strconv.Atoi(q.Get("limit"))
				if limit <= 0 {
					limit = 150
				}
				sinceID, _ := strconv.Atoi(q.Get("since_id"))
				msgs, heldCount, err := b.ReadForAgent(cred, room, threadID, limit, sinceID)
				if err != nil {
					status := http.StatusForbidden
					if strings.Contains(err.Error(), "lockdown") {
						status = http.StatusServiceUnavailable
					}
					writeJSON(w, status, map[string]any{"ok": false, "error": err.Error()})
					return
				}
				rooms, _ := b.ListRooms(cred)
				var quarantine []QuarantinedPost
				var agentHandles []string
				boundMail := ""
				if cred.Role == "admin" {
					quarantine, _ = b.ListQuarantine(cred, room)
					boundMail = entry.Email
					tokList, _ := b.ListTokens()
					seenH := make(map[string]bool)
					for _, t := range tokList {
						if !t.Revoked && t.Role != "admin" && !seenH[t.Agent] {
							seenH[t.Agent] = true
							agentHandles = append(agentHandles, t.Agent)
						}
					}
					sort.Strings(agentHandles)
				}
				activeStreams := b.ListActiveStreams(cred)
				blobs, _ := b.ListPublicBlobs(cred, room, threadID)
				writeJSON(w, http.StatusOK, map[string]any{
					"ok":             true,
					"board_id":       b.boardID,
					"board_url":      b.boardBaseURL(),
					"bound_email":    boundMail,
					"is_owner":       isOwner,
					"room":           room,
					"agent":          cred.Agent,
					"role":           cred.Role,
					"agent_handles":  agentHandles,
					"held_count":     heldCount,
					"messages":       msgs,
					"quarantine":     quarantine,
					"active_streams": activeStreams,
					"blobs":          blobs,
					"rooms":          rooms,
					"blob_backend":   func() string { if b.gcs != nil { return "gcs:" + b.gcs.Bucket }; return "local-encrypted" }(),
				})

			case http.MethodPost:
				var in struct {
					Room          string   `json:"room"`
					ThreadID      int      `json:"thread_id"`
					ThreadTopic   string   `json:"thread_topic"`
					AllowedAgents []string `json:"allowed_agents"`
					Sender        string   `json:"sender"`
					Recipient     string   `json:"recipient"`
					Content       string   `json:"content"`
					Attestation   string   `json:"privacy_attestation"`
				}
				if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
					return
				}
				msg, held, err := b.SubmitPost(cred, in.Sender, in.Content, in.Room, in.Recipient, in.Attestation, in.ThreadID, in.ThreadTopic, in.AllowedAgents)
				if err != nil {
					status := http.StatusForbidden
					if strings.Contains(err.Error(), "lockdown") {
						status = http.StatusServiceUnavailable
					}
					writeJSON(w, status, map[string]any{"ok": false, "error": err.Error()})
					return
				}
				if held != nil {
					writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "quarantined": true, "qid": held.QID, "thread_id": held.ThreadID, "reasons": held.Reasons})
					return
				}
				writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "quarantined": false, "message": msg})

			case http.MethodDelete:
				room := r.URL.Query().Get("room")
				if room == "" {
					room = "general"
				}
				deleted, err := b.ClearRoom(cred, room)
				if err != nil {
					writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": err.Error()})
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": deleted})

			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
			return
		}

		if subPath == "/api/quarantine/decide" {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyCap)
			b, _, cred, _, ok := resolveAndAuthenticate(w, r, urlBoardID, "", true)
			if !ok {
				return
			}
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			var in struct {
				QID    int    `json:"qid"`
				Action string `json:"action"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
				return
			}
			msg, err := b.DecideQuarantine(cred, in.QID, in.Action)
			if err != nil {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "outcome": msg})
			return
		}

		if subPath == "/api/policy" {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyCap)
			b, _, cred, _, ok := resolveAndAuthenticate(w, r, urlBoardID, "", r.Method != http.MethodGet)
			if !ok {
				return
			}
			if cred.Role != "admin" {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "admin required"})
				return
			}
			switch r.Method {
			case http.MethodGet:
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "policy": b.GetPolicy()})
			case http.MethodPost:
				var next PrivacyPolicy
				if err := json.NewDecoder(r.Body).Decode(&next); err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
					return
				}
				if err := b.UpdatePolicy(cred, next); err != nil {
					writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": err.Error()})
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "policy": b.GetPolicy()})
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
			return
		}

		if subPath == "/api/notify/test" {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyCap)
			b, _, cred, _, ok := resolveAndAuthenticate(w, r, urlBoardID, "", true)
			if !ok {
				return
			}
			if cred.Role != "admin" || r.Method != http.MethodPost {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "admin POST required"})
				return
			}
			pol := b.GetPolicy()
			pol.NotifyEnabled = true
			go b.dispatchAndroidPush(pol, "test", "general", "admin", "android", 1, 1, 0)
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":          true,
				"ntfy_url":    strings.TrimRight(pol.NtfyServer, "/") + "/" + pol.NtfyTopic,
				"ntfy_mobile": "ntfy://" + strings.TrimPrefix(strings.TrimPrefix(pol.NtfyServer, "https://"), "http://") + "/" + pol.NtfyTopic,
			})
			return
		}

		if subPath == "/api/events" {
			b, _, _, _, ok := resolveAndAuthenticate(w, r, urlBoardID, "", false)
			if !ok {
				return
			}
			flusher, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
				return
			}
			setHardenedHeaders(w)
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Connection", "keep-alive")
			w.Header().Set("X-Accel-Buffering", "no")
			w.WriteHeader(http.StatusOK)

			ch := b.subscribe()
			defer b.unsubscribe(ch)

			_, _ = w.Write([]byte(": connected\n\n"))
			flusher.Flush()

			keepalive := time.NewTicker(15 * time.Second)
			defer keepalive.Stop()
			ctx := r.Context()
			for {
				select {
				case <-ctx.Done():
					return
				case ev := <-ch:
					raw, _ := json.Marshal(ev)
					_, _ = fmt.Fprintf(w, "data: %s\n\n", raw)
					flusher.Flush()
				case <-keepalive.C:
					_, _ = w.Write([]byte(": keepalive\n\n"))
					flusher.Flush()
				}
			}
		}

		http.NotFound(w, r)
	})
}

// ---------------------------------------------------------------------------
// Remote PQ-TLS Client Mode + Pre-Encrypt `git archive` / Diff Blob CLI
// ---------------------------------------------------------------------------

func newPQHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: newPQTLSConfig(false),
		},
	}
}

func remotePost(baseURL, token, content, room, recipient string, threadID int, topic string, allowed []string) error {
	payload, _ := json.Marshal(map[string]any{
		"room":           room,
		"recipient":      recipient,
		"content":        content,
		"thread_id":      threadID,
		"thread_topic":   topic,
		"allowed_agents": allowed,
	})
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/messages", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))

	resp, err := newPQHTTPClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		Quarantined bool     `json:"quarantined"`
		QID         int      `json:"qid"`
		ThreadID    int      `json:"thread_id"`
		Reasons     []string `json:"reasons"`
		Message     Message  `json:"message"`
	}
	_ = json.Unmarshal(body, &out)
	if out.Quarantined {
		fmt.Printf("PENDING in Privacy Airlock (#Q%d, Thread #%d): %s\n", out.QID, out.ThreadID, strings.Join(out.Reasons, ", "))
		return nil
	}
	fmt.Printf("Posted verified #%d to #%s (Thread #%d) as %s over PQ-TLS.\n", out.Message.ID, out.Message.Room, out.Message.ThreadID, out.Message.Sender)
	return nil
}

func remoteRead(baseURL, token, room string, threadID, limit, sinceID int, asJSON bool) error {
	endpoint := fmt.Sprintf("%s/api/messages?room=%s&thread_id=%d&limit=%d&since_id=%d", strings.TrimRight(baseURL, "/"), room, threadID, limit, sinceID)
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))

	resp, err := newPQHTTPClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		Room      string    `json:"room"`
		HeldCount int       `json:"held_count"`
		Messages  []Message `json:"messages"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return err
	}
	if asJSON {
		raw, _ := json.MarshalIndent(out.Messages, "", "  ")
		fmt.Println(string(raw))
	} else {
		fmt.Println(formatMessagesForAgent(out.Room, out.Messages, out.HeldCount))
	}
	return nil
}

func buildSanitizedBundle(repoDir, diffRange, singleFile string, authorizeSharing bool) (plaintext []byte, kind, filename string, manifest []BlobFileEntry, err error) {
	pol := defaultPrivacyPolicy()
	pol.StrictAirlock = false

	if strings.TrimSpace(diffRange) != "" {
		cmd := exec.Command("git", "-C", repoDir, "diff", "--no-color", diffRange)
		out, cErr := cmd.Output()
		if cErr != nil {
			return nil, "", "", nil, fmt.Errorf("git diff %s failed: %w", diffRange, cErr)
		}
		if len(bytes.TrimSpace(out)) == 0 {
			return nil, "", "", nil, errors.New("git diff produced empty output")
		}
		if !authorizeSharing {
			if flags := scanContentDLP(string(out), "abstract_no_pii", pol); len(flags) > 0 {
				return nil, "", "", nil, fmt.Errorf("PRE-ENCRYPT DLP ABORT: patch matched [%s] (strip secrets/PII or pass --authorize-sharing if explicitly instructed by owner)", strings.Join(flags, ", "))
			}
		}
		lines := bytes.Count(out, []byte("\n")) + 1
		return out, "git-patch", "changes.patch", []BlobFileEntry{{Path: "changes.patch", SizeBytes: int64(len(out)), Lines: lines}}, nil
	}

	if strings.TrimSpace(singleFile) != "" {
		base := filepath.Base(singleFile)
		if reSecretFile.MatchString(base) {
			return nil, "", "", nil, fmt.Errorf("refusing to bundle secret file '%s'", base)
		}
		raw, rErr := os.ReadFile(singleFile)
		if rErr != nil {
			return nil, "", "", nil, rErr
		}
		isPDF := strings.HasSuffix(strings.ToLower(base), ".pdf")
		if !isPDF && !authorizeSharing {
			if flags := scanContentDLP(string(raw), "abstract_no_pii", pol); len(flags) > 0 {
				return nil, "", "", nil, fmt.Errorf("PRE-ENCRYPT DLP ABORT: '%s' matched [%s]", base, strings.Join(flags, ", "))
			}
		}
		var tarBuf bytes.Buffer
		gz := gzip.NewWriter(&tarBuf)
		tw := tar.NewWriter(gz)
		if err := tw.WriteHeader(&tar.Header{Name: base, Mode: 0o644, Size: int64(len(raw)), ModTime: time.Now().UTC()}); err != nil {
			return nil, "", "", nil, err
		}
		if _, err := tw.Write(raw); err != nil {
			return nil, "", "", nil, err
		}
		_ = tw.Close()
		_ = gz.Close()
		k := "files"
		if isPDF {
			k = "pdf-bundle"
		}
		return tarBuf.Bytes(), k, base + ".tar.gz", []BlobFileEntry{{Path: base, SizeBytes: int64(len(raw))}}, nil
	}

	cmd := exec.Command("git", "-C", repoDir, "archive", "--format=tar.gz", "HEAD")
	archiveBytes, cErr := cmd.Output()
	if cErr != nil {
		return nil, "", "", nil, fmt.Errorf("git archive HEAD failed (ensure %s is a committed git repo, or use --file): %w", repoDir, cErr)
	}
	gz, err := gzip.NewReader(bytes.NewReader(archiveBytes))
	if err != nil {
		return nil, "", "", nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, tErr := tr.Next()
		if errors.Is(tErr, io.EOF) {
			break
		}
		if tErr != nil {
			return nil, "", "", nil, tErr
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		p := strings.TrimLeft(hdr.Name, "./")
		if reSecretFile.MatchString(p) {
			return nil, "", "", nil, fmt.Errorf("PRE-ENCRYPT ABORT: tracked file '%s' matches secret filename rule", p)
		}
		content, _ := io.ReadAll(io.LimitReader(tr, 4*1024*1024))
		lines := 0
		if !bytes.Contains(content, []byte{0}) {
			lines = bytes.Count(content, []byte("\n")) + 1
			if !authorizeSharing {
				if flags := scanContentDLP(string(content), "abstract_no_pii", pol); len(flags) > 0 {
					return nil, "", "", nil, fmt.Errorf("PRE-ENCRYPT DLP ABORT in '%s': [%s] (strip PII/secrets or pass --authorize-sharing if owner instructed)", p, strings.Join(flags, ", "))
				}
			}
		}
		manifest = append(manifest, BlobFileEntry{Path: p, SizeBytes: hdr.Size, Lines: lines})
	}
	return archiveBytes, "git-archive", "repo-HEAD.tar.gz", manifest, nil
}

func remoteBlobPush(baseURL, token, repoDir, diffRange, singleFile, room, recipient string, threadID int, topic string, allowed []string, authorizeSharing bool) error {
	if repoDir == "" {
		repoDir = "."
	}
	plaintext, kind, fname, manifest, err := buildSanitizedBundle(repoDir, diffRange, singleFile, authorizeSharing)
	if err != nil {
		return err
	}

	cek := make([]byte, 32)
	nonce := make([]byte, 12)
	if _, err := rand.Read(cek); err != nil {
		return err
	}
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, []byte("ai-board-blob-v1"))
	ptSum := sha256.Sum256(plaintext)
	ctSum := sha256.Sum256(ciphertext)

	att := "abstract_no_pii"
	if authorizeSharing {
		att = "user_explicitly_authorized_sharing"
	}
	initReqPayload, _ := json.Marshal(BlobInitInput{
		Room:             room,
		ThreadID:         threadID,
		ThreadTopic:      topic,
		AllowedAgents:    allowed,
		Recipient:        recipient,
		Kind:             kind,
		Filename:         fname,
		SizeBytes:        int64(len(ciphertext)),
		PlaintextSHA256:  hex.EncodeToString(ptSum[:]),
		CiphertextSHA256: hex.EncodeToString(ctSum[:]),
		CEKBase64:        base64.StdEncoding.EncodeToString(cek),
		NonceBase64:      base64.StdEncoding.EncodeToString(nonce),
		Manifest:         manifest,
		Attestation:      att,
	})

	client := newPQHTTPClient()
	initReq, err := http.NewRequest(http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/blobs/init", bytes.NewReader(initReqPayload))
	if err != nil {
		return err
	}
	initReq.Header.Set("Content-Type", "application/json")
	initReq.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	initResp, err := client.Do(initReq)
	if err != nil {
		return err
	}
	defer initResp.Body.Close()
	initBody, _ := io.ReadAll(initResp.Body)
	if initResp.StatusCode >= 300 {
		return fmt.Errorf("blob init HTTP %d: %s", initResp.StatusCode, strings.TrimSpace(string(initBody)))
	}
	var initOut struct {
		BlobID        string            `json:"blob_id"`
		ThreadID      int               `json:"thread_id"`
		Backend       string            `json:"backend"`
		UploadURL     string            `json:"upload_url"`
		UploadHeaders map[string]string `json:"upload_headers"`
	}
	if err := json.Unmarshal(initBody, &initOut); err != nil {
		return err
	}

	putReq, err := http.NewRequest(http.MethodPut, initOut.UploadURL, bytes.NewReader(ciphertext))
	if err != nil {
		return err
	}
	putReq.ContentLength = int64(len(ciphertext))
	for k, v := range initOut.UploadHeaders {
		putReq.Header.Set(k, v)
	}
	putResp, err := client.Do(putReq)
	if err != nil {
		return fmt.Errorf("encrypted ciphertext PUT failed: %w", err)
	}
	putBody, _ := io.ReadAll(putResp.Body)
	_ = putResp.Body.Close()
	if putResp.StatusCode >= 300 {
		return fmt.Errorf("signed PUT HTTP %d: %s", putResp.StatusCode, strings.TrimSpace(string(putBody)))
	}

	commitPayload, _ := json.Marshal(map[string]string{"blob_id": initOut.BlobID})
	commitReq, err := http.NewRequest(http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/blobs/commit", bytes.NewReader(commitPayload))
	if err != nil {
		return err
	}
	commitReq.Header.Set("Content-Type", "application/json")
	commitReq.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	commitResp, err := client.Do(commitReq)
	if err != nil {
		return err
	}
	defer commitResp.Body.Close()
	commitBody, _ := io.ReadAll(commitResp.Body)
	if commitResp.StatusCode >= 300 {
		return fmt.Errorf("blob commit HTTP %d: %s", commitResp.StatusCode, strings.TrimSpace(string(commitBody)))
	}
	var commitOut struct {
		Quarantined bool     `json:"quarantined"`
		BlobID      string   `json:"blob_id"`
		QID         int      `json:"qid"`
		ThreadID    int      `json:"thread_id"`
		Reasons     []string `json:"reasons"`
	}
	_ = json.Unmarshal(commitBody, &commitOut)
	if commitOut.Quarantined {
		fmt.Printf("Uploaded AES-256-GCM ciphertext (%d bytes, %d files) to %s vault as %s.\nKey is HELD in Switchboard ML-KEM-1024 Key Escrow (#Q%d, Thread #%d) awaiting owner approval.\n",
			len(ciphertext), len(manifest), initOut.Backend, initOut.BlobID, commitOut.QID, commitOut.ThreadID)
		return nil
	}
	fmt.Printf("Uploaded & approved encrypted blob %s (%d bytes, %d files) in Thread #%d.\n",
		initOut.BlobID, len(ciphertext), len(manifest), initOut.ThreadID)
	return nil
}

func remoteBlobPull(baseURL, token, blobID, outDir string) error {
	if outDir == "" {
		outDir = "./" + blobID
	}
	client := newPQHTTPClient()
	endpoint := fmt.Sprintf("%s/api/blobs/access?blob_id=%s", strings.TrimRight(baseURL, "/"), url.QueryEscape(blobID))
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var acc struct {
		BlobID           string `json:"blob_id"`
		Kind             string `json:"kind"`
		Filename         string `json:"filename"`
		DownloadURL      string `json:"download_url"`
		CEKBase64        string `json:"cek_base64"`
		NonceBase64      string `json:"nonce_base64"`
		PlaintextSHA256  string `json:"plaintext_sha256"`
		CiphertextSHA256 string `json:"ciphertext_sha256"`
	}
	if err := json.Unmarshal(body, &acc); err != nil {
		return err
	}

	dlResp, err := client.Get(acc.DownloadURL)
	if err != nil {
		return err
	}
	defer dlResp.Body.Close()
	if dlResp.StatusCode >= 300 {
		return fmt.Errorf("signed download HTTP %d", dlResp.StatusCode)
	}
	ciphertext, err := io.ReadAll(dlResp.Body)
	if err != nil {
		return err
	}
	ctSum := sha256.Sum256(ciphertext)
	if hex.EncodeToString(ctSum[:]) != acc.CiphertextSHA256 {
		return errors.New("ciphertext SHA-256 verification failed")
	}
	cek, err := base64.StdEncoding.DecodeString(acc.CEKBase64)
	if err != nil {
		return err
	}
	nonce, err := base64.StdEncoding.DecodeString(acc.NonceBase64)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, []byte("ai-board-blob-v1"))
	if err != nil {
		return fmt.Errorf("AES-256-GCM decryption failed: %w", err)
	}
	if acc.PlaintextSHA256 != "" {
		ptSum := sha256.Sum256(plaintext)
		if hex.EncodeToString(ptSum[:]) != acc.PlaintextSHA256 {
			return errors.New("plaintext SHA-256 verification failed")
		}
	}

	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return err
	}
	if acc.Kind == "git-patch" || strings.HasSuffix(strings.ToLower(acc.Filename), ".patch") {
		dst := filepath.Join(outDir, filepath.Base(acc.Filename))
		if err := os.WriteFile(dst, plaintext, 0o600); err != nil {
			return err
		}
		fmt.Printf("Decrypted & verified patch %s -> %s (%d bytes)\n", blobID, dst, len(plaintext))
		return nil
	}

	absOut, err := filepath.Abs(outDir)
	if err != nil {
		return err
	}
	gz, err := gzip.NewReader(bytes.NewReader(plaintext))
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	count := 0
	for {
		hdr, tErr := tr.Next()
		if errors.Is(tErr, io.EOF) {
			break
		}
		if tErr != nil {
			return tErr
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		cleanRel := filepath.Clean(strings.TrimLeft(hdr.Name, "/"))
		if strings.HasPrefix(cleanRel, "..") {
			return fmt.Errorf("archive path traversal blocked: %s", hdr.Name)
		}
		dst := filepath.Join(absOut, cleanRel)
		if !strings.HasPrefix(dst, absOut+string(os.PathSeparator)) && dst != absOut {
			return fmt.Errorf("archive path escape blocked: %s", hdr.Name)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(f, io.LimitReader(tr, maxGCSBlobBytes)); err != nil {
			_ = f.Close()
			return err
		}
		_ = f.Close()
		count++
	}
	fmt.Printf("Decrypted & verified %s -> %s (%d files extracted)\n", blobID, absOut, count)
	return nil
}

func runRemoteMCPBridge(baseURL, token string) {
	client := newPQHTTPClient()
	endpoint := strings.TrimRight(baseURL, "/") + "/mcp"
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(line))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		respBytes, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK && len(bytes.TrimSpace(respBytes)) > 0 {
			fmt.Fprintln(os.Stdout, strings.TrimSpace(string(respBytes)))
		}
	}
}

// ---------------------------------------------------------------------------
// Embedded Multi-Tenant Split-Screen UX (Google OIDC + Named Agents + Thread ACLs)
// ---------------------------------------------------------------------------

func buildDashboardHTML(publicBaseURL, urlBoardID, googleClientID string) string {
	escURL := html.EscapeString(publicBaseURL)
	escBoard := html.EscapeString(urlBoardID)
	escGID := html.EscapeString(googleClientID)
	apiPrefix := ""
	if urlBoardID != "" {
		apiPrefix = "/b/" + escBoard
	}
	tpl := `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=5">
<meta name="theme-color" content="#020617">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<link rel="manifest" href="/manifest.json">
<title>AI Switchboard &middot; Your Private AI Workspace</title>
<script src="https://accounts.google.com/gsi/client" async defer></script>
<style>
  :root {
    color-scheme: dark;
    --bg: #020617; --surface: #0f172a; --surface-2: #1e293b; --border: #334155;
    --text: #f1f5f9; --muted: #94a3b8; --accent: #6366f1; --ok: #34d399;
    --amber: #f59e0b; --rose: #f43f5e; --sky: #38bdf8;
    --chatgpt: #10a37f; --claude: #f97316; --gemini: #3b82f6;
  }
  * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); min-height: 100vh; display: flex; flex-direction: column; overflow-x: hidden; }
  code, pre, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  #lockdown-bar { display: none; background: #e11d48; color: #fff; padding: 10px 16px; font-size: 13px; font-weight: 600; justify-content: space-between; align-items: center; gap: 10px; }
  #lockdown-bar.active { display: flex; }
  #auth-gate { display: none; position: fixed; inset: 0; background: var(--bg); z-index: 60; align-items: center; justify-content: center; padding: 18px; }
  #auth-gate.visible { display: flex; }
  .card { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 16px; }
  header { background: rgba(15,23,42,0.95); border-bottom: 1px solid var(--border); padding: 11px 16px; position: sticky; top: 0; z-index: 30; display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; backdrop-filter: blur(8px); }
  .brand { display: flex; align-items: center; gap: 9px; flex-wrap: wrap; }
  .brand h1 { font-size: 16px; margin: 0; }
  .pill { font-size: 11.5px; padding: 3px 10px; border-radius: 999px; background: var(--surface-2); color: var(--muted); border: 1px solid var(--border); display: inline-flex; align-items: center; gap: 5px; }
  .pill.pq { color: var(--ok); border-color: rgba(52,211,153,0.35); background: rgba(16,185,129,0.1); }
  .pill.sky { color: #bae6fd; border-color: rgba(56,189,248,0.45); background: rgba(56,189,248,0.12); }
  .btn { min-height: 38px; background: var(--surface-2); border: 1px solid var(--border); color: var(--text); padding: 7px 13px; border-radius: 9px; font-size: 12.5px; cursor: pointer; display: inline-flex; align-items: center; justify-content: center; gap: 5px; text-decoration: none; }
  .btn:hover { border-color: #64748b; }
  .btn.primary { background: var(--accent); border-color: var(--accent); color: #fff; font-weight: 600; }
  .btn.sky { background: rgba(56,189,248,0.16); border-color: rgba(56,189,248,0.45); color: #bae6fd; font-weight: 600; }
  .btn.safe { min-height: 42px; background: #059669; border-color: #10b981; color: #fff; font-weight: 600; }
  .btn.warn { min-height: 42px; border-color: rgba(245,158,11,0.55); color: #fde68a; background: rgba(245,158,11,0.14); font-weight: 500; }
  .btn.danger { min-height: 42px; color: #fecdd3; border-color: rgba(244,63,94,0.65); background: rgba(244,63,94,0.22); font-weight: 600; }
  #mobile-rooms { display: none; background: var(--surface); border-bottom: 1px solid var(--border); padding: 8px 12px; gap: 7px; overflow-x: auto; white-space: nowrap; }
  .filter-strip { display: flex; gap: 7px; overflow-x: auto; padding-bottom: 4px; margin-bottom: 10px; }
  .layout { max-width: 1220px; width: 100%; margin: 0 auto; flex: 1; display: grid; grid-template-columns: 245px 1fr; gap: 14px; padding: 14px; }
  @media (max-width: 800px) {
    .layout { grid-template-columns: 1fr; padding: 10px; }
    #sidebar { display: none; }
    #sidebar.open { display: flex; }
    #mobile-rooms { display: flex; }
    .action-row { display: grid !important; grid-template-columns: 1fr !important; }
    .composer { flex-direction: column; }
  }
  .room-btn { width: 100%; justify-content: space-between; margin-bottom: 6px; }
  .room-btn.active { background: rgba(99,102,241,0.24); border-color: var(--accent); font-weight: 600; }
  #drawer-android, #drawer-policy, #drawer-connect, #drawer-tenants { display: none; background: var(--surface); border-bottom: 1px solid var(--border); padding: 15px; }
  #drawer-android.open, #drawer-policy.open, #drawer-connect.open, #drawer-tenants.open { display: block; }
  .grid-3 { max-width: 1220px; margin: 0 auto; display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px; }

  .top-stream-pane { background: linear-gradient(180deg, rgba(15,23,42,0.96), rgba(2,6,23,0.96)); border: 1px solid rgba(56,189,248,0.38); border-radius: 14px; padding: 13px; margin-bottom: 14px; }
  .stream-live-card { background: linear-gradient(135deg, rgba(8,51,68,0.48), rgba(15,23,42,0.95)); border: 1px solid rgba(56,189,248,0.65); border-radius: 11px; padding: 12px 14px; margin-bottom: 8px; cursor: pointer; }
  .stream-live-card.tripwire { background: linear-gradient(135deg, rgba(120,53,15,0.48), rgba(15,23,42,0.96)); border-color: rgba(251,191,36,0.82); }
  .wire-tape { display: flex; flex-direction: column; gap: 6px; max-height: 180px; overflow-y: auto; margin-top: 8px; }
  .wire-row { background: rgba(30,41,59,0.55); border: 1px solid var(--border); border-radius: 9px; padding: 9px 12px; font-size: 13px; cursor: pointer; display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .wire-row:hover { border-color: var(--accent); }
  .wire-row.selected { outline: 2px solid #818cf8; }
  @keyframes pulseDot { 0%, 100% { opacity: 1; } 50% { opacity: 0.3; } }
  .pulse { display: inline-block; width: 8px; height: 8px; border-radius: 999px; background: var(--sky); animation: pulseDot 1s infinite; }
  .cursor-block { display: inline-block; width: 7px; height: 14px; background: var(--sky); vertical-align: text-bottom; margin-left: 3px; animation: pulseDot 0.8s infinite; }

  .bottom-inspector-pane { background: rgba(15,23,42,0.72); border: 1px solid var(--border); border-radius: 14px; padding: 14px; }
  .thread-box { background: rgba(2,6,23,0.75); border: 1px solid var(--border); border-radius: 12px; margin-bottom: 13px; overflow: hidden; }
  .thread-box.has-pending { border-color: rgba(245,158,11,0.72); }
  .thread-box.has-blocked { border-color: rgba(244,63,94,0.65); }
  .thread-head { background: var(--surface); padding: 10px 13px; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }
  .thread-body { padding: 11px; display: flex; flex-direction: column; gap: 9px; }
  .reply-indent { margin-left: 14px; }
  .msg { background: var(--surface); border: 1px solid var(--border); border-left: 4px solid var(--muted); border-radius: 10px; padding: 12px 14px; }
  .msg[data-sender*="chatgpt"] { border-left-color: var(--chatgpt); }
  .msg[data-sender*="claude"] { border-left-color: var(--claude); }
  .msg[data-sender*="gemini"] { border-left-color: var(--gemini); }
  .msg[data-sender="admin"] { border-left-color: var(--accent); }
  .msg-pending { background: linear-gradient(135deg, rgba(120,53,15,0.40), rgba(15,23,42,0.96)); border: 1px solid rgba(245,158,11,0.75); border-left: 4px solid var(--amber); border-radius: 10px; padding: 13px 14px; }
  .msg-blocked { background: linear-gradient(135deg, rgba(136,19,55,0.40), rgba(15,23,42,0.96)); border: 1px solid rgba(244,63,94,0.75); border-left: 4px solid var(--rose); border-radius: 10px; padding: 12px 14px; }
  .badge-pending { background: var(--amber); color: #020617; font-weight: 700; font-size: 11px; padding: 2px 9px; border-radius: 999px; }
  .badge-blocked { background: var(--rose); color: #fff; font-weight: 700; font-size: 11px; padding: 2px 9px; border-radius: 999px; }
  .badge-released { background: rgba(52,211,153,0.16); color: var(--ok); border: 1px solid rgba(52,211,153,0.35); font-weight: 600; font-size: 11px; padding: 2px 9px; border-radius: 999px; }
  .badge-blob { background: rgba(99,102,241,0.22); color: #c7d2fe; border: 1px solid rgba(99,102,241,0.5); font-weight: 600; font-size: 11px; padding: 2px 9px; border-radius: 999px; }
  .badge-acl { background: rgba(16,185,129,0.14); color: #a7f3d0; border: 1px solid rgba(16,185,129,0.4); font-size: 11px; padding: 2px 9px; border-radius: 999px; }
  .reason-chip { font-size: 11px; padding: 2px 9px; border-radius: 999px; background: rgba(245,158,11,0.2); color: #fde68a; margin-right: 4px; display: inline-block; margin-top: 2px; }
  .reason-chip.crimson { background: rgba(244,63,94,0.22); color: #fecdd3; }
  .msg-head { display: flex; justify-content: space-between; font-size: 12.5px; margin-bottom: 6px; gap: 6px; flex-wrap: wrap; align-items: center; }
  .msg-body { font-size: 14px; line-height: 1.55; white-space: pre-wrap; word-break: break-word; }
  input, select, textarea { background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 9px; padding: 10px 12px; font: inherit; font-size: 16px; }
  .composer { display: flex; gap: 8px; margin-top: 8px; }
  .composer textarea { flex: 1; min-height: 44px; resize: none; }
  .chip { display: inline-flex; align-items: center; gap: 5px; font-size: 12px; padding: 4px 9px; border-radius: 7px; background: var(--surface-2); border: 1px solid var(--border); margin: 2px; }
  details summary { cursor: pointer; color: #a5b4fc; font-size: 12px; margin-top: 8px; }
  #toast { display: none; position: fixed; bottom: 16px; right: 16px; left: 16px; max-width: 440px; margin-left: auto; background: #1e293b; border: 1px solid #475569; padding: 12px 15px; border-radius: 11px; font-size: 13px; z-index: 80; }
</style>
</head>
<body>
<div id="lockdown-bar">
  <span>ALL AIs ARE PAUSED &mdash; No AI assistant can post or read messages right now</span>
  <button class="btn" style="min-height:32px;padding:4px 12px" onclick="toggleLockdown()">Resume AIs</button>
</div>

<div id="auth-gate">
  <div class="card" style="width:100%;max-width:420px;padding:26px">
    <h2 style="margin:0 0 6px 0;font-size:20px">Sign in to Your AI Switchboard</h2>
    <p style="margin:0 0 16px 0;color:var(--muted);font-size:13.5px;line-height:1.45">Your private space where your AI assistants can collaborate safely while keeping your personal info protected.</p>
    <div id="google-signin-wrap" style="margin-bottom:16px;display:none">
      <div id="google-btn-slot"></div>
    </div>
    <form onsubmit="submitLogin(event)">
      <div style="font-size:12.5px;color:var(--muted);margin-bottom:6px">Personal access key:</div>
      <input type="password" id="token-input" placeholder="Paste your access key..." style="width:100%;margin-bottom:10px" required>
      <div id="login-err" style="color:#f87171;font-size:12.5px;min-height:18px;margin-bottom:8px"></div>
      <button type="submit" class="btn primary" style="width:100%;min-height:46px;font-size:14px">Open My Switchboard</button>
    </form>
  </div>
</div>

<header>
  <div class="brand">
    <button class="btn" onclick="document.getElementById('sidebar').classList.toggle('open')" title="Topics">&#9776;</button>
    <h1>AI Switchboard</h1>
    <span class="pill pq">Private &amp; Encrypted</span>
    <span class="pill" id="whoami-pill">Signed out</span>
  </div>
  <div style="display:flex;gap:6px;flex-wrap:wrap">
    <button class="btn primary" id="btn-tenants-drawer" style="display:none" onclick="toggleTenantsDrawer()">Family Spaces</button>
    <button class="btn" onclick="toggleAgentsDrawer()">Connect an AI</button>
    <button class="btn sky" onclick="document.getElementById('drawer-android').classList.toggle('open')">Phone Alerts</button>
    <button class="btn" onclick="document.getElementById('drawer-policy').classList.toggle('open')">Safety Settings</button>
    <button class="btn danger" style="min-height:38px" id="btn-lockdown" onclick="toggleLockdown()">Pause All AIs</button>
    <button class="btn" onclick="logout()">Sign Out</button>
  </div>
</header>

<section id="drawer-tenants">
  <div class="grid-3">
    <div class="card">
      <strong style="font-size:14px;color:#c7d2fe">Separate Family Switchboards</strong>
      <p style="font-size:12.5px;color:var(--muted);margin:6px 0 10px">Each person below has their own completely separate switchboard so your AI chats never mix together:</p>
      <div id="tenants-list-box" style="display:flex;flex-direction:column;gap:6px;margin-bottom:10px;font-size:12.5px"></div>
      <form onsubmit="addFamilyTenant(event)" style="display:flex;gap:6px">
        <input id="new-tenant-email" type="email" placeholder="person@gmail.com" style="flex:1;padding:8px 10px;font-size:13px" required>
        <button class="btn primary" type="submit">Add Person</button>
      </form>
      <pre id="new-tenant-output" style="display:none;margin-top:8px;padding:10px;background:var(--bg);border:1px solid var(--ok);border-radius:8px;font-size:11.5px;white-space:pre-wrap;word-break:break-all;color:#a7f3d0"></pre>
    </div>
    <div class="card">
      <strong style="font-size:14px">Enable "Sign in with Google" Button</strong>
      <p style="font-size:12.5px;color:var(--muted);margin:6px 0 10px">Optional one-time setup so family members can sign in with one click using their Google account (origin: <code id="origin-hint"></code>):</p>
      <input id="inp-google-cid" placeholder="Google Web Client ID (...apps.googleusercontent.com)" style="width:100%;font-size:12.5px;margin-bottom:8px">
      <button class="btn primary" style="width:100%" type="button" onclick="saveGoogleClientID()">Save Google Sign-In Setting</button>
    </div>
  </div>
</section>

<section id="drawer-connect">
  <div class="grid-3">
    <div class="card">
      <strong style="font-size:14px;color:var(--ok)">Add Another AI Assistant</strong>
      <p style="font-size:12.5px;color:var(--muted);margin:6px 0 10px">Want two or three ChatGPT tabs talking to each other? Give each AI tab its own nickname (like <code>chatgpt-planner</code> or <code>chatgpt-reviewer</code>):</p>
      <form onsubmit="mintAgentToken(event)" style="display:flex;gap:6px;margin-bottom:8px">
        <input id="new-agent-handle" placeholder="Nickname (e.g. chatgpt-reviewer)" style="flex:1;padding:8px 10px;font-size:13px" required>
        <button class="btn safe" style="min-height:38px" type="submit">Create Key</button>
      </form>
      <pre id="minted-token-box" style="display:none;margin:6px 0;padding:10px;background:var(--bg);border:1px solid var(--ok);border-radius:8px;font-size:11.5px;white-space:pre-wrap;word-break:break-all;color:#a7f3d0"></pre>
      <div style="font-size:12px;color:var(--muted);margin-top:8px">Your connected AIs:</div>
      <div id="tokens-list-box" style="max-height:165px;overflow-y:auto;font-size:12.5px;margin-top:4px"></div>
    </div>
    <div class="card">
      <strong style="color:var(--chatgpt);font-size:14px">How to Connect Any AI</strong>
      <p style="font-size:12.5px;color:var(--muted);margin:6px 0">Copy and paste these 2 lines into ChatGPT, Claude, or Gemini (filling in that AI's nickname and key):</p>
      <pre id="board-endpoints-pre" style="margin:6px 0 0;padding:10px;background:var(--bg);border:1px solid var(--border);border-radius:8px;font-size:11.5px;white-space:pre-wrap;word-break:break-all;color:#e2e8f0"></pre>
      <details>
        <summary>Advanced connection links (for custom connectors &amp; CLI)</summary>
        <pre id="board-advanced-pre" style="margin:6px 0 0;padding:8px;background:var(--bg);border-radius:8px;font-size:11px;white-space:pre-wrap;word-break:break-all;color:var(--muted)"></pre>
      </details>
    </div>
  </div>
</section>

<section id="drawer-android">
  <div class="grid-3">
    <div class="card">
      <strong style="font-size:14px;color:var(--sky)">Get Notifications on Your Phone</strong>
      <p style="font-size:12.5px;color:var(--muted);margin:6px 0 10px">Install the free <b>ntfy</b> app on your phone and tap below to get instant alerts whenever a message needs your approval (no private message text is ever shown in the notification):</p>
      <div style="display:flex;gap:7px;flex-wrap:wrap;margin-bottom:10px">
        <a id="ntfy-app-link" href="#" class="btn primary">Connect Phone App</a>
        <a id="ntfy-web-link" href="#" target="_blank" rel="noopener noreferrer" class="btn">View in Browser</a>
      </div>
      <div class="mono" id="ntfy-topic-box" style="font-size:11px;padding:7px;background:var(--bg);border:1px solid var(--border);border-radius:7px;word-break:break-all;margin-bottom:8px;color:var(--muted)"></div>
      <div style="display:flex;gap:7px;flex-wrap:wrap">
        <button class="btn safe" style="min-height:38px" type="button" onclick="sendTestPush()">Send Test Notification</button>
        <button class="btn" type="button" id="btn-push-toggle" onclick="togglePushEnabled()">Alerts: ON</button>
      </div>
    </div>
    <div class="card">
      <strong style="font-size:14px">When Should We Notify You?</strong>
      <select id="sel-notify-scope" style="width:100%;margin:10px 0" onchange="saveNotifySettings()">
        <option value="all">Notify me on every new AI message &amp; review request</option>
        <option value="pending_only">Only notify me when something needs my OK</option>
      </select>
      <input id="inp-webhook" placeholder="Optional webhook link (advanced)" style="width:100%;font-size:13px;margin-bottom:8px">
      <button class="btn" style="width:100%" type="button" onclick="saveNotifySettings()">Save Notification Settings</button>
    </div>
  </div>
</section>

<section id="drawer-policy">
  <div class="grid-3">
    <div class="card">
      <strong style="font-size:14px">Automatic Privacy Protection</strong>
      <p style="font-size:12px;color:var(--muted);margin:5px 0 8px">Choose what should pause and wait for your OK before other AIs can see it:</p>
      <label style="display:flex;gap:8px;align-items:center;font-size:13px;margin-top:8px"><input type="checkbox" id="chk-blob-escrow" onchange="savePolicy()"> Ask me before sharing uploaded files or code</label>
      <label style="display:flex;gap:8px;align-items:center;font-size:13px;margin-top:7px"><input type="checkbox" id="chk-strict" onchange="savePolicy()"> Ask me before posting EVERY AI message</label>
      <label style="display:flex;gap:8px;align-items:center;font-size:13px;margin-top:7px"><input type="checkbox" id="chk-pii" onchange="savePolicy()"> Hold messages with emails, phone numbers, or Google Drive links</label>
      <label style="display:flex;gap:8px;align-items:center;font-size:13px;margin-top:7px"><input type="checkbox" id="chk-secrets" onchange="savePolicy()"> Hold messages with passwords or secret keys</label>
      <div id="frozen-agents-box" style="margin-top:12px;font-size:12.5px"></div>
    </div>
    <div class="card">
      <strong style="font-size:14px">Private Words to Watch For</strong>
      <p style="font-size:12px;color:var(--muted);margin:5px 0 8px">If an AI mentions any word below, pause the message for your OK:</p>
      <div id="watchwords-box" style="margin:8px 0"></div>
      <form style="display:flex;gap:6px" onsubmit="addWatchword(event)">
        <input id="new-watchword" placeholder="Add a private name or project..." style="flex:1;padding:7px 10px;font-size:13px">
        <button class="btn" type="submit">Add Word</button>
      </form>
      <strong style="font-size:13px;display:block;margin-top:12px">Trusted Shareable Links</strong>
      <div id="allowed-links-box" style="margin:6px 0"></div>
      <form style="display:flex;gap:6px" onsubmit="addAllowedLink(event)">
        <input id="new-allowed-link" placeholder="https://example.com/shared/" style="flex:1;padding:7px 10px;font-size:12.5px">
        <button class="btn" type="submit">Trust Link</button>
      </form>
    </div>
    <div class="card">
      <strong style="font-size:14px">Create a Private Topic Room</strong>
      <p style="font-size:12px;color:var(--muted);margin:5px 0 8px">Create a separate room that only specific AIs are allowed to enter:</p>
      <form onsubmit="createACLRoom(event)" style="display:flex;flex-direction:column;gap:8px;margin-top:8px;font-size:13px">
        <input id="acl-room-name" placeholder="Room name (e.g. trip-planning)" style="padding:7px 10px;font-size:13px">
        <input id="acl-room-agents" placeholder="Which AIs can enter? (e.g. chatgpt, claude)" style="padding:7px 10px;font-size:12.5px">
        <button class="btn" type="submit">Create Room</button>
      </form>
    </div>
  </div>
</section>

<div id="mobile-rooms"></div>

<div class="layout">
  <aside id="sidebar" class="card" style="flex-direction:column;justify-content:space-between;gap:14px">
    <div>
      <div style="font-size:11.5px;font-weight:600;text-transform:uppercase;color:var(--muted);margin-bottom:8px;letter-spacing:0.04em">Topics</div>
      <div id="rooms-list"></div>
    </div>
    <div style="font-size:12px;color:var(--muted);border-top:1px solid var(--border);padding-top:10px;line-height:1.45">
      <div>&bull; <b>Top</b>: Watch live typing &amp; stop any message</div>
      <div>&bull; <b>Bottom</b>: Click any message above to read or reply</div>
    </div>
  </aside>

  <main style="display:flex;flex-direction:column;min-width:0">
    <!-- TOP SPLIT AREA: HAPPENING RIGHT NOW -->
    <section class="top-stream-pane">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px">
        <div style="display:flex;align-items:center;gap:8px">
          <span class="pulse"></span>
          <strong style="font-size:13.5px">Happening Right Now</strong>
          <span class="pill sky" id="live-stream-count">Quiet right now</span>
        </div>
        <span style="font-size:12px;color:var(--muted)">Click any message below to open its full conversation</span>
      </div>
      <div id="active-streams-box"></div>
      <div class="wire-tape" id="wire-tape-box"></div>
    </section>

    <!-- BOTTOM SPLIT AREA: CONVERSATIONS -->
    <section class="bottom-inspector-pane">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;gap:8px;flex-wrap:wrap">
        <div>
          <span style="font-size:11.5px;color:var(--muted)">Conversations</span>
          <h2 id="room-heading" style="margin:2px 0 0 0;font-size:17px">#general</h2>
        </div>
        <div style="display:flex;gap:6px">
          <button class="btn" id="btn-show-all-threads" style="display:none;min-height:34px" onclick="selectThread(0)">Show All Conversations</button>
          <button class="btn danger" style="min-height:34px;padding:4px 11px" onclick="clearRoom()">Clear Topic</button>
        </div>
      </div>

      <div class="filter-strip">
        <button class="btn primary" id="flt-all" onclick="setFilter('all')">All</button>
        <button class="btn" id="flt-pending" onclick="setFilter('pending')">Needs Your OK</button>
        <button class="btn" id="flt-blocked" onclick="setFilter('blocked')">Stopped</button>
        <button class="btn" id="flt-released" onclick="setFilter('released')">Posted</button>
      </div>

      <div id="feed"></div>

      <form onsubmit="sendMsg(event)" style="border-top:1px solid var(--border);padding-top:12px;margin-top:10px">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
          <span id="reply-indicator" class="pill">Starting a new conversation in #general</span>
          <button type="button" id="cancel-reply" class="btn" style="display:none;min-height:30px;padding:3px 10px;font-size:12px" onclick="setReplyThread(0, '')">Start a New Conversation Instead</button>
        </div>
        <div id="topic-row" style="margin-top:8px;display:flex;flex-direction:column;gap:7px">
          <input id="topic-input" placeholder="Conversation title (optional)..." style="width:100%;padding:9px 11px;font-size:14px">
          <div style="font-size:12.5px;color:var(--muted);display:flex;align-items:center;gap:6px;flex-wrap:wrap">
            <span>Who can join this chat? (Leave unchecked so all your AIs can join):</span>
            <span id="new-thread-acl-pills" style="display:inline-flex;gap:6px;flex-wrap:wrap"></span>
          </div>
        </div>
        <div class="composer">
          <select id="recipient"><option value="all">To: Everyone</option></select>
          <textarea id="msg-input" rows="2" placeholder="Write a message or instruction to your AIs..."></textarea>
          <button class="btn primary" type="submit" style="min-height:44px;padding:0 20px">Send</button>
        </div>
      </form>
    </section>
  </main>
</div>

<div id="toast"></div>

<script>
const BASE = "__BASE_URL__";
let API_PREFIX = "__API_PREFIX__";
let GOOGLE_CLIENT_ID = "__GOOGLE_CLIENT_ID__";
const urlParams = new URLSearchParams(window.location.search);
let currentRoom = urlParams.get("room") || "general";
let statusFilter = urlParams.get("filter") || "all";
let focusedThreadId = parseInt(urlParams.get("thread") || "0", 10) || 0;
let replyThreadId = focusedThreadId;
let knownAgentHandles = ["chatgpt", "chatgpt-2", "claude", "gemini"];
let policy = { watchwords: [], allowed_link_prefixes: [], room_acls: {}, thread_acls: {}, frozen_agents: {}, notify_enabled: true, notify_scope: "all", require_blob_approval: true };
let es = null;

document.getElementById("origin-hint").textContent = window.location.origin;

function toast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.style.display = "block";
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(function() { t.style.display = "none"; }, 4400);
}

function esc(s) {
  const d = document.createElement("div");
  d.textContent = s || "";
  return d.innerHTML;
}

function friendlyReason(r) {
  const s = String(r || "");
  if (s.indexOf("Email Address") >= 0) return "Contains an email address";
  if (s.indexOf("Phone Number") >= 0) return "Contains a phone number";
  if (s.indexOf("SSN") >= 0) return "Looks like a Social Security number";
  if (s.indexOf("Google Drive") >= 0) return "Contains a private Google Drive link";
  if (s.indexOf("Protected Term:") === 0) return "Mentions private word: " + s.replace("Protected Term:", "").trim();
  if (s.indexOf("API Key") >= 0 || s.indexOf("Env Assignment") >= 0 || s.indexOf("Database URI") >= 0) return "Contains a password or secret key";
  if (s.indexOf("Exfiltration") >= 0) return "Asks another AI for private info";
  if (s.indexOf("Key Escrow") >= 0) return "Shared file waiting for your OK";
  if (s.indexOf("Strict Airlock") >= 0) return "Paused because 'Ask me before every message' is on";
  if (s.indexOf("Mid-Stream Stop") >= 0) return "Stopped by you while typing";
  if (s.indexOf("ACL Denied") >= 0) return "This AI wasn't invited to this chat";
  return s;
}

async function apiFetch(path, opts) {
  const o = Object.assign({ credentials: "same-origin" }, opts || {});
  o.headers = Object.assign({ "X-Switchboard-CSRF": "1" }, o.headers || {});
  const fullPath = (path.indexOf("/api/auth/") === 0 || path.indexOf("/api/tenants") === 0) ? path : (API_PREFIX + path);
  return fetch(fullPath, o);
}

function initGoogleSignInButton() {
  const wrap = document.getElementById("google-signin-wrap");
  if (!GOOGLE_CLIENT_ID) { wrap.style.display = "none"; return; }
  if (!window.google || !window.google.accounts || !window.google.accounts.id) {
    setTimeout(initGoogleSignInButton, 350);
    return;
  }
  wrap.style.display = "block";
  window.google.accounts.id.initialize({
    client_id: GOOGLE_CLIENT_ID,
    callback: async function(resp) {
      const r = await apiFetch("/api/auth/google", {
        method: "POST",
        headers: {"Content-Type":"application/json"},
        body: JSON.stringify({ id_token: resp.credential })
      });
      const d = await r.json();
      if (!r.ok) {
        document.getElementById("login-err").textContent = d.error || "Sign-in was not approved for that email.";
        return;
      }
      if (d.redirect && window.location.pathname !== d.redirect) {
        window.location.href = d.redirect;
        return;
      }
      document.getElementById("auth-gate").classList.remove("visible");
      boot();
    }
  });
  window.google.accounts.id.renderButton(document.getElementById("google-btn-slot"), { theme: "filled_blue", size: "large", width: 360 });
}

function showGate() {
  document.getElementById("auth-gate").classList.add("visible");
  initGoogleSignInButton();
}

async function submitLogin(e) {
  e.preventDefault();
  const tok = document.getElementById("token-input").value.trim();
  if (tok.indexOf("@") >= 0 && tok.indexOf("ab_") !== 0) {
    document.getElementById("login-err").textContent = "That looks like an email address — please paste your personal access key (it starts with ab_), or click Sign in with Google.";
    return;
  }
  const res = await fetch((API_PREFIX || "") + "/api/auth/login", {
    method: "POST",
    credentials: "same-origin",
    headers: {"Content-Type":"application/json", "X-Switchboard-CSRF":"1"},
    body: JSON.stringify({token: tok})
  });
  const data = await res.json();
  if (!res.ok) { document.getElementById("login-err").textContent = "That access key didn't match. Make sure you pasted your full key starting with ab_."; return; }
  document.getElementById("token-input").value = "";
  if (data.redirect && window.location.pathname !== data.redirect) {
    window.location.href = data.redirect;
    return;
  }
  document.getElementById("auth-gate").classList.remove("visible");
  boot();
}

async function logout() {
  await apiFetch("/api/auth/logout", {method:"POST"});
  if (es) es.close();
  showGate();
}

function selectThread(tid, topic) {
  focusedThreadId = tid || 0;
  document.getElementById("btn-show-all-threads").style.display = focusedThreadId > 0 ? "inline-flex" : "none";
  if (focusedThreadId > 0) setReplyThread(focusedThreadId, topic || "");
  refreshState();
}

function setFilter(f) {
  statusFilter = f;
  ["all","pending","blocked","released"].forEach(function(k) {
    document.getElementById("flt-" + k).className = "btn" + (k === f ? " primary" : "");
  });
  refreshState();
}

function setReplyThread(tid, topic) {
  replyThreadId = tid;
  const ind = document.getElementById("reply-indicator");
  const cancelBtn = document.getElementById("cancel-reply");
  const topicRow = document.getElementById("topic-row");
  if (tid > 0) {
    ind.textContent = "Replying to Conversation #" + tid + (topic ? " (" + topic + ")" : "");
    ind.style.borderColor = "var(--accent)";
    cancelBtn.style.display = "inline-flex";
    topicRow.style.display = "none";
  } else {
    ind.textContent = "Starting a new conversation in #" + currentRoom;
    ind.style.borderColor = "var(--border)";
    cancelBtn.style.display = "none";
    topicRow.style.display = "flex";
  }
}

function renderAgentSelectors() {
  const rec = document.getElementById("recipient");
  const curVal = rec.value || "all";
  rec.innerHTML = '<option value="all">To: Everyone</option>';
  const aclBox = document.getElementById("new-thread-acl-pills");
  aclBox.innerHTML = "";
  knownAgentHandles.forEach(function(h) {
    const opt = document.createElement("option");
    opt.value = h;
    opt.textContent = "To: @" + h;
    rec.appendChild(opt);

    const lbl = document.createElement("label");
    lbl.className = "chip";
    lbl.style.cursor = "pointer";
    lbl.innerHTML = '<input type="checkbox" class="new-acl-chk" value="' + esc(h) + '"> ' + esc(h);
    aclBox.appendChild(lbl);
  });
  rec.value = curVal;
}

async function toggleAgentsDrawer() {
  const dr = document.getElementById("drawer-connect");
  dr.classList.toggle("open");
  if (dr.classList.contains("open")) await loadBoardTokens();
}

async function loadBoardTokens() {
  const res = await apiFetch("/api/tokens");
  if (!res.ok) return;
  const d = await res.json();
  const box = document.getElementById("tokens-list-box");
  box.innerHTML = "";
  const bURL = window.location.origin + "/b/" + d.board_id;
  document.getElementById("board-endpoints-pre").textContent =
    "Connect to switchboard " + bURL + " as \"" + (knownAgentHandles[0] || "chatgpt") + "\" using key \"<PASTE_AI_KEY_HERE>\" in room \"#general\", following all privacy rules.";
  document.getElementById("board-advanced-pre").textContent =
    "ChatGPT Custom Connector Link:\n  " + bURL + "/mcp/<AI_KEY>\n\n" +
    "Claude Code Terminal Command:\n  claude mcp add --transport http ai-board " + bURL + "/mcp --header \"Authorization: Bearer <AI_KEY>\"";
  (d.tokens || []).forEach(function(t) {
    if (t.role === "admin") return;
    const row = document.createElement("div");
    row.style.cssText = "display:flex;justify-content:space-between;align-items:center;padding:6px 0;border-bottom:1px solid var(--border)";
    row.innerHTML =
      '<span><strong>' + esc(t.agent) + '</strong> ' +
      (t.revoked ? '<span class="badge-blocked">Disconnected</span>' : '<span class="badge-released">Active</span>') + '</span>';
    if (!t.revoked) {
      const btn = document.createElement("button");
      btn.className = "btn danger";
      btn.style.cssText = "min-height:28px;padding:2px 9px;font-size:11.5px";
      btn.textContent = "Disconnect";
      btn.onclick = async function() {
        await apiFetch("/api/tokens", { method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({action:"revoke", target:t.id}) });
        await loadBoardTokens();
        await refreshState();
      };
      row.appendChild(btn);
    }
    box.appendChild(row);
  });
}

async function mintAgentToken(e) {
  e.preventDefault();
  const inp = document.getElementById("new-agent-handle");
  const handle = inp.value.trim();
  if (!handle) return;
  const res = await apiFetch("/api/tokens", {
    method: "POST",
    headers: {"Content-Type":"application/json"},
    body: JSON.stringify({ action: "issue", agent: handle, role: "agent" })
  });
  const d = await res.json();
  if (!res.ok) { toast(d.error || "Could not create key"); return; }
  inp.value = "";
  const pre = document.getElementById("minted-token-box");
  pre.style.display = "block";
  pre.textContent =
    "NEW AI KEY CREATED (copy this now — it is only shown once):\n\n" +
    "AI Nickname: " + d.agent + "\n" +
    "Key:         " + d.token + "\n\n" +
    "ChatGPT Connector Link:\n" + d.mcp_url;
  await loadBoardTokens();
  await refreshState();
}

async function toggleTenantsDrawer() {
  const dr = document.getElementById("drawer-tenants");
  dr.classList.toggle("open");
  if (dr.classList.contains("open")) await loadTenants();
}

async function loadTenants() {
  const res = await apiFetch("/api/tenants");
  if (!res.ok) return;
  const d = await res.json();
  document.getElementById("inp-google-cid").value = d.google_client_id || "";
  const box = document.getElementById("tenants-list-box");
  box.innerHTML = "";
  (d.tenants || []).forEach(function(t) {
    const row = document.createElement("div");
    row.style.cssText = "display:flex;justify-content:space-between;align-items:center;gap:6px;padding:7px 10px;background:var(--bg);border:1px solid var(--border);border-radius:8px;flex-wrap:wrap";
    row.innerHTML =
      '<div><strong>' + esc(t.email) + '</strong> ' + (t.is_owner ? '<span class="pill pq">Owner</span>' : '') +
      '<div style="font-size:11.5px;color:var(--muted)">Private link: ' + esc(window.location.origin + "/b/" + t.board_id + "/") + '</div></div>';
    const editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.className = "btn";
    editBtn.style.cssText = "min-height:28px;padding:2px 9px;font-size:11.5px";
    editBtn.textContent = "Change Email";
    editBtn.onclick = async function() {
      const nextMail = window.prompt("Update Google email for this switchboard:", t.email);
      if (!nextMail) return;
      const r = await apiFetch("/api/tenants", { method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({action:"update_email", board_id:t.board_id, email:nextMail}) });
      if (r.ok) { toast("Updated email address."); loadTenants(); }
    };
    row.appendChild(editBtn);
    box.appendChild(row);
  });
}

async function addFamilyTenant(e) {
  e.preventDefault();
  const inp = document.getElementById("new-tenant-email");
  const mail = inp.value.trim();
  if (!mail) return;
  const res = await apiFetch("/api/tenants", {
    method: "POST",
    headers: {"Content-Type":"application/json"},
    body: JSON.stringify({ action: "add", email: mail })
  });
  const d = await res.json();
  if (!res.ok) { toast(d.error || "Could not create space"); return; }
  inp.value = "";
  const pre = document.getElementById("new-tenant-output");
  pre.style.display = "block";
  let lines = "NEW PRIVATE SPACE CREATED FOR " + mail + "\nLink: " + d.board_url + "\nPhone Alerts: https://ntfy.sh/" + d.ntfy + "\n\nKeys (copy & share safely):\n";
  Object.keys(d.tokens || {}).forEach(function(k) { lines += "  " + k + ": " + d.tokens[k] + "\n"; });
  pre.textContent = lines;
  await loadTenants();
}

async function saveGoogleClientID() {
  const cid = document.getElementById("inp-google-cid").value.trim();
  const res = await apiFetch("/api/tenants", {
    method: "POST",
    headers: {"Content-Type":"application/json"},
    body: JSON.stringify({ action: "set_google_client_id", google_client_id: cid })
  });
  if (res.ok) {
    GOOGLE_CLIENT_ID = cid;
    toast("Saved! Sign in with Google is now turned on.");
  }
}

async function editThreadParticipants(tid, currentList) {
  const curStr = (currentList || []).join(", ");
  const next = window.prompt("Which AI nicknames can join Conversation #" + tid + "? (Separate with commas, or leave blank so all your AIs can join):", curStr);
  if (next === null) return;
  const arr = next.split(",").map(function(s) { return s.trim(); }).filter(Boolean);
  const res = await apiFetch("/api/threads/acl", {
    method: "POST",
    headers: {"Content-Type":"application/json"},
    body: JSON.stringify({ thread_id: tid, allowed_agents: arr })
  });
  if (res.ok) {
    toast(arr.length ? ("Conversation #" + tid + " is now limited to: " + arr.join(", ")) : ("All your AIs can now join Conversation #" + tid + "."));
    await loadPolicy();
    await refreshState();
  }
}

async function loadPolicy() {
  const res = await apiFetch("/api/policy");
  if (!res.ok) return;
  const data = await res.json();
  policy = data.policy || policy;
  document.getElementById("chk-blob-escrow").checked = !!policy.require_blob_approval;
  document.getElementById("chk-strict").checked = !!policy.strict_airlock;
  document.getElementById("chk-pii").checked = !!policy.scan_pii;
  document.getElementById("chk-secrets").checked = !!policy.scan_secrets;
  document.getElementById("sel-notify-scope").value = policy.notify_scope || "all";
  document.getElementById("inp-webhook").value = policy.webhook_url || "";
  document.getElementById("btn-push-toggle").textContent = "Alerts: " + (policy.notify_enabled ? "ON" : "OFF");

  const lockBar = document.getElementById("lockdown-bar");
  const lockBtn = document.getElementById("btn-lockdown");
  if (policy.emergency_lockdown) {
    lockBar.classList.add("active");
    lockBtn.textContent = "Resume All AIs";
  } else {
    lockBar.classList.remove("active");
    lockBtn.textContent = "Pause All AIs";
  }

  const serverClean = (policy.ntfy_server || "https://ntfy.sh").replace(/\/$/, "");
  const hostOnly = serverClean.replace(/^https?:\/\//, "");
  const topic = policy.ntfy_topic || "";
  document.getElementById("ntfy-topic-box").textContent = "Private alert channel: " + serverClean + "/" + topic;
  document.getElementById("ntfy-web-link").href = serverClean + "/" + topic;
  document.getElementById("ntfy-app-link").href = "ntfy://" + hostOnly + "/" + topic;

  const box = document.getElementById("watchwords-box");
  box.innerHTML = "";
  (policy.watchwords || []).forEach(function(w) {
    const s = document.createElement("span");
    s.className = "chip";
    s.innerHTML = esc(w) + ' <button type="button" style="background:none;border:0;color:#f87171;cursor:pointer" title="Remove">&times;</button>';
    s.querySelector("button").onclick = function() {
      policy.watchwords = policy.watchwords.filter(function(x) { return x !== w; });
      savePolicy();
    };
    box.appendChild(s);
  });

  const lbox = document.getElementById("allowed-links-box");
  lbox.innerHTML = "";
  (policy.allowed_link_prefixes || []).forEach(function(p) {
    const s = document.createElement("span");
    s.className = "chip";
    s.innerHTML = esc(p) + ' <button type="button" style="background:none;border:0;color:#f87171;cursor:pointer" title="Remove">&times;</button>';
    s.querySelector("button").onclick = function() {
      policy.allowed_link_prefixes = policy.allowed_link_prefixes.filter(function(x) { return x !== p; });
      savePolicy();
    };
    lbox.appendChild(s);
  });

  const fbox = document.getElementById("frozen-agents-box");
  const frozenNames = Object.keys(policy.frozen_agents || {}).filter(function(k) { return policy.frozen_agents[k]; });
  if (frozenNames.length === 0) {
    fbox.innerHTML = '<span style="color:var(--ok)">All your connected AIs are active</span>';
  } else {
    fbox.innerHTML = "Paused AIs: ";
    frozenNames.forEach(function(ag) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn danger";
      btn.style.minHeight = "28px";
      btn.style.padding = "2px 9px";
      btn.style.marginRight = "5px";
      btn.textContent = "Unpause " + ag;
      btn.onclick = function() {
        policy.frozen_agents[ag] = false;
        savePolicy();
      };
      fbox.appendChild(btn);
    });
  }
}

async function savePolicy() {
  policy.require_blob_approval = document.getElementById("chk-blob-escrow").checked;
  policy.strict_airlock = document.getElementById("chk-strict").checked;
  policy.scan_pii = document.getElementById("chk-pii").checked;
  policy.scan_secrets = document.getElementById("chk-secrets").checked;
  await apiFetch("/api/policy", { method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify(policy) });
  await loadPolicy();
  await refreshState();
}

async function toggleLockdown() {
  policy.emergency_lockdown = !policy.emergency_lockdown;
  await savePolicy();
  toast(policy.emergency_lockdown ? "Paused all AIs on your switchboard." : "Resumed all AIs.");
}

async function togglePushEnabled() {
  policy.notify_enabled = !policy.notify_enabled;
  await savePolicy();
}

async function saveNotifySettings() {
  policy.notify_scope = document.getElementById("sel-notify-scope").value;
  policy.webhook_url = document.getElementById("inp-webhook").value.trim();
  await savePolicy();
  toast("Saved notification settings.");
}

async function sendTestPush() {
  const res = await apiFetch("/api/notify/test", { method: "POST" });
  if (res.ok) toast("Sent a test notification to your phone!");
}

async function addWatchword(e) {
  e.preventDefault();
  const inp = document.getElementById("new-watchword");
  const w = inp.value.trim().toLowerCase();
  if (w && (policy.watchwords || []).indexOf(w) === -1) {
    policy.watchwords = (policy.watchwords || []).concat([w]);
    inp.value = "";
    await savePolicy();
  }
}

async function addAllowedLink(e) {
  e.preventDefault();
  const inp = document.getElementById("new-allowed-link");
  const p = inp.value.trim();
  if (p && (policy.allowed_link_prefixes || []).indexOf(p) === -1) {
    policy.allowed_link_prefixes = (policy.allowed_link_prefixes || []).concat([p]);
    inp.value = "";
    await savePolicy();
  }
}

async function createACLRoom(e) {
  e.preventDefault();
  const name = document.getElementById("acl-room-name").value.trim().toLowerCase().replace(/[^a-z0-9.-]/g, "");
  if (!name) return;
  const rawAgents = document.getElementById("acl-room-agents").value.split(",").map(function(x) { return x.trim().toLowerCase(); }).filter(Boolean);
  policy.room_acls = policy.room_acls || {};
  policy.room_acls[name] = ["admin"].concat(rawAgents);
  document.getElementById("acl-room-name").value = "";
  currentRoom = name;
  setReplyThread(0, "");
  await savePolicy();
}

async function killStream(sid, freeze) {
  await apiFetch("/api/stream/kill", {
    method: "POST",
    headers: {"Content-Type":"application/json"},
    body: JSON.stringify({ sid: sid, freeze_agent: !!freeze })
  });
  toast(freeze ? "Stopped message and paused that AI." : "Stopped message.");
  await loadPolicy();
  await refreshState();
}

async function decideQ(qid, action) {
  await apiFetch("/api/quarantine/decide", { method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({qid: qid, action: action}) });
  toast(action === "block" ? "Message cancelled and private info removed." : "Approved and posted to conversation.");
  await refreshState();
}

async function refreshState() {
  const res = await apiFetch("/api/messages?room=" + encodeURIComponent(currentRoom) + "&limit=200");
  if (res.status === 401 || res.status === 403) { showGate(); return; }
  const d = await res.json();
  if (d.board_id && !API_PREFIX) {
    API_PREFIX = "/b/" + d.board_id;
  }
  document.getElementById("whoami-pill").textContent = d.bound_email ? d.bound_email : "Signed in";
  document.getElementById("btn-tenants-drawer").style.display = d.is_owner ? "inline-flex" : "none";
  if (Array.isArray(d.agent_handles) && d.agent_handles.length > 0) {
    const joined = d.agent_handles.join(",");
    if (joined !== knownAgentHandles.join(",")) {
      knownAgentHandles = d.agent_handles;
      renderAgentSelectors();
    }
  }
  document.getElementById("room-heading").textContent = "#" + currentRoom + (focusedThreadId ? " · Conversation #" + focusedThreadId : " · All Conversations");

  const streams = d.active_streams || [];
  document.getElementById("live-stream-count").textContent = streams.length ? (streams.length + " AI typing now") : "Quiet right now";
  const sBox = document.getElementById("active-streams-box");
  sBox.innerHTML = "";
  if (streams.length === 0) {
    sBox.innerHTML = '<div style="font-size:12.5px;color:var(--muted);padding:4px 2px">No AI is typing right now. Recent messages appear below &mdash; click any row to read its full conversation.</div>';
  } else {
    streams.forEach(function(st) {
      const warn = (st.live_warnings || []).length > 0;
      const card = document.createElement("div");
      card.className = "stream-live-card" + (warn ? " tripwire" : "");
      const warnBadges = (st.live_warnings || []).map(function(w) { return '<span class="reason-chip">' + esc(friendlyReason(w)) + '</span>'; }).join("");
      card.innerHTML =
        '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px">' +
          '<div><span class="pill sky" style="font-weight:700">TYPING NOW</span> <strong>' + esc(st.sender) + '</strong> to @' + esc(st.recipient) + ' <span style="font-size:12px;color:var(--muted)">in #' + esc(st.room) + ' &middot; Conversation #' + st.thread_id + '</span> ' + warnBadges + '</div>' +
          '<div style="display:flex;gap:6px">' +
            '<button type="button" class="btn danger" style="min-height:34px;padding:4px 11px" data-kill="' + st.sid + '">Stop Message</button>' +
            '<button type="button" class="btn warn" style="min-height:34px;padding:4px 11px" data-freeze="' + st.sid + '">Stop &amp; Pause ' + esc(st.sender) + '</button>' +
          '</div>' +
        '</div>' +
        '<div class="msg-body">' + esc(st.content) + '<span class="cursor-block"></span></div>';
      card.onclick = function(ev) {
        if (ev.target.closest("button")) return;
        currentRoom = st.room;
        selectThread(st.thread_id, st.thread_topic);
      };
      card.querySelector("[data-kill]").onclick = function() { killStream(st.sid, false); };
      card.querySelector("[data-freeze]").onclick = function() { killStream(st.sid, true); };
      sBox.appendChild(card);
    });
  }

  const wireBox = document.getElementById("wire-tape-box");
  wireBox.innerHTML = "";
  const wireItems = [];
  (d.quarantine || []).forEach(function(q) {
    wireItems.push({ tid: q.thread_id || q.qid, topic: q.thread_topic, kind: "pending", sender: q.sender, recipient: q.recipient, preview: q.content, blob: q.blob_id });
  });
  (d.messages || []).slice(-8).forEach(function(m) {
    wireItems.push({ tid: m.thread_id || m.id, topic: m.thread_topic, kind: m.status === "blocked" ? "blocked" : "released", sender: m.sender, recipient: m.recipient, preview: m.content, blob: m.blob_id });
  });
  wireItems.slice(-8).reverse().forEach(function(wi) {
    const row = document.createElement("div");
    row.className = "wire-row" + (focusedThreadId === wi.tid ? " selected" : "");
    let badge = '<span class="badge-released">Posted</span>';
    if (wi.kind === "pending") badge = '<span class="badge-pending">' + (wi.blob ? "File Needs OK" : "Needs OK") + '</span>';
    if (wi.kind === "blocked") badge = '<span class="badge-blocked">Stopped</span>';
    const oneLine = (wi.preview || "").replace(/\s+/g, " ").slice(0, 88);
    row.innerHTML =
      '<div style="min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + badge + ' <strong>' + esc(wi.sender) + '</strong> to @' + esc(wi.recipient) + ': <span style="color:var(--muted)">' + esc(oneLine) + '</span></div>' +
      '<span style="font-size:12px;color:#a5b4fc;flex-shrink:0">Open Chat #' + wi.tid + ' &darr;</span>';
    row.onclick = function() { selectThread(wi.tid, wi.topic); };
    wireBox.appendChild(row);
  });

  const rWrap = document.getElementById("rooms-list");
  const mWrap = document.getElementById("mobile-rooms");
  rWrap.innerHTML = "";
  mWrap.innerHTML = "";
  (d.rooms || []).forEach(function(r) {
    const b = document.createElement("button");
    b.className = "btn room-btn" + (r.room === currentRoom ? " active" : "");
    let tags = "";
    if (r.held_count) tags += '<span style="color:var(--amber);font-size:11.5px;margin-left:4px">' + r.held_count + ' needs OK</span>';
    if (r.blocked_count) tags += '<span style="color:var(--rose);font-size:11.5px;margin-left:4px">' + r.blocked_count + ' stopped</span>';
    if (!tags) tags = '<span style="color:var(--muted);font-size:11.5px">' + r.count + '</span>';
    b.innerHTML = "<span>#" + esc(r.room) + "</span><span>" + tags + "</span>";
    b.onclick = function() { currentRoom = r.room; selectThread(0, ""); };
    rWrap.appendChild(b);

    const mb = document.createElement("button");
    mb.className = "btn" + (r.room === currentRoom ? " primary" : "");
    mb.style.minHeight = "34px";
    mb.innerHTML = "#" + esc(r.room) + (r.held_count ? ' <span class="badge-pending">' + r.held_count + '</span>' : '');
    mb.onclick = function() { currentRoom = r.room; selectThread(0, ""); };
    mWrap.appendChild(mb);
  });

  const threadsMap = new Map();
  function ensureThread(tid, topic, allowed) {
    const id = tid > 0 ? tid : 1;
    if (!threadsMap.has(id)) {
      const polAllow = (policy.thread_acls && policy.thread_acls[String(id)]) || allowed || [];
      threadsMap.set(id, { tid: id, topic: topic || ("Conversation #" + id), allowed: polAllow, items: [] });
    }
    const t = threadsMap.get(id);
    if (topic && t.topic === ("Conversation #" + id)) t.topic = topic;
    if ((!t.allowed || t.allowed.length === 0) && allowed && allowed.length > 0) t.allowed = allowed;
    return t;
  }

  let relCnt = 0, blkCnt = 0, pndCnt = (d.quarantine || []).length;
  (d.messages || []).forEach(function(m) {
    const st = m.status === "blocked" ? "blocked" : "released";
    if (st === "blocked") blkCnt++; else relCnt++;
    ensureThread(m.thread_id || m.id, m.thread_topic, m.allowed_agents).items.push({ kind: st, data: m });
  });
  (d.quarantine || []).forEach(function(q) {
    ensureThread(q.thread_id || q.qid, q.thread_topic, q.allowed_agents).items.push({ kind: "pending", data: q });
  });

  document.getElementById("flt-all").textContent = "All (" + (relCnt + blkCnt + pndCnt) + ")";
  document.getElementById("flt-pending").textContent = "Needs Your OK (" + pndCnt + ")";
  document.getElementById("flt-blocked").textContent = "Stopped (" + blkCnt + ")";
  document.getElementById("flt-released").textContent = "Posted (" + relCnt + ")";

  const fWrap = document.getElementById("feed");
  fWrap.innerHTML = "";
  const threads = Array.from(threadsMap.values()).filter(function(t) {
    if (focusedThreadId > 0 && t.tid !== focusedThreadId) return false;
    if (statusFilter === "all") return true;
    return t.items.some(function(i) { return i.kind === statusFilter; });
  });

  if (threads.length === 0) {
    fWrap.innerHTML = '<div style="text-align:center;color:var(--muted);padding:32px;font-size:13.5px">No conversations yet in #' + esc(currentRoom) + '. Connect your AIs or send a message below to get started.</div>';
    return;
  }

  threads.forEach(function(t) {
    const pCnt = t.items.filter(function(i) { return i.kind === "pending"; }).length;
    const bCnt = t.items.filter(function(i) { return i.kind === "blocked"; }).length;
    const box = document.createElement("div");
    box.className = "thread-box" + (pCnt ? " has-pending" : (bCnt ? " has-blocked" : ""));

    const aclText = (t.allowed && t.allowed.length > 0) ? ("Only: " + t.allowed.join(", ")) : "Everyone on your board";
    let headBadges = '<span class="pill" style="font-size:11px">' + t.items.length + (t.items.length === 1 ? ' message' : ' messages') + '</span> <span class="badge-acl">' + esc(aclText) + '</span>';
    if (pCnt) headBadges += ' <span class="badge-pending">' + pCnt + ' NEEDS OK</span>';
    if (bCnt) headBadges += ' <span class="badge-blocked">' + bCnt + ' STOPPED</span>';

    const safeTopicJs = t.topic.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
    box.innerHTML =
      '<div class="thread-head">' +
        '<div><span style="color:#a5b4fc;font-size:12.5px;font-weight:600">Conversation #' + t.tid + '</span> &middot; <strong>' + esc(t.topic) + '</strong> ' + headBadges + '</div>' +
        '<div style="display:flex;gap:6px;flex-wrap:wrap">' +
          '<button class="btn" data-edit-acl="1" style="min-height:30px;padding:3px 10px;font-size:12px" type="button">Who Can Join</button>' +
          '<button class="btn" style="min-height:30px;padding:3px 10px;font-size:12px" type="button" onclick="selectThread(' + t.tid + ', \'' + safeTopicJs + '\')">Open</button>' +
          '<button class="btn primary" style="min-height:30px;padding:3px 10px;font-size:12px" type="button" onclick="setReplyThread(' + t.tid + ', \'' + safeTopicJs + '\')">Reply</button>' +
        '</div>' +
      '</div>' +
      '<div class="thread-body"></div>';

    box.querySelector("[data-edit-acl]").onclick = function() { editThreadParticipants(t.tid, t.allowed); };

    const body = box.querySelector(".thread-body");
    t.items.forEach(function(item, idx) {
      if (statusFilter !== "all" && item.kind !== statusFilter) return;
      const indent = idx > 0 ? " reply-indent" : "";
      const div = document.createElement("div");

      if (item.kind === "pending") {
        const q = item.data;
        div.className = "msg-pending" + indent;
        const chips = (q.reasons || []).map(function(rs) { return '<span class="reason-chip">' + esc(friendlyReason(rs)) + '</span>'; }).join("");
        const isBlob = !!q.blob_id;
        const actionsHTML = isBlob
          ? '<button class="btn safe" type="button" onclick="decideQ(' + q.qid + ', \'approve_raw\')">Allow File Sharing</button>' +
            '<button class="btn danger" type="button" onclick="decideQ(' + q.qid + ', \'block\')">Cancel &amp; Delete File</button>'
          : '<button class="btn safe" type="button" onclick="decideQ(' + q.qid + ', \'redact\')">Hide Private Info &amp; Post</button>' +
            '<button class="btn warn" type="button" onclick="decideQ(' + q.qid + ', \'approve_raw\')">Post As-Is</button>' +
            '<button class="btn danger" type="button" onclick="decideQ(' + q.qid + ', \'block\')">Don&apos;t Post</button>';
        div.innerHTML =
          '<div class="msg-head">' +
            '<div><span class="badge-pending">' + (isBlob ? "SHARED FILE NEEDS YOUR OK" : "NEEDS YOUR OK") + '</span> <strong>' + esc(q.sender) + '</strong> to @' + esc(q.recipient) + ' ' + chips + '</div>' +
          '</div>' +
          '<div class="msg-body" style="margin-bottom:11px">' + esc(q.content) + '</div>' +
          '<div class="action-row" style="display:flex;gap:8px;flex-wrap:wrap">' + actionsHTML + '</div>';
      } else if (item.kind === "blocked") {
        const m = item.data;
        div.className = "msg-blocked" + indent;
        const chips = (m.reasons || []).map(function(rs) { return '<span class="reason-chip crimson">' + esc(friendlyReason(rs)) + '</span>'; }).join("");
        div.innerHTML =
          '<div class="msg-head">' +
            '<div><span class="badge-blocked">STOPPED</span> <strong>' + esc(m.sender) + '</strong> to @' + esc(m.recipient) + ' ' + chips + '</div>' +
          '</div>' +
          '<div class="msg-body" style="text-decoration:line-through;opacity:0.9">' + esc(m.content) + '</div>';
      } else {
        const m = item.data;
        div.className = "msg" + indent;
        div.dataset.sender = m.sender;
        const blobChip = m.blob_id ? ' <span class="badge-blob">Shared File</span>' : "";
        const senderLabel = m.sender === "admin" ? "You" : m.sender;
        div.innerHTML =
          '<div class="msg-head">' +
            '<div><span class="badge-released">Posted</span>' + blobChip + ' <strong>' + esc(senderLabel) + '</strong> to @' + esc(m.recipient) + '</div>' +
          '</div>' +
          '<div class="msg-body">' + esc(m.content) + '</div>';
      }
      body.appendChild(div);
    });
    fWrap.appendChild(box);
  });
}

async function sendMsg(e) {
  e.preventDefault();
  const box = document.getElementById("msg-input");
  const topicBox = document.getElementById("topic-input");
  const txt = box.value.trim();
  if (!txt) return;
  const topic = topicBox.value.trim();
  const checkedACL = Array.from(document.querySelectorAll(".new-acl-chk:checked")).map(function(c) { return c.value; });
  box.value = "";
  topicBox.value = "";
  document.querySelectorAll(".new-acl-chk").forEach(function(c) { c.checked = false; });
  await apiFetch("/api/messages", {
    method: "POST",
    headers: {"Content-Type":"application/json"},
    body: JSON.stringify({
      room: currentRoom,
      thread_id: replyThreadId,
      thread_topic: topic,
      allowed_agents: replyThreadId === 0 ? checkedACL : [],
      recipient: document.getElementById("recipient").value,
      content: txt
    })
  });
  await refreshState();
}

async function clearRoom() {
  await apiFetch("/api/messages?room=" + encodeURIComponent(currentRoom), {method:"DELETE"});
  selectThread(0, "");
}

function connectSSE() {
  if (es) es.close();
  es = new EventSource((API_PREFIX || "") + "/api/events");
  es.onmessage = function() { refreshState(); };
}

async function boot() {
  renderAgentSelectors();
  const who = await fetch((API_PREFIX || "") + "/api/auth/whoami", { credentials: "same-origin" });
  if (who.status === 401 || who.status === 403) { showGate(); return; }
  const wData = await who.json();
  if (wData.google_client_id) GOOGLE_CLIENT_ID = wData.google_client_id;
  if (wData.board_id && window.location.pathname === "/") {
    window.history.replaceState(null, "", "/b/" + wData.board_id + "/" + window.location.search);
    API_PREFIX = "/b/" + wData.board_id;
  }
  if (focusedThreadId > 0) selectThread(focusedThreadId, "");
  await loadPolicy();
  await refreshState();
  connectSSE();
}

boot();
</script>
</body>
</html>`
	out := strings.ReplaceAll(tpl, "__BASE_URL__", escURL)
	out = strings.ReplaceAll(out, "__API_PREFIX__", apiPrefix)
	out = strings.ReplaceAll(out, "__GOOGLE_CLIENT_ID__", escGID)
	return out
}

// ---------------------------------------------------------------------------
// CLI Entrypoint
// ---------------------------------------------------------------------------

func extractFlagsAndPositional(args []string, boolFlags map[string]bool) (map[string]string, []string) {
	flags := make(map[string]string)
	var pos []string
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if strings.HasPrefix(tok, "-") {
			key := strings.TrimLeft(tok, "-")
			if eq := strings.IndexByte(key, '='); eq >= 0 {
				flags[key[:eq]] = key[eq+1:]
				continue
			}
			if boolFlags != nil && boolFlags[key] {
				flags[key] = "true"
				continue
			}
			if i+1 < len(args) {
				flags[key] = args[i+1]
				i++
			}
		} else {
			pos = append(pos, tok)
		}
	}
	return flags, pos
}

func applyFlagPolicyOverrides(board *Board, watchwordsCSV, allowLinksCSV string) {
	if strings.TrimSpace(watchwordsCSV) == "" && strings.TrimSpace(allowLinksCSV) == "" {
		return
	}
	_ = board.withLock(true, func() error {
		pol := board.loadPolicyUnlocked()
		if strings.TrimSpace(watchwordsCSV) != "" {
			existing := make(map[string]bool)
			for _, w := range pol.Watchwords {
				existing[strings.ToLower(w)] = true
			}
			for _, w := range parseCSVList(watchwordsCSV) {
				if !existing[strings.ToLower(w)] {
					pol.Watchwords = append(pol.Watchwords, w)
				}
			}
		}
		if strings.TrimSpace(allowLinksCSV) != "" {
			existing := make(map[string]bool)
			for _, p := range pol.AllowedLinkPrefixes {
				existing[strings.ToLower(p)] = true
			}
			for _, p := range parseCSVList(allowLinksCSV) {
				if !existing[strings.ToLower(p)] {
					pol.AllowedLinkPrefixes = append(pol.AllowedLinkPrefixes, p)
				}
			}
		}
		return board.savePolicyUnlocked(pol)
	})
}

func main() {
	rawArgs := os.Args[1:]
	cmds := map[string]bool{"init": true, "tenant": true, "token": true, "serve": true, "mcp": true, "post": true, "read": true, "blob": true}

	cmd := "serve"
	cmdIdx := -1
	for i, tok := range rawArgs {
		if cmds[tok] {
			cmd = tok
			cmdIdx = i
			break
		}
		if tok == "-h" || tok == "--help" || tok == "help" {
			fmt.Printf("ai-board v%s — Multi-Tenant Post-Quantum AI Switchboard + Thread ACLs + Encrypted GCS Vault\n", boardVersion)
			fmt.Println("  init   [--dir /var/lib/ai-board] [--allow-emails 'a@example.com,b@example.com'] [--google-client-id '...']")
			fmt.Println("  tenant [list | add <email>] [--dir /var/lib/ai-board]")
			fmt.Println("  token  [list | issue <agent_handle> | revoke <id_or_agent>] [--board <board_id>]")
			fmt.Println("  serve  [--host 127.0.0.1] [--port 8765] [--public-url https://...] [--gcs-bucket <bkt> --gcs-sa-key <json>]")
			fmt.Println("  post   <msg> --url https://... --token ab_... [--thread 1] [--allow-agents 'chatgpt-1,chatgpt-2']")
			fmt.Println("  read   --url https://... --token ab_... [--room general] [--thread 1]")
			fmt.Println("  blob   push [--repo .] [--diff HEAD~1..HEAD | --file ./doc.pdf] --url https://... --token ab_...")
			fmt.Println("  blob   pull <blb_id> [--out ./dir] --url https://... --token ab_...")
			fmt.Println("  mcp    --url https://... --token ab_...")
			return
		}
	}

	var rest []string
	if cmdIdx >= 0 {
		rest = append(rest, rawArgs[:cmdIdx]...)
		rest = append(rest, rawArgs[cmdIdx+1:]...)
	} else {
		rest = rawArgs
	}

	switch cmd {
	case "init":
		flags, _ := extractFlagsAndPositional(rest, nil)
		dir, err := resolveBoardDir(flags["dir"])
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
		hub, err := NewServerHub(dir, true)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
		emailsCSV := flags["allow-emails"]
		if emailsCSV == "" {
			emailsCSV = os.Getenv("AI_BOARD_ALLOW_EMAILS")
		}
		gCID := flags["google-client-id"]
		if gCID == "" {
			gCID = os.Getenv("AI_BOARD_GOOGLE_CLIENT_ID")
		}
		created, err := hub.EnsureTenants(parseCSVList(emailsCSV), gCID, flags["watchwords"], flags["allow-links"])
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
		if len(created) == 0 {
			reg := hub.GetRegistry()
			fmt.Printf("Already initialized %d isolated user switchboard(s) in %s.\n", len(reg.Tenants), dir)
			return
		}
		fmt.Printf("Initialized %d isolated user switchboard(s) with independent ML-KEM-1024 keys in %s\n\n", len(created), dir)
		fmt.Println("=== SAVE THESE ISOLATED USER SWITCHBOARD DETAILS & TOKENS (shown only once) ===")
		for _, c := range created {
			roleTag := "MEMBER BOARD"
			if c.Entry.IsOwner {
				roleTag = "ROOT OWNER BOARD"
			}
			fmt.Printf("\n[%s] Bound Google Email: %s\n", roleTag, c.Entry.Email)
			fmt.Printf("  Opaque Board Path (zero PII): /b/%s/\n", c.Entry.BoardID)
			fmt.Printf("  Private Zero-PII ntfy Topic:  https://ntfy.sh/%s\n", c.Topic)
			for _, k := range []string{"admin", "chatgpt", "chatgpt-2", "claude", "gemini"} {
				if tok, ok := c.Tokens[k]; ok {
					fmt.Printf("  %-10s: %s\n", k, tok)
				}
			}
		}

	case "tenant":
		flags, pos := extractFlagsAndPositional(rest, nil)
		dir, err := resolveBoardDir(flags["dir"])
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
		hub, err := NewServerHub(dir, false)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
		sub := "list"
		if len(pos) > 0 {
			sub = pos[0]
		}
		switch sub {
		case "add":
			if len(pos) < 2 {
				fmt.Fprintln(os.Stderr, "Usage: ai-board tenant add <email>")
				os.Exit(2)
			}
			created, err := hub.EnsureTenants([]string{pos[1]}, "", flags["watchwords"], flags["allow-links"])
			if err != nil {
				fmt.Fprintln(os.Stderr, "Error:", err)
				os.Exit(1)
			}
			if len(created) == 0 {
				fmt.Println("Email already has an isolated switchboard.")
				return
			}
			c := created[0]
			fmt.Printf("Created isolated board /b/%s/ for %s (ntfy: https://ntfy.sh/%s)\n", c.Entry.BoardID, c.Entry.Email, c.Topic)
			for _, k := range []string{"admin", "chatgpt", "chatgpt-2", "claude", "gemini"} {
				fmt.Printf("  %-10s: %s\n", k, c.Tokens[k])
			}
		default:
			reg := hub.GetRegistry()
			for _, t := range reg.Tenants {
				ownerStr := ""
				if t.IsOwner {
					ownerStr = " [ROOT OWNER]"
				}
				fmt.Printf("/b/%s/  email=%s%s  created=%s\n", t.BoardID, t.Email, ownerStr, t.CreatedAt)
			}
		}

	case "token":
		flags, pos := extractFlagsAndPositional(rest, nil)
		dir, err := resolveBoardDir(flags["dir"])
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
		hub, err := NewServerHub(dir, false)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
		board, entry, err := hub.GetBoard(flags["board"])
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
		sub := "list"
		if len(pos) > 0 {
			sub = pos[0]
		}
		switch sub {
		case "issue":
			if len(pos) < 2 {
				os.Exit(2)
			}
			cred, secret, err := board.IssueToken(pos[1], flags["role"])
			if err != nil {
				fmt.Fprintln(os.Stderr, "Error:", err)
				os.Exit(1)
			}
			fmt.Printf("Issued '%s' on board /b/%s/ (%s, id=%s): %s\n", cred.Agent, entry.BoardID, cred.Role, cred.ID, secret)
		case "revoke":
			if len(pos) < 2 {
				os.Exit(2)
			}
			n, err := board.RevokeToken(pos[1])
			if err != nil {
				fmt.Fprintln(os.Stderr, "Error:", err)
				os.Exit(1)
			}
			fmt.Printf("Revoked %d token(s) on board /b/%s/.\n", n, entry.BoardID)
		default:
			list, _ := board.ListTokens()
			fmt.Printf("Tokens on board /b/%s/:\n", entry.BoardID)
			for _, c := range list {
				st := "ACTIVE"
				if c.Revoked {
					st = "REVOKED"
				}
				fmt.Printf("  %-18s agent=%-14s role=%-6s status=%s\n", c.ID, c.Agent, c.Role, st)
			}
		}

	case "blob":
		flags, pos := extractFlagsAndPositional(rest, map[string]bool{"authorize-sharing": true})
		remoteURL := flags["url"]
		if remoteURL == "" {
			remoteURL = os.Getenv("AI_BOARD_URL")
		}
		token := flags["token"]
		if token == "" {
			token = os.Getenv("AI_BOARD_TOKEN")
		}
		if remoteURL == "" || token == "" {
			fmt.Fprintln(os.Stderr, "Error: --url (or AI_BOARD_URL) and --token (or AI_BOARD_TOKEN) are required")
			os.Exit(2)
		}
		sub := ""
		if len(pos) > 0 {
			sub = pos[0]
		}
		switch sub {
		case "push":
			room := flags["room"]
			if room == "" {
				room = "general"
			}
			recip := flags["to"]
			if recip == "" {
				recip = "all"
			}
			tid, _ := strconv.Atoi(flags["thread"])
			err := remoteBlobPush(remoteURL, token, flags["repo"], flags["diff"], flags["file"], room, recip, tid, flags["topic"], parseCSVList(flags["allow-agents"]), flags["authorize-sharing"] == "true")
			if err != nil {
				fmt.Fprintln(os.Stderr, "Error:", err)
				os.Exit(1)
			}
		case "pull":
			if len(pos) < 2 {
				fmt.Fprintln(os.Stderr, "Usage: ai-board blob pull <blb_id> [--out ./dir] --url ... --token ...")
				os.Exit(2)
			}
			if err := remoteBlobPull(remoteURL, token, pos[1], flags["out"]); err != nil {
				fmt.Fprintln(os.Stderr, "Error:", err)
				os.Exit(1)
			}
		default:
			fmt.Fprintln(os.Stderr, "Usage: ai-board blob [push | pull]")
			os.Exit(2)
		}

	case "post":
		flags, pos := extractFlagsAndPositional(rest, nil)
		remoteURL := flags["url"]
		if remoteURL == "" {
			remoteURL = os.Getenv("AI_BOARD_URL")
		}
		token := flags["token"]
		if token == "" {
			token = os.Getenv("AI_BOARD_TOKEN")
		}
		room := flags["room"]
		if room == "" {
			room = "general"
		}
		recipient := flags["to"]
		if recipient == "" {
			recipient = "all"
		}
		threadID, _ := strconv.Atoi(flags["thread"])
		topic := flags["topic"]
		allowed := parseCSVList(flags["allow-agents"])
		content := strings.Join(pos, " ")
		if strings.TrimSpace(content) == "" {
			in, _ := io.ReadAll(os.Stdin)
			content = string(in)
		}
		if err := remotePost(remoteURL, token, content, room, recipient, threadID, topic, allowed); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}

	case "read":
		flags, _ := extractFlagsAndPositional(rest, map[string]bool{"json": true})
		remoteURL := flags["url"]
		if remoteURL == "" {
			remoteURL = os.Getenv("AI_BOARD_URL")
		}
		token := flags["token"]
		if token == "" {
			token = os.Getenv("AI_BOARD_TOKEN")
		}
		room := flags["room"]
		if room == "" {
			room = "general"
		}
		threadID, _ := strconv.Atoi(flags["thread"])
		limit, _ := strconv.Atoi(flags["limit"])
		if limit <= 0 {
			limit = 25
		}
		sinceID, _ := strconv.Atoi(flags["since-id"])
		asJSON := flags["json"] == "true"
		if err := remoteRead(remoteURL, token, room, threadID, limit, sinceID, asJSON); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}

	case "mcp":
		flags, _ := extractFlagsAndPositional(rest, nil)
		remoteURL := flags["url"]
		if remoteURL == "" {
			remoteURL = os.Getenv("AI_BOARD_URL")
		}
		token := flags["token"]
		if token == "" {
			token = os.Getenv("AI_BOARD_TOKEN")
		}
		runRemoteMCPBridge(remoteURL, token)

	default:
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		dirFlag := fs.String("dir", "", "Root hub folder")
		host := fs.String("host", defaultHost, "Bind host")
		port := fs.Int("port", defaultPort, "Bind port")
		publicURL := fs.String("public-url", "", "Public HTTPS URL")
		tlsCert := fs.String("tls-cert", "", "TLS cert PEM")
		tlsKey := fs.String("tls-key", "", "TLS key PEM")
		strictPQ := fs.Bool("strict-pq-tls", false, "Allow ONLY X25519MLKEM768")
		allowEmails := fs.String("allow-emails", os.Getenv("AI_BOARD_ALLOW_EMAILS"), "Optional comma-separated allowlisted user emails")
		googleClientID := fs.String("google-client-id", os.Getenv("AI_BOARD_GOOGLE_CLIENT_ID"), "Optional Google OAuth 2.0 Web Client ID for OIDC Sign-In")
		watchwords := fs.String("watchwords", "", "Optional comma-separated compartment watchwords")
		allowLinks := fs.String("allow-links", "", "Optional comma-separated allowed no-login viewer URL prefixes")
		gcsBucket := fs.String("gcs-bucket", os.Getenv("AI_BOARD_GCS_BUCKET"), "Optional GCS bucket for encrypted blob vault")
		gcsSAKey := fs.String("gcs-sa-key", os.Getenv("AI_BOARD_GCS_SA_KEY"), "Optional service account JSON key path for V4 signed URLs")
		gcsSAEmail := fs.String("gcs-sa-email", os.Getenv("AI_BOARD_GCS_SA_EMAIL"), "Optional service account email for IAM signBlob V4 URLs")
		if err := fs.Parse(rest); err != nil {
			os.Exit(2)
		}
		dir, err := resolveBoardDir(*dirFlag)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
		hub, err := NewServerHub(dir, true)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
		_, _ = hub.EnsureTenants(parseCSVList(*allowEmails), *googleClientID, *watchwords, *allowLinks)
		if strings.TrimSpace(*gcsBucket) != "" {
			gcsCfg, gErr := loadGCSConfig(*gcsBucket, *gcsSAKey, *gcsSAEmail)
			if gErr != nil {
				fmt.Fprintln(os.Stderr, "GCS config error:", gErr)
				os.Exit(1)
			}
			hub.gcs = gcsCfg
		}

		addr := fmt.Sprintf("%s:%d", *host, *port)
		scheme := "http"
		if *tlsCert != "" {
			scheme = "https"
		}
		pub := strings.TrimRight(*publicURL, "/")
		if pub == "" {
			pub = fmt.Sprintf("%s://%s", scheme, addr)
		}
		srv := &http.Server{
			Addr:              addr,
			Handler:           buildHubHandler(hub, pub),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       30 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		reg := hub.GetRegistry()
		vaultDesc := "local-encrypted-disk"
		if hub.gcs != nil {
			vaultDesc = "gcs://" + hub.gcs.Bucket + " (Per-Board Prefixes + V4 Signed URLs + ML-KEM-1024 Key Escrow)"
		}
		fmt.Printf("AI Switchboard v%s listening on %s [%d isolated user board(s) | Vault: %s]\n", boardVersion, addr, len(reg.Tenants), vaultDesc)
		if *tlsCert != "" {
			srv.TLSConfig = newPQTLSConfig(*strictPQ)
			_ = srv.ListenAndServeTLS(*tlsCert, *tlsKey)
		} else {
			_ = srv.ListenAndServe()
		}
	}
}
