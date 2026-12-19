package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func pngBytes(t *testing.T, img image.Image) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func solidImage(w, h int, c color.Color) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, c)
		}
	}
	return img
}

func noiseImage(w, h int, seed int64) *image.NRGBA {
	r := rand.New(rand.NewSource(seed))
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	r.Read(img.Pix)
	for i := 3; i < len(img.Pix); i += 4 {
		img.Pix[i] = 255
	}
	return img
}

// pngChunk builds one PNG chunk with a valid CRC.
func pngChunk(typ string, data []byte) []byte {
	var out bytes.Buffer
	_ = binary.Write(&out, binary.BigEndian, uint32(len(data)))
	out.WriteString(typ)
	out.Write(data)
	_ = binary.Write(&out, binary.BigEndian, crc32.ChecksumIEEE(append([]byte(typ), data...)))
	return out.Bytes()
}

// withTextChunk inserts a tEXt chunk right after IHDR (8-byte signature + 25-byte IHDR chunk).
func withTextChunk(p []byte, text string) []byte {
	out := append([]byte{}, p[:33]...)
	out = append(out, pngChunk("tEXt", []byte("Comment\x00"+text))...)
	return append(out, p[33:]...)
}

func (f *fixture) upload(t *testing.T, actor, mime string, body []byte, status int) map[string]any {
	t.Helper()
	return f.uploadTo(t, "/api/images", actor, mime, body, status)
}

func (f *fixture) uploadTo(t *testing.T, path, actor, mime string, body []byte, status int) map[string]any {
	t.Helper()
	req := httptest.NewRequest("POST", "https://example.org/b/"+f.b.boardID+path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+f.keys[actor])
	req.Header.Set("Content-Type", mime)
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, req)
	if w.Code != status {
		t.Fatalf("upload got %d want %d: %s", w.Code, status, w.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return out
}

func stagedDigests(out map[string]any) (string, []string) {
	var ds []string
	for _, v := range out["variants"].([]any) {
		ds = append(ds, v.(map[string]any)["sha256"].(string))
	}
	return out["id"].(string), ds
}

func (f *fixture) postImage(t *testing.T, tid int, id string, ds []string, allow []string) (*Message, error) {
	t.Helper()
	m, _, err := f.b.submitPost(f.admin, "", "Screenshot of the layout", "general", "all", "abstract_no_pii", tid, "Images", allow, postOptions{image: &imageAttach{ID: id, Digests: ds, Viewers: allow}})
	return m, err
}

func (f *fixture) getImage(t *testing.T, actor, id, variant string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("GET", "https://example.org/b/"+f.b.boardID+"/api/images/"+id+"/"+variant, nil)
	req.Header.Set("Authorization", "Bearer "+f.keys[actor])
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, req)
	return w
}

// grantRead gives an agent the owner's "Read files" permission (blob_read).
func (f *fixture) grantRead(t *testing.T, name string) {
	t.Helper()
	id := f.cred(t, name).ID
	if err := f.b.withLock(true, func() error {
		list, err := f.b.loadAgentsUnlocked()
		if err != nil {
			return err
		}
		for i := range list {
			if list[i].ID == id && list[i].Scopes != nil && !slices.Contains(list[i].Scopes, "blob_read") {
				list[i].Scopes = append(list[i].Scopes, "blob_read")
			}
		}
		return f.b.saveAgentsUnlocked(list)
	}); err != nil {
		t.Fatal(err)
	}
}

func TestImageUploadRejectsUnsafeInput(t *testing.T) {
	f := setup(t)
	good := pngBytes(t, solidImage(4, 4, color.Black))
	cases := []struct {
		name, mime string
		body       []byte
	}{
		{"svg", "image/svg+xml", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)},
		{"svg declared png", "image/png", []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`)},
		{"webp", "image/webp", append([]byte("RIFF\x10\x00\x00\x00WEBPVP8 "), make([]byte, 16)...)},
		{"gif", "image/gif", []byte("GIF89a\x01\x00\x01\x00\x00\x00\x00;")},
		{"png declared jpeg", "image/jpeg", good},
		{"html declared png", "image/png", []byte("<html><body>hi</body></html>")},
		{"truncated png", "image/png", good[:40]},
		{"empty", "image/png", nil},
	}
	for _, c := range cases {
		out := f.upload(t, "admin", c.mime, c.body, 400)
		if out["ok"] != false {
			t.Fatal(c.name, "accepted", out)
		}
	}
	if out := f.upload(t, "chatgpt", "image/png", good, 403); out["ok"] != false {
		t.Fatal("agent upload accepted", out)
	}
	big := make([]byte, imageMaxInput+1)
	copy(big, good)
	f.upload(t, "admin", "image/png", big, 413)
}

func TestImageDimensionBombRefusedBeforeDecode(t *testing.T) {
	p := pngBytes(t, solidImage(1, 1, color.Black))
	// Rewrite IHDR to 50000 x 50000 with a valid CRC; no pixel data could back it.
	ihdr := append([]byte{}, p[16:29]...)
	binary.BigEndian.PutUint32(ihdr[0:4], 50000)
	binary.BigEndian.PutUint32(ihdr[4:8], 50000)
	bomb := append(append([]byte{}, p[:8]...), pngChunk("IHDR", ihdr)...)
	bomb = append(bomb, p[33:]...)
	_, err := buildRenditions(bomb, "image/png")
	if err == nil || !strings.Contains(err.Error(), "50000x50000") {
		t.Fatal("bomb not refused by dimensions", err)
	}
	over := pngBytes(t, solidImage(imageMaxSide+1, 2, color.Black))
	if _, err := buildRenditions(over, "image/png"); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatal("2049 px accepted", err)
	}
}

func TestImageRenditionsDropMetadataPolyglotAndTransparency(t *testing.T) {
	f := setup(t)
	img := solidImage(40, 30, color.NRGBA{200, 10, 10, 255})
	img.Set(0, 0, color.NRGBA{0, 0, 0, 0}) // fully transparent corner
	raw := withTextChunk(pngBytes(t, img), "GPS 51.5N secret-marker")
	raw = append(raw, []byte("<html><script>polyglot()</script></html>")...)
	out := f.upload(t, "admin", "image/png", raw, 201)
	id, ds := stagedDigests(out)
	if len(ds) != 3 || !validImageID(id) {
		t.Fatal("stage", out)
	}
	for _, v := range []string{"full", "agent", "thumb"} {
		w := f.getImage(t, "admin", id, v)
		body := w.Body.Bytes()
		if w.Code != 200 || bytes.Contains(body, []byte("secret-marker")) || bytes.Contains(body, []byte("polyglot")) {
			t.Fatal(v, "kept metadata or trailer", w.Code)
		}
		dec, _, err := image.Decode(bytes.NewReader(body))
		if err != nil {
			t.Fatal(v, err)
		}
		if v == "full" {
			if r, g, b, a := dec.At(0, 0).RGBA(); r>>8 != 255 || g>>8 != 255 || b>>8 != 255 || a>>8 != 255 {
				t.Fatal("transparent pixel not flattened onto white", r>>8, g>>8, b>>8, a>>8)
			}
			if dec.Bounds().Dx() != 40 || w.Header().Get("Content-Type") != "image/png" {
				t.Fatal("full rendition", dec.Bounds(), w.Header().Get("Content-Type"))
			}
		}
	}
	// JPEG: an APP1 segment carrying a marker must not survive.
	var jb bytes.Buffer
	if err := jpeg.Encode(&jb, solidImage(32, 32, color.NRGBA{10, 120, 10, 255}), &jpeg.Options{Quality: 90}); err != nil {
		t.Fatal(err)
	}
	j := jb.Bytes()
	app1 := append([]byte{0xFF, 0xE1, 0, 0}, []byte("Exif\x00\x00GPS secret-marker")...)
	binary.BigEndian.PutUint16(app1[2:4], uint16(len(app1)-2))
	j = append(append(append([]byte{}, j[:2]...), app1...), j[2:]...)
	out = f.upload(t, "admin", "image/jpeg", j, 201)
	id, _ = stagedDigests(out)
	if w := f.getImage(t, "admin", id, "full"); w.Code != 200 || bytes.Contains(w.Body.Bytes(), []byte("secret-marker")) || w.Header().Get("Content-Type") != "image/jpeg" {
		t.Fatal("jpeg metadata kept", w.Code)
	}
}

func TestImageApprovalBindsReviewedDigests(t *testing.T) {
	f := setup(t)
	out := f.upload(t, "admin", "image/png", pngBytes(t, solidImage(8, 8, color.Black)), 201)
	id, ds := stagedDigests(out)
	bad := append([]string{}, ds...)
	bad[1] = strings.Repeat("0", 64)
	if _, err := f.postImage(t, 0, id, bad, nil); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatal("mismatched digests accepted", err)
	}
	if _, _, err := f.b.submitPost(f.agent, "", "x", "general", "all", "abstract_no_pii", 0, "T", nil, postOptions{image: &imageAttach{ID: id, Digests: ds, Viewers: nil}}); err == nil {
		t.Fatal("agent attached an image")
	}
	m, err := f.postImage(t, 0, id, ds, nil)
	if err != nil || m.Image == nil || m.Image.ID != id || m.Image.W != 8 || m.Image.TW != 8 {
		t.Fatal("post", err, m)
	}
	if _, err := f.postImage(t, 0, id, ds, nil); err == nil {
		t.Fatal("one staged image posted twice")
	}
	if err := f.b.DiscardImage(f.admin, id); err == nil {
		t.Fatal("approved image discarded as staged")
	}
	txt := formatMessagesForAgent("general", []Message{*m}, 0)
	if !strings.Contains(txt, "[image="+id+" 8x8;") {
		t.Fatal("agent text lacks the image tag", txt)
	}
}

func TestImageReadAuthorizationIsOneDecision(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	stage := func() (string, []string) {
		return stagedDigests(f.upload(t, "admin", "image/png", pngBytes(t, solidImage(6, 6, color.Black)), 201))
	}
	id, ds := stage()
	// Staged: owner only, over HTTP and MCP.
	if w := f.getImage(t, "claude", id, "thumb"); w.Code != 404 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("agent read a staged image", w.Code, w.Header())
	}
	if _, _, _, err := f.b.ReadImage(ctx, f.cred(t, "claude"), id, "agent"); err == nil {
		t.Fatal("agent read staged via MCP path")
	}
	// Restricted conversation: claude may read once it also has "Read files"; chatgpt never.
	m, err := f.postImage(t, 0, id, ds, []string{"claude", "chatgpt-2"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := f.b.ReadImage(ctx, f.cred(t, "claude"), id, "agent"); err == nil || !strings.Contains(err.Error(), "blob_read") {
		t.Fatal("conversation access alone was enough", err)
	}
	f.grantRead(t, "claude")
	f.grantRead(t, "chatgpt")
	if _, _, _, err := f.b.ReadImage(ctx, f.cred(t, "claude"), id, "agent"); err != nil {
		t.Fatal("allowed agent denied", err)
	}
	if w := f.getImage(t, "chatgpt", id, "full"); w.Code != 404 {
		t.Fatal("excluded agent read the image", w.Code)
	}
	w := f.getImage(t, "claude", id, "full")
	h := w.Header()
	if w.Code != 200 || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Content-Security-Policy") != "default-src 'none'; sandbox" ||
		h.Get("Cache-Control") != "no-store" || !strings.HasPrefix(h.Get("Content-Disposition"), "inline;") {
		t.Fatal("headers", w.Code, h)
	}
	for _, v := range []string{"../../policy", "original", "full/x"} {
		if w := f.getImage(t, "claude", id, v); w.Code == 200 || w.Header().Get("Content-Type") == "image/png" {
			t.Fatal("unknown variant served", v, w.Code)
		}
	}
	// Deleting the conversation makes the image unreadable and removes its files.
	if _, err := f.b.DeleteThread(f.admin, "general", m.ThreadID); err != nil {
		t.Fatal(err)
	}
	if w := f.getImage(t, "admin", id, "full"); w.Code != 404 {
		t.Fatal("image outlived its conversation", w.Code)
	}
	if _, err := os.Stat(f.b.imageFile(id, "full")); !os.IsNotExist(err) {
		t.Fatal("rendition file kept after deletion", err)
	}
	// Expired staged uploads are unreadable and swept.
	id2, _ := stage()
	_ = f.b.withLock(true, func() error {
		imgs, _ := f.b.loadImagesUnlocked()
		for i := range imgs {
			if imgs[i].ID == id2 {
				imgs[i].ExpiresAt = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
			}
		}
		return f.b.saveImagesUnlocked(imgs)
	})
	if w := f.getImage(t, "admin", id2, "thumb"); w.Code != 404 {
		t.Fatal("expired staged image served", w.Code)
	}
	f.b.sweepImages()
	if _, err := os.Stat(f.b.imageFile(id2, "thumb")); !os.IsNotExist(err) {
		t.Fatal("expired staged files kept", err)
	}
}

func TestImageMCPReturnsNativeImageBlock(t *testing.T) {
	f := setup(t)
	out := f.upload(t, "admin", "image/png", pngBytes(t, noiseImage(2048, 1200, 7)), 201)
	id, ds := stagedDigests(out)
	if _, err := f.postImage(t, 0, id, ds, nil); err != nil {
		t.Fatal(err)
	}
	f.grantRead(t, "claude")
	body := f.request(t, "claude", "POST", "/mcp", fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"board_blob_read_file","arguments":{"blob_id":%q}}}`, id), 200)
	if len(body) > imageMaxMCPJSON {
		t.Fatal("response over the MCP cap", len(body))
	}
	var res struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Type, Text, MimeType, Data string
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(body), &res); err != nil || res.Result.IsError || len(res.Result.Content) != 2 {
		t.Fatal("mcp", err, body[:min(300, len(body))])
	}
	blk := res.Result.Content[1]
	raw, err := base64.StdEncoding.DecodeString(blk.Data)
	if blk.Type != "image" || err != nil {
		t.Fatal("block", blk.Type, err)
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil || "image/"+format != blk.MimeType || max(cfg.Width, cfg.Height) != imageAgentSide || len(raw) > imageAgentRawMax {
		t.Fatal("agent rendition", err, format, blk.MimeType, cfg.Width, cfg.Height, len(raw))
	}
	t.Logf("detailed 2048x1200 noise: agent %s %dx%d %d bytes, MCP response %d bytes", blk.MimeType, cfg.Width, cfg.Height, len(raw), len(body))
}

func TestImageRenditionThatCannotFitIsRefusedWhole(t *testing.T) {
	src, err := decodeUpload(pngBytes(t, noiseImage(600, 600, 3)), "image/png")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fitRendition(src, "agent", true, 20000); err == nil || !strings.Contains(err.Error(), "too detailed") {
		t.Fatal("oversized rendition not refused", err)
	}
	r, err := fitRendition(src, "agent", true, 4<<20)
	if err != nil || r.mime != "image/png" {
		t.Fatal("PNG input should stay PNG when it fits", err, r.mime)
	}
}

func TestImageQuotas(t *testing.T) {
	f := setup(t)
	small := func() []byte { return pngBytes(t, solidImage(2, 2, color.Black)) }
	var ids []string
	for i := 0; i < imageStagedMax; i++ {
		id, _ := stagedDigests(f.upload(t, "admin", "image/png", small(), 201))
		ids = append(ids, id)
	}
	// A full staging area asks first (#317): 409 with drafts_full, nothing dropped, until the owner
	// chooses replace=oldest, which drops only the oldest draft.
	if out := f.upload(t, "admin", "image/png", small(), 409); out["drafts_full"] != true {
		t.Fatal("no drafts_full flag", out)
	}
	if _, err := os.Stat(f.b.imageFile(ids[0], "agent")); err != nil {
		t.Fatal("draft dropped without the owner choosing", err)
	}
	newest, _ := stagedDigests(f.uploadTo(t, "/api/images?replace=oldest", "admin", "image/png", small(), 201))
	if _, err := os.Stat(f.b.imageFile(ids[0], "agent")); !os.IsNotExist(err) {
		t.Fatal("oldest draft kept", err)
	}
	if err := f.b.DiscardImage(f.admin, ids[0]); err == nil {
		t.Fatal("evicted draft still listed")
	}
	if err := f.b.DiscardImage(f.admin, ids[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(f.b.imageFile(ids[1], "agent")); !os.IsNotExist(err) {
		t.Fatal("discarded files kept", err)
	}
	for _, id := range append(ids[2:], newest) {
		_ = f.b.DiscardImage(f.admin, id)
	}
	root := f.post(t, 0)
	for i := 0; i < imagePerThread; i++ {
		id, ds := stagedDigests(f.upload(t, "admin", "image/png", small(), 201))
		if _, err := f.postImage(t, root.ThreadID, id, ds, nil); err != nil {
			t.Fatal(i, err)
		}
	}
	id, ds := stagedDigests(f.upload(t, "admin", "image/png", small(), 201))
	if _, err := f.postImage(t, root.ThreadID, id, ds, nil); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatal("21st image accepted", err)
	}
}

func TestImageCancelledUploadKeepsNothing(t *testing.T) {
	f := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.b.StageImage(ctx, f.admin, bytes.NewReader(pngBytes(t, solidImage(4, 4, color.White))), 0, "image/png", false); err == nil {
		t.Fatal("cancelled upload staged")
	}
	if left, _ := filepath.Glob(filepath.Join(f.b.localBlobsDir, "img_*")); len(left) != 0 {
		t.Fatal("files left behind", left)
	}
}

func TestImageAudienceCheckedAtSend(t *testing.T) {
	f := setup(t)
	small := pngBytes(t, solidImage(3, 3, color.Black))
	// A restricted conversation, reviewed as "only claude".
	root, err := f.postImage(t, 0, "", nil, nil)
	if err == nil || root != nil {
		t.Fatal("image post without an image id accepted")
	}
	m, _, err := f.b.submitPost(f.admin, "", "Root", "general", "all", "abstract_no_pii", 0, "Restricted", []string{"claude"}, postOptions{})
	if err != nil {
		t.Fatal(err)
	}
	id, ds := stagedDigests(f.upload(t, "admin", "image/png", small, 201))
	// Another tab opens the conversation to everyone before this one sends.
	if _, err := f.b.SetThreadACL(f.admin, m.ThreadID, nil); err != nil {
		t.Fatal(err)
	}
	_, _, err = f.b.submitPost(f.admin, "", "Reply", "general", "all", "abstract_no_pii", m.ThreadID, "", nil, postOptions{image: &imageAttach{ID: id, Digests: ds, Viewers: []string{"claude"}}})
	var audErr imageAudienceError
	if !errors.As(err, &audErr) || audErr.Viewers != nil {
		t.Fatal("stale audience accepted", err)
	}
	// Nothing changed: the image is still a draft and still readable only by the owner.
	if _, _, _, err := f.b.ReadImage(context.Background(), f.admin, id, "thumb"); err != nil {
		t.Fatal("draft lost", err)
	}
	f.grantRead(t, "claude")
	if _, _, _, err := f.b.ReadImage(context.Background(), f.cred(t, "claude"), id, "thumb"); err == nil {
		t.Fatal("unsent image readable")
	}
	// Over HTTP the mismatch is a recoverable 409 with the current audience.
	body, _ := json.Marshal(map[string]any{"room": "general", "thread_id": m.ThreadID, "recipient": "all", "content": "x", "image_id": id, "image_digests": ds, "image_viewers": []string{"claude"}})
	out := f.request(t, "admin", "POST", "/api/messages", string(body), http.StatusConflict)
	if !strings.Contains(out, `"IMAGE_AUDIENCE_CHANGED"`) || !strings.Contains(out, `"viewers":[]`) {
		t.Fatal("unexpected conflict body", out)
	}
	// Re-checked against the open audience, it sends.
	if _, _, err := f.b.submitPost(f.admin, "", "Reply", "general", "all", "abstract_no_pii", m.ThreadID, "", nil, postOptions{image: &imageAttach{ID: id, Digests: ds, Viewers: []string{"*"}}}); err != nil {
		t.Fatal(err)
	}
	// A new conversation's reviewed guests must match the guests it is created with, and a
	// refused post saves no guest list.
	id2, ds2 := stagedDigests(f.upload(t, "admin", "image/png", small, 201))
	before := len(f.b.GetPolicy().ThreadACLs)
	if _, _, err := f.b.submitPost(f.admin, "", "New", "general", "all", "abstract_no_pii", 0, "New", []string{"claude", "gemini"}, postOptions{image: &imageAttach{ID: id2, Digests: ds2, Viewers: []string{"claude"}}}); !errors.As(err, &audErr) {
		t.Fatal("mismatched new-conversation audience accepted", err)
	}
	if len(f.b.GetPolicy().ThreadACLs) != before {
		t.Fatal("refused post saved a guest list")
	}
}

func TestImagePostOverHTTP(t *testing.T) {
	f := setup(t)
	id, ds := stagedDigests(f.upload(t, "admin", "image/png", pngBytes(t, solidImage(5, 5, color.Black)), 201))
	body, _ := json.Marshal(map[string]any{"room": "general", "thread_id": 0, "thread_topic": "Pictures", "recipient": "all", "content": "Layout", "image_id": id, "image_digests": ds, "image_viewers": []string{}})
	out := f.request(t, "admin", "POST", "/api/messages", string(body), http.StatusCreated)
	if !strings.Contains(out, `"image":{"id":"`+id+`"`) {
		t.Fatal("message lacks image ref", out)
	}
	bad, _ := json.Marshal(map[string]any{"room": "general", "thread_id": 0, "recipient": "all", "content": "x", "image_id": id})
	f.request(t, "admin", "POST", "/api/messages", string(bad), 400)
	noAudience, _ := json.Marshal(map[string]any{"room": "general", "thread_id": 0, "recipient": "all", "content": "x", "image_id": id, "image_digests": ds})
	f.request(t, "admin", "POST", "/api/messages", string(noAudience), 400)
}

// processRSS reads resident memory: /proc on Linux, ps elsewhere.
func processRSS() int64 {
	if b, err := os.ReadFile("/proc/self/statm"); err == nil {
		var size, res int64
		if _, err := fmt.Sscan(string(b), &size, &res); err == nil {
			return res * int64(os.Getpagesize())
		}
	}
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(os.Getpid())).Output()
	if err != nil {
		return 0
	}
	kb, _ := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	return kb * 1024
}

// TestImageMemoryBudget measures RSS above an idle baseline while 8 clients upload and read
// detailed images (#305 target: under 64 MiB). Opt-in: IMAGE_MEM=1 go test -run ImageMemory -v
func TestImageMemoryBudget(t *testing.T) {
	if os.Getenv("IMAGE_MEM") != "1" {
		t.Skip("set IMAGE_MEM=1 to measure")
	}
	f := setup(t)
	f.grantRead(t, "claude")
	src := noiseImage(2048, 2048, 11)
	for i := 1100 * src.Stride; i < len(src.Pix); i += 4 {
		src.Pix[i], src.Pix[i+1], src.Pix[i+2], src.Pix[i+3] = 200, 210, 225, 255
	}
	var pb bytes.Buffer
	if err := (&png.Encoder{CompressionLevel: png.BestSpeed}).Encode(&pb, src); err != nil {
		t.Fatal(err)
	}
	detailed := pb.Bytes()
	src = nil
	id, ds := stagedDigests(f.upload(t, "admin", "image/png", detailed, 201))
	if _, err := f.postImage(t, 0, id, ds, nil); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	debug.FreeOSMemory()
	time.Sleep(300 * time.Millisecond)
	idle := processRSS()
	var peak atomic.Int64
	peak.Store(idle)
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if r := processRSS(); r > peak.Load() {
				peak.Store(r)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	var wg sync.WaitGroup
	var uploads, reads, fails atomic.Int64
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 4; j++ {
				req := httptest.NewRequest("POST", "https://example.org/b/"+f.b.boardID+"/api/images?replace=oldest", bytes.NewReader(detailed))
				req.Header.Set("Authorization", "Bearer "+f.keys["admin"])
				req.Header.Set("Content-Type", "image/png")
				w := httptest.NewRecorder()
				f.h.ServeHTTP(w, req)
				var out map[string]any
				if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
					fails.Add(1)
					continue
				}
				uploads.Add(1)
				_ = f.b.DiscardImage(f.admin, out["id"].(string))
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				req := httptest.NewRequest("POST", "https://example.org/b/"+f.b.boardID+"/mcp", strings.NewReader(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"board_blob_read_file","arguments":{"blob_id":%q}}}`, id)))
				req.Header.Set("Authorization", "Bearer "+f.keys["claude"])
				req.Header.Set("Content-Type", "application/json")
				w := httptest.NewRecorder()
				f.h.ServeHTTP(w, req)
				g := f.getImage(t, "claude", id, "full")
				if w.Code == 200 && strings.Contains(w.Body.String(), `"type":"image"`) && g.Code == 200 {
					reads.Add(1)
				} else {
					fails.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	close(stop)
	delta := float64(peak.Load()-idle) / (1 << 20)
	t.Logf("%s/%s upload %d bytes: idle RSS %.1f MiB, peak %.1f MiB, %.1f MiB above idle; uploads %d, reads %d, failures %d",
		runtime.GOOS, runtime.GOARCH, len(detailed), float64(idle)/(1<<20), float64(peak.Load())/(1<<20), delta, uploads.Load(), reads.Load(), fails.Load())
	if delta >= 64 || fails.Load() != 0 {
		t.Fatalf("over budget or failures")
	}
}
