package dynamic_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"

	"github.com/Bynn-Intelligence/widar-cli/internal/cmd"
)

// seen is one request the stand-in API received.
type seen struct {
	method, path string
	query        url.Values
	body         map[string]any
	auth         string
}

// recorder answers every call with answer and keeps what it was sent.
func recorder(t *testing.T, answer func(r *http.Request) (int, string)) (*httptest.Server, func() []seen) {
	t.Helper()
	var mu sync.Mutex
	var got []seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		mu.Lock()
		got = append(got, seen{r.Method, r.URL.Path, r.URL.Query(), body, r.Header.Get("Authorization")})
		mu.Unlock()
		status, text := http.StatusOK, `{"object":"ok"}`
		if answer != nil {
			status, text = answer(r)
		}
		jsonAnswer(w, status, text)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []seen {
		mu.Lock()
		defer mu.Unlock()
		return append([]seen{}, got...)
	}
}

// One call of a command, and what the API was sent.
func callOnce(t *testing.T, args ...string) seen {
	t.Helper()
	srv, got := recorder(t, nil)
	if _, err := run(t, srv.URL, args...); err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	calls := got()
	if len(calls) != 1 {
		t.Fatalf("%v: %d calls, want 1", args, len(calls))
	}
	return calls[0]
}

// A command only the docs name (the console's registry) calls its route
// with its flags.
func TestACommandOnlyTheDocsNameCallsItsRoute(t *testing.T) {
	c := callOnce(t, "alerts", "create", "--preset", "marking_failed", "--destinations", "ops@example.com,#marking", "--include-person-name", "true")
	dest, _ := c.body["destinations"].([]any)
	if c.method != "POST" || c.path != "/v1/alert_rules" || c.body["preset"] != "marking_failed" || len(dest) != 2 || c.body["include_person_name"] != true {
		t.Fatalf("sent %s %s %v", c.method, c.path, c.body)
	}
	c = callOnce(t, "alerts", "delete", "alr_1")
	if c.method != "DELETE" || c.path != "/v1/alert_rules/alr_1" {
		t.Fatalf("sent %s %s", c.method, c.path)
	}
	c = callOnce(t, "partner-workspaces", "suspend", "ws_1", "--reason", "Unpaid since 2026-11-01.")
	if c.method != "POST" || c.path != "/v1/partner/workspaces/ws_1/suspend" || c.body["reason"] != "Unpaid since 2026-11-01." {
		t.Fatalf("sent %s %s %v", c.method, c.path, c.body)
	}
	c = callOnce(t, "passkeys", "add", "pkc_1", "--credential", `{"id":"cred-0123456789abcdef","type":"public-key"}`, "--name", "Laptop")
	cred, _ := c.body["credential"].(map[string]any)
	if c.path != "/v1/me/passkeys" || c.body["challenge_id"] != "pkc_1" || cred["type"] != "public-key" || c.body["name"] != "Laptop" {
		t.Fatalf("sent %s %v", c.path, c.body)
	}
	c = callOnce(t, "search", "invoice 4821", "--limit", "5")
	if c.method != "GET" || c.path != "/v1/search" || c.query.Get("q") != "invoice 4821" || c.query.Get("limit") != "5" {
		t.Fatalf("sent %s %s", c.path, c.query)
	}
}

// The docs' id as an argument fills the flag the registry's form takes,
// and the registry's form still works.
func TestTheDocsArgumentFillsTheRegistrysFlag(t *testing.T) {
	for _, args := range [][]string{
		{"policies", "list", "sys_1"},
		{"policies", "list", "--system", "sys_1"},
		{"policies", "list", "--system-id", "sys_1"},
	} {
		c := callOnce(t, args...)
		if c.method != "GET" || c.path != "/v1/systems/sys_1/policies" {
			t.Fatalf("%v sent %s %s", args, c.method, c.path)
		}
	}
	c := callOnce(t, "verify-pages", "check", "lumen-image", "--text", "A paragraph.")
	if c.path != "/v1/public/verify_pages/lumen-image/verifications" || c.body["text"] != "A paragraph." {
		t.Fatalf("sent %s %v", c.path, c.body)
	}
	if _, err := run(t, "http://127.0.0.1:1", "policies", "list", "sys_1", "sys_2"); err == nil {
		t.Fatal("a second id must be refused")
	}
}

// --system-id and --system are one flag wherever a command takes either.
func TestSystemAndSystemIDAreOneFlag(t *testing.T) {
	c := callOnce(t, "plugin-keys", "list", "--system-id", "sys_1")
	if c.path != "/v1/plugin_keys" || c.query.Get("system") != "sys_1" {
		t.Fatalf("sent %s %s", c.path, c.query)
	}
	c = callOnce(t, "evidence-packs", "list", "--system", "sys_2")
	if c.path != "/v1/evidence_packs" || c.query.Get("system_id") != "sys_2" {
		t.Fatalf("sent %s %s", c.path, c.query)
	}
	root, err := cmd.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	found, _, err := root.Find([]string{"plugin-keys", "list"})
	if err != nil || !strings.Contains(found.Flags().Lookup("system").Usage, "also --system-id") {
		t.Fatalf("the help does not say --system-id: %v", err)
	}
}

// The docs' words for a registry command call the same route.
func TestTheDocsWordsCallTheSameRoute(t *testing.T) {
	c := callOnce(t, "members", "set-role", "mem_1", "--role", "admin")
	if c.method != "PATCH" || c.path != "/v1/members/mem_1" || c.body["role"] != "admin" {
		t.Fatalf("sent %s %s %v", c.method, c.path, c.body)
	}
	c = callOnce(t, "sessions", "list")
	if c.method != "GET" || c.path != "/v1/me/sessions" {
		t.Fatalf("sent %s %s", c.method, c.path)
	}
	c = callOnce(t, "directory", "list", "--signs-documents")
	if c.path != "/v1/public/members" || c.query.Get("signs_documents") != "true" {
		t.Fatalf("sent %s %s", c.path, c.query)
	}
	c = callOnce(t, "settings", "general", "set", "--name", "Lumen Labs")
	if c.method != "PATCH" || c.path != "/v1/settings/general" || c.body["name"] != "Lumen Labs" {
		t.Fatalf("sent %s %s %v", c.method, c.path, c.body)
	}
}

// Where the docs name a command for another route than the registry's,
// the command calls the docs' route: the one the API serves.
func TestTheDocsRouteWinsWhereTheyDiffer(t *testing.T) {
	c := callOnce(t, "plugin-keys", "revoke", "plk_1")
	if c.method != "POST" || c.path != "/v1/plugin_keys/plk_1/revoke" {
		t.Fatalf("sent %s %s", c.method, c.path)
	}
	c = callOnce(t, "members", "list")
	if c.path != "/v1/members" {
		t.Fatalf("sent %s", c.path)
	}
	c = callOnce(t, "evidence-packs", "compare", "evp_2", "--with-id", "evp_1")
	if c.path != "/v1/evidence_packs/evp_2/compare" || c.query.Get("with_id") != "evp_1" {
		t.Fatalf("sent %s %s", c.path, c.query)
	}
}

// A call the docs write out under another command's words is chosen by
// its own flags.
func TestADocsCallUnderAnotherCommandsWordsIsAVariant(t *testing.T) {
	c := callOnce(t, "certificate-log", "proof", "12", "--tree-size", "15")
	if c.path != "/v1/public/certificate_log/proofs/inclusion" || c.query.Get("index") != "12" || c.query.Get("tree_size") != "15" {
		t.Fatalf("sent %s %s", c.path, c.query)
	}
	c = callOnce(t, "certificate-log", "proof", "--first", "11", "--second", "15")
	if c.path != "/v1/public/certificate_log/proofs/consistency" || c.query.Get("first") != "11" || c.query.Get("second") != "15" || c.query.Has("index") {
		t.Fatalf("sent %s %s", c.path, c.query)
	}
	c = callOnce(t, "external-schemes", "list", "--public")
	if c.path != "/v1/public/external_schemes" || c.query.Has("public") {
		t.Fatalf("sent %s %s", c.path, c.query)
	}
	c = callOnce(t, "external-schemes", "list", "--content-type", "text")
	if c.path != "/v1/external_schemes" || c.query.Get("content_type") != "text" {
		t.Fatalf("sent %s %s", c.path, c.query)
	}
}

// A file the docs give as an argument is read the way the docs say: its
// text as a parameter, or its name, type and size.
func TestTheDocsFileArgumentIsRead(t *testing.T) {
	inDir(t)
	if err := os.WriteFile("reply.txt", []byte("A reply to classify."), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("routes.csv", []byte("endpoint,model\n/v1/chat,lumen-7b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("register.pdf", []byte("%PDF-1.7 an extract"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := callOnce(t, "classifications", "create", "reply.txt", "--system-id", "sys_1")
	if c.path != "/v1/classifications" || c.body["text"] != "A reply to classify." || c.body["system"] != "sys_1" {
		t.Fatalf("sent %s %v", c.path, c.body)
	}
	c = callOnce(t, "routes", "import", "routes.csv", "--format", "csv")
	if c.path != "/v1/routes/import" || c.body["content"] != "endpoint,model\n/v1/chat,lumen-7b\n" || c.body["format"] != "csv" {
		t.Fatalf("sent %s %v", c.path, c.body)
	}
	c = callOnce(t, "legal-entity", "reply", "--body", "The extract is attached.", "--file", "register.pdf")
	if c.path != "/v1/legal_entity/messages" || c.body["body"] != "The extract is attached." || c.body["document_name"] != "register.pdf" || c.body["document_type"] != "application/pdf" || c.body["document_size"] != "19" && c.body["document_size"] != float64(19) {
		t.Fatalf("sent %s %v", c.path, c.body)
	}
	if err := os.WriteFile("conversation.json", []byte(`{"id":"cnv_1","title":"Marking setup"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c = callOnce(t, "conversations", "save", "cnv_1", "conversation.json")
	conv, _ := c.body["conversation"].(map[string]any)
	if c.method != "PUT" || c.path != "/v1/assistant/conversations/cnv_1" || conv["title"] != "Marking setup" || c.body["file_name"] != nil {
		t.Fatalf("sent %s %s %v", c.method, c.path, c.body)
	}
}

// A check the docs give a URL or a text instead of a file sends it as JSON.
func TestACheckTakesAURLOrATextInPlaceOfTheFile(t *testing.T) {
	c := callOnce(t, "interop", "check", "--url", "https://example.com/photo.jpg")
	if c.method != "POST" || c.path != "/v1/public/interop/verifications" || c.body["url"] != "https://example.com/photo.jpg" {
		t.Fatalf("sent %s %s %v", c.method, c.path, c.body)
	}
	c = callOnce(t, "public", "check", "--text", "A paragraph to check.")
	if c.path != "/v1/public/verifications" || c.body["text"] != "A paragraph to check." {
		t.Fatalf("sent %s %v", c.path, c.body)
	}
}

// A keyless purchase sends the company it is invoiced to.
func TestCreditBuySendsTheCompany(t *testing.T) {
	srv, got := recorder(t, func(r *http.Request) (int, string) { return 200, `{"object":"credit"}` })
	if _, err := run(t, srv.URL, "credit", "buy", "--amount", "20.00", "--legal-name", "Lumen Labs AB", "--country", "SE", "--vat-number", "SE556677889901"); err != nil {
		t.Fatal(err)
	}
	calls := got()
	if len(calls) != 1 {
		t.Fatalf("%d calls", len(calls))
	}
	b := calls[0].body
	if b["amount"] != "20.00" || b["legal_name"] != "Lumen Labs AB" || b["country"] != "SE" || b["vat_number"] != "SE556677889901" {
		t.Fatalf("sent %v", b)
	}
}

// watermark-keys send wraps the key from --key-file to the one-time
// X25519 wrapping key the key awaiting it answers, and sends it once.
func TestSendingAKeyWrapsItToTheWrappingKey(t *testing.T) {
	inDir(t)
	secret := []byte("a scheme key of thirty-two bytes")
	if err := os.WriteFile("scheme.key", secret, 0o600); err != nil {
		t.Fatal(err)
	}
	wrapping, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := base64.RawURLEncoding.EncodeToString(wrapping.PublicKey().Bytes())
	var unwrapped []byte
	srv, got := recorder(t, func(r *http.Request) (int, string) {
		if r.Method == "GET" {
			return 200, `{"object":"watermark_key","id":"wmk_1","state":"awaiting_key","wrapping_key":{"alg":"X25519-HKDF-SHA256-AES-256-GCM","kid":"wmk_1","public_jwk":{"kty":"OKP","crv":"X25519","x":"` + x + `"}}}`
		}
		return 200, `{"object":"watermark_key","id":"wmk_1","state":"in_review"}`
	})
	out, err := run(t, srv.URL, "watermark-keys", "send", "wmk_1", "--key-file", "scheme.key")
	if err != nil {
		t.Fatal(err)
	}
	calls := got()
	if len(calls) != 2 || calls[0].path != "/v1/watermark_keys/wmk_1" || calls[1].method != "POST" || calls[1].path != "/v1/watermark_keys/wmk_1/material" {
		t.Fatalf("calls %v", calls)
	}
	m := calls[1].body
	eph, _ := base64.StdEncoding.DecodeString(m["encrypted_key"].(string))
	nonce, _ := base64.StdEncoding.DecodeString(m["iv"].(string))
	sealed, _ := base64.StdEncoding.DecodeString(m["ciphertext"].(string))
	peer, err := ecdh.X25519().NewPublicKey(eph)
	if err != nil {
		t.Fatal(err)
	}
	shared, _ := wrapping.ECDH(peer)
	key, _ := hkdf.Key(sha256.New, shared, append(wrapping.PublicKey().Bytes(), eph...), "widar watermark key wrap v1", 32)
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	if unwrapped, err = gcm.Open(nil, nonce, sealed, []byte("wmk_1")); err != nil || !bytes.Equal(unwrapped, secret) {
		t.Fatalf("the key does not open: %v", err)
	}
	if strings.Contains(out, string(secret)) || strings.Contains(out, m["ciphertext"].(string)) {
		t.Fatal("the key or its wrapping was printed")
	}
	// a key no longer awaiting its key is never sent
	srv2, got2 := recorder(t, func(r *http.Request) (int, string) {
		return 200, `{"object":"watermark_key","id":"wmk_2","state":"active"}`
	})
	if _, err := run(t, srv2.URL, "watermark-keys", "send", "wmk_2", "--key-file", "scheme.key"); err == nil || len(got2()) != 1 {
		t.Fatalf("a key not awaiting its key was sent (%v)", err)
	}
}

// The registry's own words for a call the docs name otherwise still work,
// out of the help; a command of one word stays in it.
func TestTheRegistrysWordsStillWork(t *testing.T) {
	c := callOnce(t, "workspace-members", "set-role", "mem_1", "--role", "viewer")
	if c.method != "PATCH" || c.path != "/v1/members/mem_1" || c.body["role"] != "viewer" {
		t.Fatalf("sent %s %s %v", c.method, c.path, c.body)
	}
	c = callOnce(t, "me", "sessions")
	if c.path != "/v1/me/sessions" {
		t.Fatalf("sent %s", c.path)
	}
	root, err := cmd.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	for words, hidden := range map[string]bool{"workspace-members": true, "me sessions": true, "check": true, "verify": false, "members": false, "public": false} {
		found, _, err := root.Find(strings.Fields(words))
		if err != nil || found.Hidden != hidden {
			t.Errorf("%q: hidden %v, want %v (%v)", words, found.Hidden, hidden, err)
		}
	}
}

// No command's help shows an example, in its own words, with a flag the
// command does not take.
func TestNoExampleNamesAFlagItsCommandLacks(t *testing.T) {
	t.Setenv("WIDAR_NO_KEYCHAIN", "1")
	t.Setenv("WIDAR_NO_SYNC", "1")
	root, err := cmd.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	flag := regexp.MustCompile(`--([A-Za-z0-9][A-Za-z0-9-]*)`)
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, line := range strings.Split(c.Example, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), c.CommandPath()+" ") {
				continue
			}
			for _, m := range flag.FindAllStringSubmatch(line, -1) {
				f := c.Flags().Lookup(m[1])
				if f == nil {
					f = c.InheritedFlags().Lookup(m[1])
				}
				if f == nil || f.Hidden {
					t.Errorf("%s: its example names --%s, which it does not take: %s", c.CommandPath(), m[1], strings.TrimSpace(line))
				}
			}
		}
		for _, s := range c.Commands() {
			walk(s)
		}
	}
	walk(root)
}
