package dynamic_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Bynn-Intelligence/widar-cli/internal/cmd"
	"github.com/Bynn-Intelligence/widar-cli/internal/cmd/dynamic"
)

func jsonAnswer(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

// inDir runs the test in a new folder of its own.
func inDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	here, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(here) })
	return dir
}

// A marking sends the file as the body with its parameters in the query,
// saves the marked file beside it, never over a file already there, and
// prints the ids the answer's headers carry.
func TestAMarkingSavesTheMarkedFileAndPrintsItsIDs(t *testing.T) {
	dir := inDir(t)
	photo := []byte("\x89PNG\r\n\x1a\n an image")
	if err := os.WriteFile("photo.png", photo, 0o600); err != nil {
		t.Fatal(err)
	}
	var got *http.Request
	var sent []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		sent, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Widar-Mark-Id", "mrk_1")
		w.Header().Set("Widar-Manifest-Id", "man_1")
		w.Header().Set("Widar-Timestamp-Id", "tst_1")
		w.Header().Set("x-request-id", "req_1")
		_, _ = w.Write(append([]byte("marked "), sent...))
	}))
	defer srv.Close()
	out, err := run(t, srv.URL, "markings", "create", "photo.png", "--system", "sys_1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Method != "POST" || got.URL.Path != "/v1/markings" || got.URL.Query().Get("system") != "sys_1" || got.Header.Get("Content-Type") != "image/png" || !bytes.Equal(sent, photo) {
		t.Fatalf("sent %s %s %q %q", got.Method, got.URL, got.Header.Get("Content-Type"), sent)
	}
	var printed map[string]any
	if err := json.Unmarshal([]byte(out), &printed); err != nil {
		t.Fatalf("printed %q", out)
	}
	want := filepath.Join(".", "photo.marked.png")
	if printed["saved"] != want || printed["mark_id"] != "mrk_1" || printed["manifest_id"] != "man_1" || printed["timestamp_id"] != "tst_1" || printed["request_id"] != "req_1" || printed["content_type"] != "image/png" {
		t.Fatalf("printed %v", printed)
	}
	saved, err := os.ReadFile(filepath.Join(dir, "photo.marked.png"))
	if err != nil || !bytes.HasPrefix(saved, []byte("marked ")) {
		t.Fatalf("saved %q (%v)", saved, err)
	}
	if _, err := run(t, srv.URL, "markings", "create", "photo.png", "--system", "sys_1"); err == nil {
		t.Fatal("a marked file already there must not be replaced")
	}
	if _, err := run(t, srv.URL, "markings", "create", "photo.png", "--system", "sys_1", "--output", "chosen.png"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "chosen.png")); err != nil {
		t.Fatalf("--output was not used: %v", err)
	}
}

// Several files are marked one call each, and a refusal no other file
// would pass stops the rest.
func TestMarkingSeveralFilesStopsAtARefusal(t *testing.T) {
	inDir(t)
	for _, n := range []string{"a.png", "b.png", "c.png", "d.png"} {
		if err := os.WriteFile(n, []byte("\x89PNG\r\n\x1a\n"+n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n == 2 {
			jsonAnswer(w, 402, `{"error":{"code":"insufficient_credit","message":"No credit left."}}`)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Widar-Mark-Id", "mrk_x")
		_, _ = w.Write([]byte("marked"))
	}))
	defer srv.Close()
	out, err := run(t, srv.URL, "markings", "create", "a.png", "b.png", "c.png", "d.png", "--system", "sys_1")
	if err == nil {
		t.Fatal("a run with files not marked must fail")
	}
	var list struct {
		Items   []map[string]any `json:"items"`
		Stopped string           `json:"stopped"`
	}
	if json.Unmarshal([]byte(out), &list) != nil || len(list.Items) != 4 || list.Stopped == "" {
		t.Fatalf("printed %q", out)
	}
	if calls != 2 || list.Items[0]["saved"] == nil || list.Items[1]["error"] == nil || list.Items[2]["skipped"] == nil || list.Items[3]["skipped"] == nil {
		t.Fatalf("%d calls, printed %q", calls, out)
	}
	if _, err := run(t, srv.URL, "markings", "create", "a.png", "--system", "sys_1", "--parallel", "17"); err == nil {
		t.Fatal("--parallel above 16 must be refused")
	}
}

// verify sends a file as the body, or --url as JSON with the other
// parameters in the query.
func TestVerifySendsAFileOrAURL(t *testing.T) {
	inDir(t)
	if err := os.WriteFile("clip.mp4", []byte("\x00\x00\x00\x18ftypmp42 a clip"), 0o600); err != nil {
		t.Fatal(err)
	}
	var got *http.Request
	var sent []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		sent, _ = io.ReadAll(r.Body)
		jsonAnswer(w, 201, `{"object":"verification","id":"ver_1","findings":[]}`)
	}))
	defer srv.Close()
	if _, err := run(t, srv.URL, "verify", "clip.mp4", "--scope", "all"); err != nil {
		t.Fatal(err)
	}
	if got.URL.Path != "/v1/verifications" || got.URL.Query().Get("scope") != "all" || got.Header.Get("Content-Type") != "video/mp4" || !bytes.HasSuffix(sent, []byte("a clip")) {
		t.Fatalf("sent %s %q", got.URL, got.Header.Get("Content-Type"))
	}
	out, err := run(t, srv.URL, "verify", "--url", "https://example.com/a.jpg", "--scope", "all")
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(sent, &body); err != nil || body["url"] != "https://example.com/a.jpg" || body["scope"] != nil {
		t.Fatalf("sent %q", sent)
	}
	if got.URL.Path != "/v1/verifications" || got.URL.Query().Get("scope") != "all" || got.Header.Get("Content-Type") != "application/json" || !strings.Contains(out, "ver_1") {
		t.Fatalf("sent %s %q, printed %q", got.URL, got.Header.Get("Content-Type"), out)
	}
	if _, err := run(t, srv.URL, "verify"); err == nil {
		t.Fatal("verify with nothing to check must fail")
	}
}

// With the alternate's parameter given, the alternate route is called.
func TestTheAlternateRouteIsCalledWhenItsParameterIsGiven(t *testing.T) {
	var got []*http.Request
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r)
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		bodies = append(bodies, b)
		jsonAnswer(w, 201, `{"object":"access_request","id":"acr_1"}`)
	}))
	defer srv.Close()
	if _, err := run(t, srv.URL, "access-requests", "create", "--email", "a@example.com", "--slug", "example-co"); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, srv.URL, "access-requests", "create", "--email", "a@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, srv.URL, "watermark-keys", "import", "wmk_1"); err != nil {
		t.Fatal(err)
	}
	if got[0].URL.Path != "/v1/public/trust_pages/example-co/access_requests" || bodies[0]["slug"] != nil || bodies[0]["email"] != "a@example.com" {
		t.Fatalf("sent %s %v", got[0].URL, bodies[0])
	}
	if got[1].URL.Path != "/v1/access_requests" {
		t.Fatalf("sent %s", got[1].URL)
	}
	if got[2].URL.Path != "/v1/watermark_keys/wmk_1/import" {
		t.Fatalf("sent %s", got[2].URL)
	}
}

// A key from --key-file is wrapped on this machine with the wrapping key
// the registration answered and sent once; it is never printed.
func TestAKeyFileIsWrappedAndSentOnce(t *testing.T) {
	dir := t.TempDir()
	secret := []byte("a watermark key, 32 bytes long!!")
	keyPath := filepath.Join(dir, "scheme.key")
	if err := os.WriteFile(keyPath, secret, 0o600); err != nil {
		t.Fatal(err)
	}
	wrapKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&wrapKey.PublicKey)
	pub := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	var unwrapped []byte
	var material map[string]any
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/v1/watermark_keys/register":
			if _, sent := body["key_file"]; sent {
				t.Errorf("the key file was sent as a parameter: %v", body)
			}
			answer, _ := json.Marshal(map[string]any{"object": "watermark_key", "id": "wmk_1", "state": "awaiting_key", "wrapping_key": map[string]any{"algorithm": "RSA-OAEP-256", "public_key_pem": pub}})
			jsonAnswer(w, 201, string(answer))
		case "/v1/watermark_keys/wmk_1/material":
			material = body
			wrapped, _ := base64.StdEncoding.DecodeString(body["wrapped_key"].(string))
			unwrapped, _ = rsa.DecryptOAEP(sha256.New(), nil, wrapKey, wrapped, nil)
			jsonAnswer(w, 200, `{"object":"watermark_key","id":"wmk_1","state":"in_review"}`)
		default:
			jsonAnswer(w, 404, `{"error":{"code":"not_found","message":"no"}}`)
		}
	}))
	defer srv.Close()
	out, err := run(t, srv.URL, "watermark-keys", "register", "--system", "sys_1", "--scheme", "synthid_text", "--content-type", "text", "--key-file", keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 2 || !bytes.Equal(unwrapped, secret) || material["algorithm"] != "RSA-OAEP-256" {
		t.Fatalf("calls %v, unwrapped %q, sent %v", paths, unwrapped, material)
	}
	if !strings.Contains(out, "in_review") || strings.Contains(out, string(secret)) || strings.Contains(out, material["wrapped_key"].(string)) {
		t.Fatalf("printed %q", out)
	}
}

// certificates request makes a P-384 key here, writes it with mode 0600,
// sends only a request for the domain, and reads the same key next time.
func TestACertificateRequestMakesItsKeyHere(t *testing.T) {
	dir := inDir(t)
	var csrs []*x509.CertificateRequest
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies = append(bodies, body)
		block, _ := pem.Decode([]byte(body["csr"].(string)))
		if block == nil {
			jsonAnswer(w, 422, `{"error":{"code":"validation_failed","message":"no csr"}}`)
			return
		}
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil || csr.CheckSignature() != nil {
			jsonAnswer(w, 422, `{"error":{"code":"validation_failed","message":"bad csr"}}`)
			return
		}
		csrs = append(csrs, csr)
		jsonAnswer(w, 201, `{"object":"certificate","id":"crt_1","state":"pending"}`)
	}))
	defer srv.Close()
	out, err := run(t, srv.URL, "certificates", "request", "--system", "sys_1", "--domain", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "example.com.key")
	st, err := os.Stat(keyPath)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file %v (%v)", st, err)
	}
	keyPEM, _ := os.ReadFile(keyPath)
	if strings.Contains(out, string(keyPEM)) || bodies[0]["system"] != "sys_1" || bodies[0]["domain"] != "example.com" {
		t.Fatalf("printed %q, sent %v", out, bodies[0])
	}
	for k := range bodies[0] {
		if k != "system" && k != "domain" && k != "csr" {
			t.Fatalf("sent %s", k)
		}
	}
	csr := csrs[0]
	if csr.Subject.CommonName != "example.com" || len(csr.DNSNames) != 1 || csr.DNSNames[0] != "example.com" {
		t.Fatalf("the request names %q %v", csr.Subject.CommonName, csr.DNSNames)
	}
	if _, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatalf("the key is %T", csr.PublicKey)
	}
	if _, err := run(t, srv.URL, "certificates", "request", "--system", "sys_1", "--domain", "example.com"); err != nil {
		t.Fatal(err)
	}
	if !csrs[1].PublicKey.(*ecdsa.PublicKey).Equal(csr.PublicKey) {
		t.Fatal("a second request must read the key already there")
	}
	if again, _ := os.ReadFile(keyPath); !bytes.Equal(again, keyPEM) {
		t.Fatal("the key file was changed")
	}
}

// renew --all renews every certificate due; a key widar keeps is renewed
// there, a key on this machine only with the folder that holds it.
func TestRenewAllRenewsTheCertificatesDue(t *testing.T) {
	dir := t.TempDir()
	old := time.Now().Add(-31 * 24 * time.Hour).UTC().Format(time.RFC3339)
	fresh := time.Now().Add(-2 * 24 * time.Hour).UTC().Format(time.RFC3339)
	var renewed []string
	var csrs = map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/certificates":
			if r.URL.Query().Get("state") != "issued" {
				t.Errorf("listed %s", r.URL)
			}
			list, _ := json.Marshal(map[string]any{"items": []map[string]any{
				{"id": "crt_managed", "domain": "a.example.com", "managed_key": true, "not_before": old},
				{"id": "crt_local", "domain": "b.example.com", "key_custody": "customer_software", "not_before": old},
				{"id": "crt_hsm", "domain": "d.example.com", "key_custody": "customer_hsm", "not_before": old},
				{"id": "crt_new", "domain": "c.example.com", "managed_key": true, "not_before": fresh},
			}, "next_cursor": nil})
			jsonAnswer(w, 200, string(list))
		case strings.HasSuffix(r.URL.Path, "/renew"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			id := strings.Split(r.URL.Path, "/")[3]
			renewed = append(renewed, id)
			if s, ok := body["csr"].(string); ok {
				csrs[id] = s
			}
			jsonAnswer(w, 201, `{"object":"certificate","id":"crt_next","state":"pending"}`)
		default:
			jsonAnswer(w, 404, `{"error":{"code":"not_found","message":"no"}}`)
		}
	}))
	defer srv.Close()
	out, err := run(t, srv.URL, "certificates", "renew", "--all")
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if len(renewed) != 1 || renewed[0] != "crt_managed" || len(csrs) != 0 || !strings.Contains(out, "b.example.com.key") {
		t.Fatalf("renewed %v, printed %s", renewed, out)
	}
	// a key in the customer's HSM is never replaced by one made here
	if !strings.Contains(out, "its key is in your HSM") {
		t.Fatalf("the HSM key's certificate is not skipped: %s", out)
	}
	keyPath := filepath.Join(dir, "b.example.com.key")
	if err := os.WriteFile(keyPath, []byte("the old key"), 0o600); err != nil {
		t.Fatal(err)
	}
	renewed = nil
	if out, err := run(t, srv.URL, "certificates", "renew", "--all", "--key-file", dir); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if len(renewed) != 2 || csrs["crt_local"] == "" || csrs["crt_hsm"] != "" {
		t.Fatalf("renewed %v", renewed)
	}
	key, _ := os.ReadFile(keyPath)
	st, _ := os.Stat(keyPath)
	if !bytes.Contains(key, []byte("PRIVATE KEY")) || st.Mode().Perm() != 0o600 {
		t.Fatalf("the new key was not moved over the old one: %q", key)
	}
	if _, err := os.Stat(keyPath + ".new"); err == nil {
		t.Fatal("the .new key was left behind")
	}
}

// A public check needs no key, and none is sent.
func TestAVerifyPageCheckNeedsNoKey(t *testing.T) {
	var got *http.Request
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		_ = json.NewDecoder(r.Body).Decode(&body)
		jsonAnswer(w, 201, `{"object":"verification","id":"ver_1","findings":[]}`)
	}))
	defer srv.Close()
	t.Setenv("WIDAR_API_KEY", "")
	t.Setenv("WIDAR_TOKEN", "")
	t.Setenv("WIDAR_BASE_URL", srv.URL)
	t.Setenv("WIDAR_NO_KEYCHAIN", "1")
	t.Setenv("WIDAR_NO_SYNC", "1")
	root, err := cmd.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	root.SetArgs(cmd.Args(root, []string{"verify-pages", "check", "example-co", "--text", "A paragraph."}))
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if got.URL.Path != "/v1/public/verify_pages/example-co/verifications" || got.Header.Get("Authorization") != "" || body["text"] != "A paragraph." {
		t.Fatalf("sent %s %q %v", got.URL, got.Header.Get("Authorization"), body)
	}
}

// widar --help lists the resources.
func TestTheHelpListsTheResources(t *testing.T) {
	t.Setenv("WIDAR_NO_SYNC", "1")
	root, err := cmd.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetArgs([]string{"--help"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"markings", "verify", "systems", "certificates", "domains", "watermark-keys", "timestamps"} {
		if !strings.Contains(out.String(), "\n  "+name+" ") {
			t.Errorf("--help does not list %s", name)
		}
	}
}

// A domain is checked strictly before it names a key file, and the key
// file stays in its folder.
func TestADomainNeverNamesAPathOutsideTheFolder(t *testing.T) {
	for _, bad := range []string{"../x", "a/b", "..", ".", "", ".example.com", "example.com.", `a\b.com`, "x..com", "-a.com", "a-.com", "localhost", "a b.com", "a.com/../../x", strings.Repeat("a", 64) + ".com", strings.Repeat("a.", 127) + "com"} {
		if got, err := dynamic.Hostname(bad); err == nil {
			t.Errorf("%q was taken as %q", bad, got)
		}
		if got, err := dynamic.KeyPathFor("keys", bad); err == nil {
			t.Errorf("%q made the key path %q", bad, got)
		}
	}
	if got, err := dynamic.Hostname("Sub-1.Example.COM"); err != nil || got != "sub-1.example.com" {
		t.Fatalf("a valid name: %q (%v)", got, err)
	}
	if got, err := dynamic.KeyPathFor("keys", "example.com"); err != nil || got != filepath.Join("keys", "example.com.key") {
		t.Fatalf("a valid name: %q (%v)", got, err)
	}
	if got, err := dynamic.KeyPathFor(".", "example.com"); err != nil || got != "example.com.key" {
		t.Fatalf("a valid name here: %q (%v)", got, err)
	}
}

// A certificate the API names with a domain that is a path renews nothing
// and writes nothing outside the folder.
func TestRenewAllRefusesADomainThatIsAPath(t *testing.T) {
	parent := t.TempDir()
	folder := filepath.Join(parent, "keys")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-31 * 24 * time.Hour).UTC().Format(time.RFC3339)
	renewed := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/certificates" {
			list, _ := json.Marshal(map[string]any{"items": []map[string]any{
				{"id": "crt_1", "domain": "../evil", "key_custody": "customer_software", "not_before": old},
				{"id": "crt_2", "domain": map[string]any{"name": "a/b"}, "key_custody": "customer_software", "not_before": old},
			}, "next_cursor": nil})
			jsonAnswer(w, 200, string(list))
			return
		}
		renewed++
		jsonAnswer(w, 201, `{"object":"certificate","id":"crt_next"}`)
	}))
	defer srv.Close()
	out, err := run(t, srv.URL, "certificates", "renew", "--all", "--key-file", folder)
	if err == nil || renewed != 0 || !strings.Contains(out, "not a domain name") {
		t.Fatalf("renewed %d, err %v, printed %s", renewed, err, out)
	}
	for _, dir := range []string{parent, folder} {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if e.Name() != "keys" {
				t.Errorf("%s was written in %s", e.Name(), dir)
			}
		}
	}
	if _, err := run(t, srv.URL, "certificates", "request", "--system", "sys_1", "--domain", "../x"); err == nil {
		t.Fatal("a request for ../x was sent")
	}
}

// A file is written through a new file of a random name: a link planted
// at the old fixed name is never followed, and nothing partial is left.
func TestASavedFileNeverFollowsALinkAndLeavesNoPart(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "receipt.pdf")
	if err := os.Symlink(victim, target+".part"); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pdf")
		_, _ = w.Write([]byte("%PDF-1.7 a receipt"))
	}))
	defer srv.Close()
	if _, err := run(t, srv.URL, "receipts", "download", "rcp_1", "--output", target); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(victim); string(got) != "untouched" {
		t.Fatalf("the link was followed: %q", got)
	}
	st, err := os.Lstat(target)
	if err != nil || st.Mode().Perm() != 0o600 || !st.Mode().IsRegular() {
		t.Fatalf("saved %v (%v)", st, err)
	}
	parts, _ := filepath.Glob(filepath.Join(dir, ".*.part"))
	if len(parts) != 0 {
		t.Fatalf("left behind: %v", parts)
	}
	// a failed write leaves nothing partial either
	if _, err := dynamic.WriteFile(filepath.Join(dir, "x.bin"), failingReader{}, false, false); err == nil {
		t.Fatal("a failed read was saved")
	}
	if parts, _ := filepath.Glob(filepath.Join(dir, ".*.part")); len(parts) != 0 {
		t.Fatalf("left behind after a failure: %v", parts)
	}
	if _, err := os.Stat(filepath.Join(dir, "x.bin")); err == nil {
		t.Fatal("a partial file was left as if whole")
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

// A key file that is a symbolic link is never written through.
func TestAKeyFileThatIsALinkIsRefused(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "example.com.key")
	if err := os.Symlink(victim, keyPath); err != nil {
		t.Fatal(err)
	}
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		jsonAnswer(w, 200, `{"object":"certificate","id":"crt_1","domain":"example.com","key_custody":"customer_software"}`)
	}))
	defer srv.Close()
	if _, err := run(t, srv.URL, "certificates", "renew", "crt_1", "--key-file", keyPath); err == nil {
		t.Fatal("a key was written through a link")
	}
	if got, _ := os.ReadFile(victim); string(got) != "untouched" || calls != 1 {
		t.Fatalf("victim %q, %d calls", got, calls)
	}
	if _, err := dynamic.WriteFile(keyPath, strings.NewReader("key"), true, true); err == nil {
		t.Fatal("a key was written through a link")
	}
}

// A customer's check of a file over 25 MB goes by upload: one presign
// with purpose verification, the bytes PUT to its address, then the check
// names the upload; a check without an account
// refuses such a file before anything is sent.
func TestALargeFileIsCheckedByUploadAndNeverSentWithoutAnAccount(t *testing.T) {
	inDir(t)
	big := make([]byte, 26<<20)
	copy(big, "\x00\x00\x00\x18ftypmp42")
	if err := os.WriteFile("long.mp4", big, 0o600); err != nil {
		t.Fatal(err)
	}
	var calls []string
	var presign, check map[string]any
	var put int64
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		switch {
		case r.URL.Path == "/v1/uploads":
			_ = json.NewDecoder(r.Body).Decode(&presign)
			jsonAnswer(w, 201, `{"object":"upload_list","uploads":[{"upload_id":"upl_0123456789abcdef0123456789abcdef","url":"`+srv.URL+`/put/1","method":"PUT","headers":{"Content-Type":"video/mp4"},"expires_at":"2026-12-05T13:00:00Z"}],"expires_in":300}`)
		case r.URL.Path == "/put/1":
			n, _ := io.Copy(io.Discard, r.Body)
			put = n
			w.WriteHeader(200)
		case r.URL.Path == "/v1/verifications":
			_ = json.NewDecoder(r.Body).Decode(&check)
			jsonAnswer(w, 201, `{"object":"verification","id":"ver_1","findings":[]}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	if _, err := run(t, srv.URL, "verify", "long.mp4", "--scope", "all"); err != nil {
		t.Fatal(err)
	}
	files, _ := presign["files"].([]any)
	if presign["purpose"] != "verification" || len(files) != 1 || put != int64(len(big)) {
		t.Fatalf("presigned %v, put %d bytes; calls %v", presign, put, calls)
	}
	if check["upload_id"] != "upl_0123456789abcdef0123456789abcdef" || len(check) != 1 {
		t.Fatalf("checked %v; calls %v", check, calls)
	}
	calls = nil
	// the refusal's words go to stderr ("takes files up to 25 MB"); the
	// command fails and sends nothing
	if _, err := run(t, srv.URL, "check", "file", "long.mp4"); err == nil {
		t.Fatal("a check without an account must refuse a file over 25 MB")
	}
	if len(calls) != 0 {
		t.Fatalf("a refused file sent %v", calls)
	}
}
