package dynamic_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/Bynn-Intelligence/widar-cli/internal/cmd"
	"github.com/Bynn-Intelligence/widar-cli/internal/keychain"
)

// fakeKeychain stands in for the system's keychain: it holds what is
// stored, answers err to every call when err is set, and counts the calls.
type fakeKeychain struct {
	mu     sync.Mutex
	stored map[string]string
	err    error
	calls  int
}

func (f *fakeKeychain) Get(service, user string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return "", f.err
	}
	if v, ok := f.stored[service+"/"+user]; ok {
		return v, nil
	}
	return "", keyring.ErrNotFound
}

func (f *fakeKeychain) Set(service, user, secret string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return f.err
	}
	if f.stored == nil {
		f.stored = map[string]string{}
	}
	f.stored[service+"/"+user] = secret
	return nil
}

func (f *fakeKeychain) Delete(service, user string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return f.err
	}
	if _, ok := f.stored[service+"/"+user]; !ok {
		return keyring.ErrNotFound
	}
	delete(f.stored, service+"/"+user)
	return nil
}

func (f *fakeKeychain) used() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// noSecretService is what a Linux machine with no secret service answers.
var noSecretService = errors.New("The name org.freedesktop.secrets was not provided by any .service files")

// withKeychain runs the command with f as the system's keychain, the
// keychain on, and no key in the environment.
func withKeychain(t *testing.T, f *fakeKeychain, base string, args ...string) (string, error) {
	t.Helper()
	useKeychain(t, f, base)
	return execute(t, args...)
}

// useKeychain makes f the system's keychain, with the keychain on and no
// key in the environment.
func useKeychain(t *testing.T, f *fakeKeychain, base string) {
	t.Helper()
	was := keychain.System
	keychain.System = f
	t.Cleanup(func() { keychain.System = was })
	t.Setenv("WIDAR_API_KEY", "")
	t.Setenv("WIDAR_TOKEN", "")
	t.Setenv("WIDAR_MODE", "")
	t.Setenv("WIDAR_NO_KEYCHAIN", "")
	t.Setenv("WIDAR_NO_SYNC", "1")
	t.Setenv("WIDAR_BASE_URL", base)
}

func execute(t *testing.T, args ...string) (string, error) {
	t.Helper()
	root, err := cmd.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(io.Discard)
	root.SetArgs(cmd.Args(root, args))
	err = root.Execute()
	return out.String(), err
}

// answerer answers every call with an empty list and keeps each request.
func answerer(t *testing.T) (*httptest.Server, func() []*http.Request) {
	t.Helper()
	var mu sync.Mutex
	var got []*http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r)
		mu.Unlock()
		_, _ = io.Copy(io.Discard, r.Body)
		jsonAnswer(w, 200, `{"object":"list","data":[],"has_more":false}`)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []*http.Request {
		mu.Lock()
		defer mu.Unlock()
		return append([]*http.Request{}, got...)
	}
}

// A call that takes no key never opens the keychain: on a machine with
// no secret service (a server, a container, CI) it works as anywhere.
func TestACallThatTakesNoKeyNeverOpensTheKeychain(t *testing.T) {
	srv, got := answerer(t)
	f := &fakeKeychain{err: noSecretService}
	if _, err := withKeychain(t, f, srv.URL, "verify-pages", "check", "example-co", "--text", "A paragraph."); err != nil {
		t.Fatal(err)
	}
	if _, err := withKeychain(t, f, srv.URL, "directory", "list"); err != nil {
		t.Fatal(err)
	}
	if n := f.used(); n != 0 {
		t.Fatalf("the keychain was opened %d times", n)
	}
	reqs := got()
	if len(reqs) != 2 {
		t.Fatalf("%d calls reached the API", len(reqs))
	}
	for _, r := range reqs {
		if r.Header.Get("Authorization") != "" {
			t.Fatalf("%s sent a key", r.URL.Path)
		}
	}
}

// A command that needs a key, with none in the environment and a keychain
// that cannot be reached, sends nothing and says how to give one.
func TestACommandThatNeedsAKeySaysHowToGiveOneWhenTheKeychainIsMissing(t *testing.T) {
	srv, got := answerer(t)
	_, err := withKeychain(t, &fakeKeychain{err: noSecretService}, srv.URL, "systems", "list")
	if err == nil {
		t.Fatal("no error")
	}
	if !errors.Is(err, keychain.ErrUnavailable) {
		t.Fatalf("the error does not say the keychain is missing: %v", err)
	}
	for _, want := range []string{"needs a key", "WIDAR_API_KEY", "WIDAR_TOKEN", "WIDAR_NO_KEYCHAIN", "org.freedesktop.secrets"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not say %q: %v", want, err)
		}
	}
	if n := len(got()); n != 0 {
		t.Fatalf("%d calls reached the API", n)
	}
}

// A key in the environment needs no keychain at all.
func TestAKeyInTheEnvironmentNeedsNoKeychain(t *testing.T) {
	srv, got := answerer(t)
	f := &fakeKeychain{err: noSecretService}
	useKeychain(t, f, srv.URL)
	key := "wd_test_" + strings.Repeat("0123456789abcdef", 4)
	t.Setenv("WIDAR_API_KEY", key)
	if out, err := execute(t, "systems", "list"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	reqs := got()
	if len(reqs) != 1 || reqs[0].Header.Get("Authorization") != "Bearer "+key || f.used() != 0 {
		t.Fatalf("%d calls, keychain opened %d times", len(reqs), f.used())
	}
}

// Where a secret service exists, a key stored in the keychain is used.
func TestAKeyStoredInTheKeychainIsUsed(t *testing.T) {
	srv, got := answerer(t)
	key := "wd_test_" + strings.Repeat("fedcba9876543210", 4)
	f := &fakeKeychain{stored: map[string]string{"widar-cli/default": key}}
	if out, err := withKeychain(t, f, srv.URL, "systems", "list"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	reqs := got()
	if len(reqs) != 1 || reqs[0].Header.Get("Authorization") != "Bearer "+key {
		t.Fatalf("the stored key was not sent: %d calls", len(reqs))
	}
}

// Where a key is optional (buying credit, widar api), a keychain that
// cannot be reached holds no key: the call goes on without one.
func TestAnOptionalKeyIsNoneWhenTheKeychainIsMissing(t *testing.T) {
	srv, got := answerer(t)
	f := &fakeKeychain{err: noSecretService}
	if out, err := withKeychain(t, f, srv.URL, "credit", "buy", "--amount", "20.00"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if out, err := withKeychain(t, f, srv.URL, "api", "GET", "/v1/public/members"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	reqs := got()
	if len(reqs) != 2 {
		t.Fatalf("%d calls reached the API", len(reqs))
	}
	for _, r := range reqs {
		if r.Header.Get("Authorization") != "" {
			t.Fatalf("%s sent a key", r.URL.Path)
		}
	}
}

// widar auth status and widar logout work with a keychain that cannot be
// reached: there is nothing stored to show or remove.
func TestStatusAndLogoutWorkWithNoKeychain(t *testing.T) {
	f := &fakeKeychain{err: noSecretService}
	out, err := withKeychain(t, f, "http://127.0.0.1:1", "auth", "status")
	if err != nil {
		t.Fatal(err)
	}
	var status map[string]any
	if err := json.Unmarshal([]byte(out), &status); err != nil || status["source"] != "none" {
		t.Fatalf("status %q", out)
	}
	out, err = withKeychain(t, f, "http://127.0.0.1:1", "logout")
	if err != nil {
		t.Fatal(err)
	}
	var gone map[string]any
	if err := json.Unmarshal([]byte(out), &gone); err != nil || gone["signed_out"] != false || gone["removed"] != false {
		t.Fatalf("logout %q", out)
	}
}
