package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeServer is widar's authorization server as the CLI sees it: the
// authorize step answers the code at once (the person said yes), the token
// endpoint checks PKCE and rotates refresh tokens, and a rotated refresh
// token used again ends the connection (OAuth 2.1 4.3.1).
type fakeServer struct {
	*httptest.Server
	mu        sync.Mutex
	codes     map[string]string // code -> challenge
	redirects map[string]string // code -> redirect_uri
	live      map[string]bool   // refresh token -> usable
	ended     bool
	refreshes atomic.Int32
	revoked   atomic.Int32
	life      int64
	iss       string // the iss the callback carries; the server's own when empty
	deny      bool
}

func newFake(t *testing.T) *fakeServer {
	f := &fakeServer{codes: map[string]string{}, redirects: map[string]string{}, live: map[string]bool{}, life: 3600}
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/authorize", f.authorize)
	mux.HandleFunc("/oauth/token", f.token)
	mux.HandleFunc("/oauth/revoke", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.revoked.Add(1)
		f.mu.Lock()
		delete(f.live, r.PostForm.Get("token"))
		f.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

func (f *fakeServer) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != ClientID || q.Get("code_challenge_method") != "S256" || q.Get("scope") != Scope || q.Get("response_type") != "code" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	back, _ := url.Parse(q.Get("redirect_uri"))
	if back.Hostname() != "127.0.0.1" || back.Path != "/callback" {
		http.Error(w, "redirect_uri", http.StatusBadRequest)
		return
	}
	iss := f.iss
	if iss == "" {
		iss = f.URL
	}
	answer := url.Values{"state": {q.Get("state")}, "iss": {iss}}
	if f.deny {
		answer.Set("error", "access_denied")
	} else {
		code := fmt.Sprintf("wd_oc_%d", time.Now().UnixNano())
		f.mu.Lock()
		f.codes[code] = q.Get("code_challenge")
		f.redirects[code] = q.Get("redirect_uri")
		f.mu.Unlock()
		answer.Set("code", code)
	}
	back.RawQuery = answer.Encode()
	http.Redirect(w, r, back.String(), http.StatusFound)
}

func jwt(sub, wid, role string, exp int64) string {
	enc := base64.RawURLEncoding
	head := enc.EncodeToString([]byte(`{"alg":"EdDSA","typ":"at+jwt"}`))
	body, _ := json.Marshal(map[string]any{"sub": sub, "wid": wid, "role": role, "exp": exp, "aud": "api.widar.com"})
	return head + "." + enc.EncodeToString(body) + "." + strings.Repeat("A", 86)
}

func (f *fakeServer) tokens(w http.ResponseWriter) {
	f.mu.Lock()
	refresh := fmt.Sprintf("wd_or_%d", time.Now().UnixNano())
	f.live[refresh] = true
	f.mu.Unlock()
	_ = json.NewEncoder(w).Encode(Tokens{
		AccessToken:  jwt("usr_0193", "ws_0193", "admin", time.Now().Unix()+f.life),
		TokenType:    "Bearer",
		ExpiresIn:    f.life,
		RefreshToken: refresh,
		Scope:        Scope,
	})
}

func refuse(w http.ResponseWriter, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": "refused"})
}

func (f *fakeServer) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	p := r.PostForm
	if p.Get("client_id") != ClientID {
		refuse(w, "invalid_client")
		return
	}
	switch p.Get("grant_type") {
	case "authorization_code":
		f.mu.Lock()
		challenge, ok := f.codes[p.Get("code")]
		redirect := f.redirects[p.Get("code")]
		delete(f.codes, p.Get("code"))
		f.mu.Unlock()
		sum := sha256.Sum256([]byte(p.Get("code_verifier")))
		if !ok || redirect != p.Get("redirect_uri") || base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
			refuse(w, "invalid_grant")
			return
		}
		f.tokens(w)
	case "refresh_token":
		f.refreshes.Add(1)
		time.Sleep(20 * time.Millisecond) // a renewal takes a moment, so a second process would overlap it
		f.mu.Lock()
		usable, known := f.live[p.Get("refresh_token")]
		if known && usable && !f.ended {
			f.live[p.Get("refresh_token")] = false
		} else {
			f.ended = true
		}
		ended := f.ended
		f.mu.Unlock()
		if ended {
			refuse(w, "invalid_grant")
			return
		}
		f.tokens(w)
	default:
		refuse(w, "unsupported_grant_type")
	}
}

// browser follows the sign-in address as a browser would, to the
// loopback return.
func browser(address string) error {
	go func() {
		res, err := http.Get(address)
		if err == nil {
			_, _ = io.Copy(io.Discard, res.Body)
			res.Body.Close()
		}
	}()
	return nil
}

func TestLoginExchangesTheCodeWithItsVerifier(t *testing.T) {
	f := newFake(t)
	var said strings.Builder
	flow := &Flow{Site: f.URL, Open: browser, Say: &said}
	tok, err := flow.Login(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok.RefreshToken, "wd_or_") || tok.AccessToken == "" {
		t.Fatalf("tokens: %+v", tok)
	}
	if !strings.Contains(said.String(), f.URL+"/oauth/authorize?") {
		t.Fatalf("the address is shown for a browser that does not open: %q", said.String())
	}
	s := NewSession(f.URL, tok, time.Now())
	if s.User != "usr_0193" || s.Workspace != "ws_0193" || s.Role != "admin" || !s.Fresh(time.Now()) {
		t.Fatalf("session: %+v", s)
	}
}

func TestLoginRefusesAnAnswerFromAnotherServer(t *testing.T) {
	f := newFake(t)
	f.iss = "https://elsewhere.example"
	_, err := (&Flow{Site: f.URL, Open: browser, Say: io.Discard}).Login(context.Background())
	if err == nil || !strings.Contains(err.Error(), "elsewhere.example") {
		t.Fatalf("mix-up not caught: %v", err)
	}
}

func TestLoginSaysWhenThePersonDeclines(t *testing.T) {
	f := newFake(t)
	f.deny = true
	_, err := (&Flow{Site: f.URL, Open: browser, Say: io.Discard}).Login(context.Background())
	if err == nil || !strings.Contains(err.Error(), "declined") {
		t.Fatalf("decline: %v", err)
	}
}

func TestCallbackChecksTheState(t *testing.T) {
	f := &Flow{Site: "https://widar.example"}
	if _, err := f.callback(url.Values{"state": {"other"}, "code": {"c"}}, "mine"); err == nil {
		t.Fatal("a code for another sign-in was taken")
	}
	if code, err := f.callback(url.Values{"state": {"mine"}, "code": {"c"}, "iss": {"https://widar.example/"}}, "mine"); err != nil || code != "c" {
		t.Fatalf("%q %v", code, err)
	}
}

func signedIn(t *testing.T, f *fakeServer, store Store, profile string) *Session {
	tok, err := (&Flow{Site: f.URL, Open: browser, Say: io.Discard}).Login(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	s := NewSession(f.URL, tok, time.Now())
	if err := store.Save(profile, s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAFreshTokenIsUsedAsIsAndAStaleOneRenewedOnce(t *testing.T) {
	f := newFake(t)
	store := FileStore{Dir: t.TempDir()}
	s := signedIn(t, f, store, "p1")
	got, _, err := Token(context.Background(), store, "p1", nil)
	if err != nil || got != s.AccessToken || f.refreshes.Load() != 0 {
		t.Fatalf("fresh: %v %d", err, f.refreshes.Load())
	}
	// near its end: renewed, and the next refresh token kept
	s.ExpiresAt = time.Now().Add(30 * time.Second).Unix()
	_ = store.Save("p1", s)
	var wg sync.WaitGroup
	tokens := make([]string, 4)
	for i := range tokens {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tok, _, err := Token(context.Background(), store, "p1", nil)
			if err != nil {
				t.Error(err)
			}
			tokens[i] = tok
		}(i)
	}
	wg.Wait()
	if n := f.refreshes.Load(); n != 1 {
		t.Fatalf("renewed %d times; a refresh token works once, so once only", n)
	}
	for _, tok := range tokens[1:] {
		if tok != tokens[0] {
			t.Fatal("every caller has the renewed token")
		}
	}
	kept, _ := store.Load("p1")
	if kept.RefreshToken == s.RefreshToken || !kept.Fresh(time.Now()) {
		t.Fatal("the next refresh token is kept")
	}
}

func TestAnEndedSignInIsRemovedAndSaysSo(t *testing.T) {
	f := newFake(t)
	store := FileStore{Dir: t.TempDir()}
	s := signedIn(t, f, store, "p2")
	f.mu.Lock()
	f.ended = true
	f.mu.Unlock()
	s.ExpiresAt = time.Now().Unix()
	_ = store.Save("p2", s)
	_, _, err := Token(context.Background(), store, "p2", nil)
	if err == nil || !strings.Contains(err.Error(), "widar login") {
		t.Fatalf("ended: %v", err)
	}
	if _, err := store.Load("p2"); err != ErrNone {
		t.Fatal("an ended sign-in is removed")
	}
	if tok, _, err := Token(context.Background(), store, "nobody", nil); tok != "" || err != nil {
		t.Fatal("no sign-in is no token and no error")
	}
}

func TestRevokeTellsTheServer(t *testing.T) {
	f := newFake(t)
	store := FileStore{Dir: t.TempDir()}
	s := signedIn(t, f, store, "p3")
	if err := Revoke(context.Background(), nil, f.URL, s.RefreshToken); err != nil || f.revoked.Load() != 1 {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := Refresh(context.Background(), nil, f.URL, s.RefreshToken); !Ended(err) {
		t.Fatalf("a revoked refresh token renews nothing: %v", err)
	}
}

func TestTheFileStoreKeepsItToThisUser(t *testing.T) {
	store := FileStore{Dir: t.TempDir()}
	if err := store.Save("a/b", &Session{Site: "x", AccessToken: "t", ExpiresAt: 1}); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Load("a/b"); err != nil || got.AccessToken != "t" {
		t.Fatalf("%v %v", got, err)
	}
	st, err := osStat(store.path("a/b"))
	if err != nil || st&0o077 != 0 {
		t.Fatalf("mode %o %v", st, err)
	}
}
