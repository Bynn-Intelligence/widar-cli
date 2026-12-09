// Package oauth is the CLI's sign-in as a member (`widar login`): OAuth
// 2.1 with PKCE against widar's authorization server, as widar's own
// verified app, returning to a one-time address on this computer
// (RFC 8252). The member chooses the workspace in the browser; the CLI then
// calls the API with the member's role, the access token renewed with its
// refresh token, which works once.
package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Bynn-Intelligence/widar-cli/internal/redact"
)

// ClientID is widar's CLI, a verified app with a fixed id: it needs no
// registration.
const ClientID = "oac_019ae0000c1170008000000000000001"

// Scope is everything the member's role allows.
const Scope = "mcp"

// DefaultSite runs the authorization server.
const DefaultSite = "https://widar.com"

// waitFor is how long the browser has to come back.
const waitFor = 5 * time.Minute

// Site is the authorization server's origin: the flag, else
// WIDAR_SITE_URL, else widar.com.
func Site(flag string) string {
	s := flag
	if s == "" {
		s = os.Getenv("WIDAR_SITE_URL")
	}
	if s == "" {
		s = DefaultSite
	}
	return strings.TrimRight(s, "/")
}

// Tokens is the token endpoint's answer.
type Tokens struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

// Refused is the authorization server's refusal, in its own words.
type Refused struct {
	Status      int
	Code        string `json:"error"`
	Description string `json:"error_description"`
}

func (r *Refused) Error() string {
	if r.Description != "" {
		return fmt.Sprintf("the sign-in was refused (%s): %s", r.Code, r.Description)
	}
	return fmt.Sprintf("the sign-in was refused (%s)", r.Code)
}

// Ended reports whether the connection is over (the refresh token used,
// expired or revoked): signing in again is the only way on.
func Ended(err error) bool {
	var r *Refused
	return errors.As(err, &r) && (r.Code == "invalid_grant" || r.Code == "invalid_client")
}

// Flow is one sign-in.
type Flow struct {
	Site string
	// Open shows the person the address; the browser by default.
	Open func(address string) error
	// Say tells the person what is happening (stderr).
	Say  io.Writer
	HTTP *http.Client
}

func (f *Flow) http() *http.Client {
	if f.HTTP != nil {
		return f.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// Login runs the sign-in: a loopback address, the browser, the code and
// its exchange.
func (f *Flow) Login(ctx context.Context) (*Tokens, error) {
	verifier, challenge, err := pkce()
	if err != nil {
		return nil, err
	}
	state, err := random(16)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("no address on this computer to return to: %w", err)
	}
	defer ln.Close()
	redirect := fmt.Sprintf("http://127.0.0.1:%d/callback", ln.Addr().(*net.TCPAddr).Port)
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {ClientID},
		"redirect_uri":          {redirect},
		"scope":                 {Scope},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	address := f.Site + "/oauth/authorize?" + q.Encode()

	type result struct {
		code string
		err  error
	}
	got := make(chan result, 1)
	srv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/callback" {
				http.NotFound(w, r)
				return
			}
			code, err := f.callback(r.URL.Query(), state)
			page(w, err)
			select {
			case got <- result{code, err}:
			default:
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		shut, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
	}()

	fmt.Fprintf(f.Say, "Sign in and choose the workspace in your browser. If it did not open, go to:\n%s\n", address)
	if f.Open != nil {
		if err := f.Open(address); err != nil {
			fmt.Fprintf(f.Say, "The browser did not open (%v); open the address above.\n", err)
		}
	}

	wait, cancel := context.WithTimeout(ctx, waitFor)
	defer cancel()
	var r result
	select {
	case r = <-got:
	case <-wait.Done():
		return nil, errors.New("no answer from the browser within 5 minutes; run widar login again")
	}
	if r.err != nil {
		return nil, r.err
	}
	return f.token(ctx, url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {ClientID},
		"code":          {r.code},
		"redirect_uri":  {redirect},
		"code_verifier": {verifier},
	})
}

// callback reads the browser's return: the code, for this sign-in, from
// this server (RFC 9207's iss when sent).
func (f *Flow) callback(q url.Values, state string) (string, error) {
	if q.Get("state") != state {
		return "", errors.New("the browser returned an answer for another sign-in; run widar login again")
	}
	if iss := q.Get("iss"); iss != "" && strings.TrimRight(iss, "/") != f.Site {
		return "", fmt.Errorf("the answer came from %s, not %s; run widar login again", iss, f.Site)
	}
	if e := q.Get("error"); e != "" {
		if e == "access_denied" {
			return "", errors.New("the sign-in was declined in the browser")
		}
		return "", &Refused{Code: e, Description: q.Get("error_description")}
	}
	code := q.Get("code")
	if code == "" {
		return "", errors.New("the browser returned no code; run widar login again")
	}
	return code, nil
}

// Refresh renews the access token. The refresh token works once: the
// answer carries the next one.
func Refresh(ctx context.Context, h *http.Client, site, refresh string) (*Tokens, error) {
	f := &Flow{Site: site, HTTP: h}
	return f.token(ctx, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {ClientID},
		"refresh_token": {refresh},
	})
}

// Revoke ends the connection (RFC 7009), with its refresh token.
func Revoke(ctx context.Context, h *http.Client, site, refresh string) error {
	f := &Flow{Site: site, HTTP: h}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, site+"/oauth/revoke", strings.NewReader(url.Values{"token": {refresh}, "client_id": {ClientID}}.Encode()))
	if err != nil {
		return redact.Error(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := f.http().Do(req)
	if err != nil {
		return redact.Error(err)
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	if res.StatusCode >= 300 {
		return fmt.Errorf("the server answered %d", res.StatusCode)
	}
	return nil
}

func (f *Flow) token(ctx context.Context, form url.Values) (*Tokens, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.Site+"/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, redact.Error(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	res, err := f.http().Do(req)
	if err != nil {
		return nil, fmt.Errorf("the sign-in server did not answer: %w", redact.Error(err))
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if err != nil {
		return nil, redact.Error(err)
	}
	if res.StatusCode != http.StatusOK {
		r := &Refused{Status: res.StatusCode}
		if json.Unmarshal(body, r) != nil || r.Code == "" {
			r.Code = fmt.Sprintf("http_%d", res.StatusCode)
		}
		return nil, r
	}
	var t Tokens
	if err := json.Unmarshal(body, &t); err != nil || t.AccessToken == "" || t.RefreshToken == "" {
		return nil, errors.New("the sign-in server's answer holds no tokens")
	}
	return &t, nil
}

// pkce is a verifier and its S256 challenge (RFC 7636).
func pkce() (string, string, error) {
	v, err := random(32)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256([]byte(v))
	return v, base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func random(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// page is what the browser shows on its return.
func page(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	title, text := "Signed in", "You are signed in to the widar CLI. You can close this tab and go back to your terminal."
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		title, text = "Not signed in", "The widar CLI was not signed in. Go back to your terminal to see why."
	}
	fmt.Fprintf(w, `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>%s</title></head><body style="font-family:system-ui,sans-serif;margin:48px;text-align:left"><h1 style="font-size:20px">%s</h1><p>%s</p></body></html>`, title, title, text)
}
