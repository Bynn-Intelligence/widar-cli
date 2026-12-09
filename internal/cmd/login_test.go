package cmd

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	keys "github.com/Bynn-Intelligence/widar-cli/internal/auth"
	authcmd "github.com/Bynn-Intelligence/widar-cli/internal/cmd/auth"
	"github.com/Bynn-Intelligence/widar-cli/internal/oauth"
)

// TestLoginActsAsTheMember signs in through a stand-in for widar's site
// (the person says yes at once), then calls a members-only route and a
// read with the access token, in the mode asked for, then signs out.
func TestLoginActsAsTheMember(t *testing.T) {
	t.Setenv("WIDAR_API_KEY", "")
	t.Setenv("WIDAR_TOKEN", "")
	t.Setenv("WIDAR_NO_SYNC", "1")
	t.Setenv("WIDAR_MODE", "")
	t.Setenv("WIDAR_NO_KEYCHAIN", "1") // never the real keychain
	keys.Sessions = oauth.FileStore{Dir: t.TempDir()}
	enc := base64.RawURLEncoding
	access := enc.EncodeToString([]byte(`{"alg":"EdDSA"}`)) + "." +
		enc.EncodeToString([]byte(fmt.Sprintf(`{"sub":"usr_1","wid":"ws_1","role":"billing","exp":%d}`, time.Now().Unix()+3600))) + "." + strings.Repeat("A", 86)
	var revoked atomic.Int32
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/authorize":
			back, _ := url.Parse(r.URL.Query().Get("redirect_uri"))
			back.RawQuery = url.Values{"code": {"wd_oc_x"}, "state": {r.URL.Query().Get("state")}}.Encode()
			http.Redirect(w, r, back.String(), http.StatusFound)
		case "/oauth/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": 3600, "refresh_token": "wd_or_y", "scope": "mcp"})
		case "/oauth/revoke":
			revoked.Add(1)
		}
	}))
	defer site.Close()
	type seen struct{ auth, mode, path, method string }
	calls := make(chan seen, 8)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls <- seen{r.Header.Get("Authorization"), r.Header.Get("Widar-Mode"), r.URL.Path, r.Method}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"object":"workspace","id":"ws_2"}`)
	}))
	defer api.Close()
	authcmd.Open = func(address string) error {
		go func() {
			if res, err := http.Get(address); err == nil {
				res.Body.Close()
			}
		}()
		return nil
	}

	run := func(args ...string) string {
		t.Helper()
		root, err := NewRoot()
		if err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&errOut)
		root.SetArgs(Args(root, args))
		if err := root.Execute(); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, errOut.String())
		}
		return out.String()
	}

	if got := run("login", "--profile", "t1", "--site-url", site.URL); !strings.Contains(got, `"signed_in": true`) || !strings.Contains(got, `"workspace": "ws_1"`) {
		t.Fatalf("login: %s", got)
	}
	if got := run("auth", "status", "--profile", "t1"); !strings.Contains(got, `"source": "sign-in"`) || !strings.Contains(got, `"role": "billing"`) || !strings.Contains(got, `"mode": "live"`) {
		t.Fatalf("status: %s", got)
	}
	if got := strings.TrimSpace(run("auth", "token", "--profile", "t1")); got != access {
		t.Fatalf("token: %q", got)
	}
	run("workspaces", "create", "--name", "Sandbox", "--profile", "t1", "--base-url", api.URL, "--mode", "test")
	c := <-calls
	if c.auth != "Bearer "+access || c.mode != "test" || c.method != http.MethodPost || c.path != "/v1/workspaces" {
		t.Fatalf("the member's call: %+v", c)
	}
	run("billing", "get", "--profile", "t1", "--base-url", api.URL)
	if c := <-calls; c.auth != "Bearer "+access || c.mode != "" || c.path != "/v1/billing" {
		t.Fatalf("a read, live by default: %+v", c)
	}
	if got := run("logout", "--profile", "t1"); !strings.Contains(got, `"signed_out": true`) || revoked.Load() != 1 {
		t.Fatalf("logout: %s (revoked %d)", got, revoked.Load())
	}
	if got := run("auth", "status", "--profile", "t1"); !strings.Contains(got, `"source": "none"`) {
		t.Fatalf("after logout: %s", got)
	}
}
