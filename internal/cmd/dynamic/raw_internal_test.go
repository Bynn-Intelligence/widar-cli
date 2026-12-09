package dynamic

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/Bynn-Intelligence/widar-cli/internal/cmd/globals"
	"github.com/Bynn-Intelligence/widar-cli/internal/redact"
)

// A path of the API is joined after the base address and never names
// another host: one that does not start with exactly one "/", or holds a
// "\", is refused before any key is attached.
func TestAPathOfTheAPINeverNamesAnotherHost(t *testing.T) {
	for _, path := range []string{
		"@evil.example/x",
		"//evil.example/x",
		"evil.example/x",
		`/\evil.example/x`,
		`\\evil.example/x`,
		"https://evil.example/x",
		"",
	} {
		if _, u, err := apiURL("https://api.widar.com", path); err == nil {
			t.Errorf("%q was taken: %s", path, u)
		}
	}
	for path, want := range map[string]string{
		"/v1/systems":             "https://api.widar.com/v1/systems",
		"/v1/systems?limit=5":     "https://api.widar.com/v1/systems?limit=5",
		"/v1/members/a@b.example": "https://api.widar.com/v1/members/a@b.example",
		"/v1/systems/sys%201":     "https://api.widar.com/v1/systems/sys%201",
	} {
		_, u, err := apiURL("https://api.widar.com", path)
		if err != nil || u.String() != want {
			t.Errorf("%q: %v %v, want %s", path, u, err, want)
		}
	}
	if _, u, err := apiURL("https://api.example.com/prefix", "/v1/systems"); err != nil || u.String() != "https://api.example.com/prefix/v1/systems" {
		t.Errorf("the base's own path is kept: %v %v", u, err)
	}
}

// A call sent by its path that cannot reach the API names the address cut
// to its scheme, host and path: its query, where a parameter may carry a
// token, never reaches the error.
func TestRawKeepsTheQueryOutOfATransportError(t *testing.T) {
	t.Setenv("WIDAR_API_KEY", "wd_test_"+strings.Repeat("0123456789abcdef", 4))
	t.Setenv("WIDAR_NO_KEYCHAIN", "1")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	g := &globals.Globals{BaseURL: "http://" + addr}
	_, err = Raw(context.Background(), g, "GET", "/v1/systems?X-Signature=SIG-SECRET", map[string]any{"token": "Q-SECRET"})
	if err == nil {
		t.Fatal("no error with no API")
	}
	if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "?") {
		t.Errorf("the error keeps the query: %s", err)
	}
	if !strings.Contains(err.Error(), `"http://`+addr+`/v1/systems"`) {
		t.Errorf("the error does not name the address: %s", err)
	}
}

// A base address that does not parse is withheld in apiURL's own error,
// with its user, password and query.
func TestAPIURLWithholdsABaseAddressThatDoesNotParse(t *testing.T) {
	_, _, err := apiURL("https://agent-user:pw-SECRET@[::1/x?token=Q-SECRET", "/v1/systems")
	if err == nil {
		t.Fatal("a base address that does not parse was taken")
	}
	if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "agent-user") {
		t.Errorf("the error keeps a secret of the base address: %s", err)
	}
	if !strings.Contains(err.Error(), `"https://`+redact.Withheld+`"`) {
		t.Errorf("the error does not say the address was withheld: %s", err)
	}
}
