package dynamic_test

import (
	"net"
	"strings"
	"testing"
)

// closedAddress is an address on this machine where nothing listens.
func closedAddress(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// A call the CLI sends itself (widar api, credit buy, sync) that cannot
// reach the API says so, with the address cut to its scheme, host and
// path: never its user, its query or its fragment.
func TestACallThatCannotReachTheAPIKeepsTheAddressSecretsOut(t *testing.T) {
	addr := closedAddress(t)
	base := "http://agent-user:pw-SECRET@" + addr
	for _, c := range []struct {
		args []string
		path string
	}{
		{[]string{"api", "GET", "/v1/systems?X-Signature=SIG-SECRET#frag-SECRET", "--data", `{"token":"Q-SECRET"}`}, "/v1/systems"},
		{[]string{"credit", "buy", "--amount", "20.00"}, "/v1/credit"},
		{[]string{"sync"}, "/openapi.json"},
	} {
		out, err := run(t, base, c.args...)
		if err == nil {
			t.Errorf("%v: no error with no API", c.args)
			continue
		}
		text := out + err.Error()
		if strings.Contains(text, "SECRET") || strings.Contains(text, "agent-user") {
			t.Errorf("%v: the error keeps a secret of the address: %s", c.args, text)
		}
		if !strings.Contains(text, `"http://`+addr+c.path+`"`) {
			t.Errorf("%v: the error does not name the address it could not reach: %s", c.args, text)
		}
	}
}

// A base URL the client refuses is quoted in the error of a call that was
// never answered: it does not parse, so it is withheld but for its scheme,
// and its user, password and query never reach the error.
func TestACallWithABaseURLThatDoesNotParseWithholdsIt(t *testing.T) {
	base := "https://agent-user:pw-SECRET@[::1/v1?token=Q-SECRET#frag-SECRET"
	for _, args := range [][]string{{"api", "GET", "/v1/systems"}, {"sync"}} {
		out, err := run(t, base, args...)
		if err == nil {
			t.Errorf("%v: no error with a base URL that does not parse", args)
			continue
		}
		text := out + err.Error()
		if strings.Contains(text, "SECRET") || strings.Contains(text, "agent-user") {
			t.Errorf("%v: the error keeps a secret of the base URL: %s", args, text)
		}
		if !strings.Contains(text, `"https://[address withheld]"`) {
			t.Errorf("%v: the error does not say the address was withheld: %s", args, text)
		}
	}
}
