package oauth

import (
	"context"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A sign-in server that cannot be reached is named by its scheme, host
// and path: never the user or password of the site's address.
func TestAnUnreachableSignInServerKeepsTheAddressSecretsOut(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	site := "http://agent-user:pw-SECRET@" + addr
	h := &http.Client{Timeout: 5 * time.Second}
	_, refreshErr := Refresh(context.Background(), h, site, "rt-SECRET")
	revokeErr := Revoke(context.Background(), h, site, "rt-SECRET")
	for path, err := range map[string]error{"/oauth/token": refreshErr, "/oauth/revoke": revokeErr} {
		if err == nil {
			t.Fatalf("%s: no error with no server", path)
		}
		if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "agent-user") {
			t.Errorf("%s: the error keeps a secret of the address: %s", path, err)
		}
		if !strings.Contains(err.Error(), `"http://`+addr+path+`"`) {
			t.Errorf("%s: the error does not name the address: %s", path, err)
		}
	}
}
