package dynamic_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Bynn-Intelligence/widar-cli/internal/cmd"
)

// widar api sends the key to the API's own address only: a path that would
// name another host after the base address is refused, and nothing is sent
// anywhere.
func TestWidarAPINeverSendsTheKeyToAnotherHost(t *testing.T) {
	var api, other atomic.Int32
	var auth atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.Add(1)
		auth.Store(r.Header.Get("Authorization"))
		jsonAnswer(w, 200, `{"object":"list","data":[]}`)
	}))
	defer srv.Close()
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		other.Add(1)
		jsonAnswer(w, 200, `{}`)
	}))
	defer elsewhere.Close()
	key := "wd_test_" + strings.Repeat("0123456789abcdef", 4)
	t.Setenv("WIDAR_API_KEY", key)
	t.Setenv("WIDAR_BASE_URL", srv.URL)
	t.Setenv("WIDAR_NO_KEYCHAIN", "1")
	t.Setenv("WIDAR_NO_SYNC", "1")
	run := func(path string) error {
		root, err := cmd.NewRoot()
		if err != nil {
			t.Fatal(err)
		}
		root.SetOut(io.Discard)
		root.SetErr(io.Discard)
		root.SetArgs(cmd.Args(root, []string{"api", "GET", path}))
		return root.Execute()
	}
	host := strings.TrimPrefix(elsewhere.URL, "http://")
	for _, path := range []string{"@" + host + "/steal", "//" + host + "/steal", host + "/steal", `/\` + host + "/steal"} {
		if err := run(path); err == nil {
			t.Errorf("%q was sent", path)
		}
	}
	if api.Load() != 0 || other.Load() != 0 {
		t.Fatalf("a refused path reached a server: the API %d times, another host %d times", api.Load(), other.Load())
	}
	if err := run("/v1/systems"); err != nil {
		t.Fatal(err)
	}
	if api.Load() != 1 || auth.Load() != "Bearer "+key {
		t.Fatalf("the API's own path was not sent with the key: %d %v", api.Load(), auth.Load())
	}
}
