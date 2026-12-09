package dynamic_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/Bynn-Intelligence/widar-cli/internal/cmd"
	"github.com/Bynn-Intelligence/widar-cli/internal/cmd/dynamic"
	"github.com/Bynn-Intelligence/widar-cli/internal/spec"
)

func run(t *testing.T, base string, args ...string) (string, error) {
	t.Helper()
	t.Setenv("WIDAR_API_KEY", "wd_test_"+strings.Repeat("0123456789abcdef", 4))
	t.Setenv("WIDAR_BASE_URL", base)
	t.Setenv("WIDAR_NO_KEYCHAIN", "1")
	t.Setenv("WIDAR_NO_SYNC", "1")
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

// docsOf is the docs page of each command the console's registry names:
// its own entry's, else the call the docs write out under its words.
func docsOf(t *testing.T) map[string]string {
	t.Helper()
	console, err := spec.Console()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, c := range console {
		if c.Origin != "docs" {
			out[c.CLI.Command] = c.DocsURL()
		}
	}
	for _, c := range console {
		if _, had := out[c.CLI.Command]; !had && c.Origin == "docs" {
			out[c.CLI.Command] = c.DocsURL()
		}
	}
	return out
}

// Every registry entry is a command, under its words, linking its docs:
// the page the docs document the command on, or the registry's own
// anchor for a command the docs do not name.
func TestEveryEntryIsACommand(t *testing.T) {
	entries, err := spec.Registry()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("WIDAR_NO_SYNC", "1")
	root, err := cmd.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	docs := docsOf(t)
	for _, e := range entries {
		if e.CLI.Command == "" {
			continue // a route another command calls; no command of its own
		}
		c, rest, err := root.Find(e.Words())
		if err != nil || len(rest) != 0 || c.RunE == nil {
			t.Errorf("%s: %q is not a command", e.ID, e.CLI.Command)
			continue
		}
		want := e.DocsURL()
		if u, named := docs[e.CLI.Command]; named {
			want = u
		}
		if !strings.Contains(c.Long, want) {
			t.Errorf("%s: its help does not link %s", e.ID, want)
		}
	}
}

// Every command the console's registry names is a command, under its
// words, linking the docs that document it; a call the docs write out
// under another command's words is that command's variant, its docs
// linked too. Only a hand-written command (auth status) is left as it is.
func TestEveryConsoleEntryIsACommand(t *testing.T) {
	console, err := spec.Console()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("WIDAR_NO_SYNC", "1")
	root, err := cmd.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range console {
		c, rest, err := root.Find(e.Words())
		if err != nil || len(rest) != 0 || c.RunE == nil {
			t.Errorf("%s: %q is not a command", e.ID, e.CLI.Command)
			continue
		}
		if c.Annotations["widar-entry"] == "" {
			continue // a hand-written command
		}
		if !strings.Contains(c.Long, e.DocsURL()) {
			t.Errorf("%s: %q does not link %s", e.ID, e.CLI.Command, e.DocsURL())
		}
	}
}

// Every group of commands has its own help line, from the registry.
func TestEveryGroupHasItsHelp(t *testing.T) {
	groups, err := spec.Groups()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("WIDAR_NO_SYNC", "1")
	root, err := cmd.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	for words, help := range groups {
		c, rest, err := root.Find(strings.Fields(words))
		if err != nil || len(rest) != 0 || !c.HasSubCommands() {
			t.Errorf("%q is not a group", words)
			continue
		}
		if c.Short != help && c.RunE == nil {
			t.Errorf("%q: its help reads %q", words, c.Short)
		}
	}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, s := range c.Commands() {
			if s.HasSubCommands() && s.Name() != "completion" && (s.Short == "" || strings.HasSuffix(s.Short, " commands")) {
				t.Errorf("%q has no help of its own: %q", s.CommandPath(), s.Short)
			}
			walk(s)
		}
	}
	walk(root)
}

// A command sends its arguments in the path and its flags as the call's
// parameters, and prints the API's JSON exactly.
func TestACommandPrintsTheAPIsAnswer(t *testing.T) {
	var got *http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","items":[{"id":"sys_1","score":0.8312475}],"next_cursor":null}`))
	}))
	defer srv.Close()
	out, err := run(t, srv.URL, "systems", "list", "--state", "live", "--limit", "5", "--kind", "generator")
	if err != nil {
		t.Fatal(err)
	}
	if got.URL.Path != "/v1/systems" || got.URL.Query().Get("state") != "live" || got.URL.Query().Get("limit") != "5" || got.URL.Query().Get("kind") != "generator" {
		t.Fatalf("sent %s", got.URL)
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(out), &v); err != nil || !strings.Contains(out, "0.8312475") {
		t.Fatalf("printed %q", out)
	}
}

// A refusal prints the API's error and fails the command.
func TestARefusalPrintsTheAPIsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("x-request-id", "req_abc")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"No such system.","doc_url":"https://widar.com/docs/errors#not_found"}}`))
	}))
	defer srv.Close()
	out, err := run(t, srv.URL, "systems", "get", "sys_missing")
	if err == nil {
		t.Fatal("a refusal must fail the command")
	}
	var v struct {
		Error struct {
			Status    int    `json:"status"`
			Code      string `json:"code"`
			RequestID string `json:"request_id"`
		} `json:"error"`
	}
	if json.Unmarshal([]byte(out), &v) != nil || v.Error.Status != 404 || v.Error.Code != "not_found" || v.Error.RequestID != "req_abc" {
		t.Fatalf("printed %q", out)
	}
}

// A write's JSON flags and lists become the body; the key never is a flag.
func TestAWriteSendsItsFlagsAsTheBody(t *testing.T) {
	var body map[string]any
	var key string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key = r.Header.Get("Idempotency-Key")
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"we_1"}`))
	}))
	defer srv.Close()
	_, err := run(t, srv.URL, "webhooks", "create", "--url", "https://example.com/k", "--events", "certificate.issued,marking.failed", "--idempotency-key", "hook-1")
	if err != nil {
		t.Fatal(err)
	}
	events, _ := body["events"].([]any)
	if body["url"] != "https://example.com/k" || len(events) != 2 || key != "hook-1" {
		t.Fatalf("body %v key %q", body, key)
	}
}

// A yes-or-no flag takes its value as the docs write it, after a space,
// as well as alone and after "=".
func TestAYesOrNoFlagTakesTrueOrFalseAfterASpace(t *testing.T) {
	var got []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		got = append(got, body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"sys_1"}`))
	}))
	defer srv.Close()
	for _, args := range [][]string{
		{"systems", "update", "sys_1", "--california-covered-provider", "false"},
		{"systems", "update", "sys_1", "--california-covered-provider", "true", "--version", "2.1"},
		{"systems", "update", "sys_1", "--california-covered-provider=false"},
		{"systems", "update", "sys_1", "--california-covered-provider"},
	} {
		if _, err := run(t, srv.URL, args...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	want := []any{false, true, false, true}
	for i, w := range want {
		if got[i]["california_covered_provider"] != w {
			t.Fatalf("call %d sent %v, want california_covered_provider %v", i, got[i], w)
		}
	}
	if got[1]["version"] != "2.1" {
		t.Fatalf("sent %v", got[1])
	}
}

// A call that answers a file asks for it and saves it where --output says.
func TestTheReceiptIsSavedWhereOutputSays(t *testing.T) {
	pdf := []byte("%PDF-1.7 a receipt")
	var accept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accept = r.Header.Get("Accept")
		if accept != "application/pdf" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"receipt"}`))
			return
		}
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", `attachment; filename="Receipt 1.pdf"`)
		_, _ = w.Write(pdf)
	}))
	defer srv.Close()
	dir := t.TempDir()
	target := filepath.Join(dir, "receipt.pdf")
	if _, err := run(t, srv.URL, "receipts", "download", "rcp_1", "--output", target); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(saved, pdf) || accept != "application/pdf" {
		t.Fatalf("saved %q (%v), accept %q", saved, err, accept)
	}
}

// The name a server sends is a name, never a path.
func TestADownloadIsSavedUnderTheNamesLastPartOnly(t *testing.T) {
	for sent, want := range map[string]string{
		"../../x":              "x",
		"/etc/x":               "x",
		"..\\..\\x.pdf":        "x.pdf",
		"Receipt 1.pdf":        "Receipt 1.pdf",
		"":                     "fallback",
		"..":                   "fallback",
		".":                    "fallback",
		".bashrc":              "fallback",
		"a/..":                 "fallback",
		"x\nfilename=evil.exe": "fallback",
	} {
		if got := dynamic.SafeName(sent, "fallback"); got != want {
			t.Errorf("%q: saved as %q, want %q", sent, got, want)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", `attachment; filename="../../escaped.pdf"`)
		_, _ = w.Write([]byte("%PDF"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	here, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(here) }()
	if _, err := run(t, srv.URL, "receipts", "download", "rcp_1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "escaped.pdf")); err != nil {
		t.Fatalf("not saved here: %v", err)
	}
	if _, err := run(t, srv.URL, "receipts", "download", "rcp_1"); err == nil {
		t.Fatal("a file already here must not be replaced")
	}
}
