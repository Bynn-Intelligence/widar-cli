// Package cmd is the command tree: hand-written commands for what the API
// cannot describe (auth, api, sync, version) and one command per registry
// entry and per command the docs show, made at start
// (internal/cmd/dynamic).
package cmd

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Bynn-Intelligence/widar-cli/internal/buildinfo"
	apicmd "github.com/Bynn-Intelligence/widar-cli/internal/cmd/api"
	authcmd "github.com/Bynn-Intelligence/widar-cli/internal/cmd/auth"
	"github.com/Bynn-Intelligence/widar-cli/internal/cmd/dynamic"
	"github.com/Bynn-Intelligence/widar-cli/internal/cmd/globals"
	synccmd "github.com/Bynn-Intelligence/widar-cli/internal/cmd/sync"
	"github.com/Bynn-Intelligence/widar-cli/internal/spec"
)

// ErrShown means the command already wrote its error.
var ErrShown = dynamic.ErrShown

// NewRoot builds the whole tree.
func NewRoot() (*cobra.Command, error) {
	g := &globals.Globals{}
	root := &cobra.Command{
		Use:   "widar",
		Short: "widar from your terminal: mark, sign, verify and every action of the console",
		Long: `widar from your terminal, a script or a pipeline: mark and sign files,
verify them, request certificates, and every other action and read of the
console, each a command, widar <resource> <verb>, answering the API's own
JSON.

widar login signs you in as a member through the browser: the CLI then
acts with your role in the workspace you chose. A key works too: it is read
from WIDAR_API_KEY, else WIDAR_TOKEN (an AI agent's token), else the
keychain after widar auth login --with-key; it is never a flag. A test
key (wd_test_) marks, signs and timestamps in test mode, trusted by no
validator, and is never billed.

Docs: https://widar.com/docs/cli`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       fmt.Sprintf("%s (%s, %s)", buildinfo.Version, buildinfo.Commit, buildinfo.Date),
	}
	root.PersistentFlags().StringVar(&g.BaseURL, "base-url", "", "the API's address (default WIDAR_BASE_URL, then https://api.widar.com)")
	root.PersistentFlags().StringVar(&g.Profile, "profile", "default", "the keychain profile whose key to use")
	root.PersistentFlags().BoolVar(&g.JSON, "json", false, "write JSON (it always is; kept for scripts that pass it)")
	root.PersistentFlags().DurationVar(&g.Timeout, "timeout", 60*time.Second, "the time each attempt may take")
	root.PersistentFlags().IntVar(&g.MaxRetries, "max-retries", 2, "attempts after the first on 429, 5xx and network failures")
	root.PersistentFlags().StringVar(&g.Mode, "mode", "", "signed in as a member: live or test (default WIDAR_MODE, then live); a key's mode is its own")

	root.AddCommand(authcmd.New(g), authcmd.Login(g, "login"), authcmd.Logout(g, "logout"), apicmd.New(g), synccmd.New(g))
	entries, err := spec.Registry()
	if err != nil {
		return nil, err
	}
	groups, err := spec.Groups()
	if err != nil {
		return nil, err
	}
	console, err := spec.Console()
	if err != nil {
		return nil, err
	}
	ops, err := spec.Operations()
	if err != nil {
		return nil, err
	}
	dynamic.Build(root, entries, console, groups, ops, g)
	return root, nil
}

// Execute runs the CLI and gives the exit code.
func Execute() int {
	root, err := NewRoot()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		return 1
	}
	args := Args(root, os.Args[1:])
	if err := UnknownCommand(root, args); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		return 1
	}
	root.SetArgs(args)
	if err := root.Execute(); err != nil {
		if !errors.Is(err, ErrShown) {
			fmt.Fprintln(os.Stderr, "Error:", err)
		}
		return 1
	}
	return 0
}

// UnknownCommand is the error for words under a group of commands that
// name none of its commands (widar timestamps creat): cobra would print
// the group's help and exit 0, so a script would take a typo for success.
// A group given alone, or with --help, still prints its help.
func UnknownCommand(root *cobra.Command, args []string) error {
	c, rest, err := root.Find(args)
	if err != nil || c == root || c.Runnable() || !c.HasSubCommands() {
		return nil
	}
	if err := c.ParseFlags(rest); err != nil {
		return nil
	}
	if words := c.Flags().Args(); len(words) > 0 {
		return fmt.Errorf("unknown command %q for %q; widar %s --help lists its commands", words[0], c.CommandPath(), strings.TrimPrefix(c.CommandPath(), "widar "))
	}
	return nil
}

// Args are the command line as cobra reads it, with a yes-or-no flag's
// value written after a space joined to it: the docs write
// "--monitored <true|false>", so "--monitored false" sets it false instead
// of leaving "false" as an argument. "--monitored" alone, "--monitored=false"
// and every other flag are as given.
func Args(root *cobra.Command, args []string) []string {
	c, _, err := root.Find(args)
	if err != nil || c == nil {
		return args
	}
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return append(out, args[i:]...)
		}
		if strings.HasPrefix(a, "--") && !strings.Contains(a, "=") && i+1 < len(args) {
			next := args[i+1]
			if f := c.Flags().Lookup(a[2:]); f != nil && f.Value.Type() == "bool" && (next == "true" || next == "false") {
				out = append(out, a+"="+next)
				i++
				continue
			}
		}
		out = append(out, a)
	}
	return out
}
