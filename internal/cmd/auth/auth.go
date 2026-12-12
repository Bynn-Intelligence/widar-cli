// Package auth is `widar auth` and `widar login`: sign in as a member
// through the browser (OAuth), or store a key in the keychain; see which
// credential is used; print the sign-in's access token; sign out.
package auth

import (
	"bufio"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	widar "github.com/Bynn-Intelligence/widar-go"
	"github.com/spf13/cobra"
	"golang.org/x/term"

	keys "github.com/Bynn-Intelligence/widar-cli/internal/auth"
	"github.com/Bynn-Intelligence/widar-cli/internal/cmd/globals"
	"github.com/Bynn-Intelligence/widar-cli/internal/keychain"
	"github.com/Bynn-Intelligence/widar-cli/internal/oauth"
	"github.com/Bynn-Intelligence/widar-cli/internal/output"
)

// Open opens the sign-in address (tests replace it).
var Open = oauth.OpenBrowser

// New makes `widar auth` and its verbs.
func New(g *globals.Globals) *cobra.Command {
	root := &cobra.Command{Use: "auth", Short: "Sign in, check and remove what the CLI calls widar with"}
	root.AddCommand(Login(g, "login"), status(g), token(g), Logout(g, "logout"))
	return root
}

// Login is `widar login` and `widar auth login`.
func Login(g *globals.Globals, use string) *cobra.Command {
	var withKey, noBrowser bool
	var site string
	c := &cobra.Command{
		Use:   use,
		Short: "Sign in as a member through the browser, or store a secret key",
		Long: `Signs you in as a member of a workspace: your browser opens widar's
sign-in, you choose the workspace and say yes, and the CLI then acts with
your role there, members-only commands included. The sign-in is kept in
the system's keychain and renewed by itself; widar logout ends it.

With --with-key it stores a secret key (wd_live_ or wd_test_) instead,
read from the terminal, hidden, or from stdin when piped. A key piped on
stdin is stored without the flag.

WIDAR_API_KEY or WIDAR_TOKEN, when set, is used before either.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if withKey || !term.IsTerminal(int(os.Stdin.Fd())) && !noBrowser && stdinHasData() {
				return storeKey(cmd, g)
			}
			return signIn(cmd, g, oauth.Site(site), noBrowser)
		},
	}
	c.Flags().BoolVar(&withKey, "with-key", false, "store a secret key instead of signing in")
	c.Flags().BoolVar(&noBrowser, "no-browser", false, "print the sign-in address instead of opening the browser")
	c.Flags().StringVar(&site, "site-url", "", "widar's site, which runs the sign-in (default WIDAR_SITE_URL, then https://widar.com)")
	return c
}

func signIn(cmd *cobra.Command, g *globals.Globals, site string, noBrowser bool) error {
	flow := &oauth.Flow{Site: site, Say: cmd.ErrOrStderr(), HTTP: &http.Client{Timeout: 30 * time.Second}}
	if !noBrowser {
		flow.Open = Open
	}
	t, err := flow.Login(cmd.Context())
	if err != nil {
		return err
	}
	s := oauth.NewSession(site, t, time.Now())
	if err := keys.Sessions.Save(g.Profile, s); err != nil {
		_ = oauth.Revoke(cmd.Context(), nil, site, t.RefreshToken)
		if errors.Is(err, keychain.ErrUnavailable) {
			return fmt.Errorf("the sign-in was not stored: %w; set WIDAR_NO_KEYCHAIN=1 and run widar login again to keep it in a file only you may read", err)
		}
		return fmt.Errorf("the sign-in was not stored: %w", err)
	}
	return output.Value(cmd.OutOrStdout(), map[string]any{
		"signed_in":  true,
		"profile":    g.Profile,
		"user":       nullable(s.User),
		"workspace":  nullable(s.Workspace),
		"role":       nullable(s.Role),
		"expires_at": time.Unix(s.ExpiresAt, 0).UTC().Format(time.RFC3339),
	})
}

func storeKey(cmd *cobra.Command, g *globals.Globals) error {
	key, err := readKey(cmd)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(key, "wd_live_") && !strings.HasPrefix(key, "wd_test_") {
		return errors.New("a secret key starts wd_live_ or wd_test_")
	}
	client, err := widar.NewClient(widar.WithAPIKey(key), widar.WithBaseURL(g.Base()))
	if err != nil {
		return err
	}
	res, err := client.Workspace.Get(cmd.Context(), nil)
	if err != nil {
		output.Error(cmd.OutOrStdout(), cmd.ErrOrStderr(), err)
		return errors.New("the key was not stored")
	}
	if err := keys.Set(g.Profile, key); err != nil {
		return err
	}
	ws, _ := res.Map()
	return output.Value(cmd.OutOrStdout(), map[string]any{"stored": true, "profile": g.Profile, "mode": mode(key), "workspace": ws["id"]})
}

func status(g *globals.Globals) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show what the CLI calls widar with, and where it came from",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cred, from, err := g.CredentialFor(cmd.Context(), globals.KeyOptional)
			if err != nil {
				return err
			}
			out := map[string]any{"profile": g.Profile, "source": string(from), "mode": nil, "key": nil}
			switch {
			case from == keys.FromLogin:
				if s, err := keys.Sessions.Load(g.Profile); err == nil {
					m, _ := g.ModeHeader(cred)
					if m == "" {
						m = "live"
					}
					out["mode"] = m
					out["user"], out["workspace"], out["role"] = nullable(s.User), nullable(s.Workspace), nullable(s.Role)
					out["expires_at"] = time.Unix(s.ExpiresAt, 0).UTC().Format(time.RFC3339)
					out["site"] = s.Site
				}
			case cred != "":
				if globals.IsKey(cred) {
					out["mode"] = mode(cred)
				}
				out["key"] = cred[:min(len(cred), 12)] + "..."
			}
			return output.Value(cmd.OutOrStdout(), out)
		},
	}
}

func token(g *globals.Globals) *cobra.Command {
	return &cobra.Command{
		Use:   "token",
		Short: "Print the sign-in's access token, renewed when near its end",
		Long: `Prints the access token of widar login's sign-in, good for an hour and
renewed first when it is near its end, for another tool to call widar as
you (WIDAR_TOKEN=$(widar auth token)). A stored key is never printed.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			t, _, err := oauth.Token(cmd.Context(), keys.Sessions, g.Profile, &http.Client{Timeout: 30 * time.Second})
			if err != nil {
				return err
			}
			if t == "" {
				return errors.New("not signed in: run widar login")
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), t)
			return err
		},
	}
}

// Logout is `widar logout` and `widar auth logout`.
func Logout(g *globals.Globals, use string) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: "Sign out: end the sign-in and remove the stored key",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := map[string]any{"profile": g.Profile, "signed_out": false, "removed": false}
			// a keychain that cannot be reached holds nothing to remove
			if s, err := keys.Sessions.Load(g.Profile); err == nil {
				// the server forgets the connection first; the copy here goes either way
				if err := oauth.Revoke(cmd.Context(), &http.Client{Timeout: 15 * time.Second}, s.Site, s.RefreshToken); err != nil {
					fmt.Fprintf(cmd.ErrOrStderr(), "The sign-in server was not told (%v); it ends by itself within 30 days unused, or disconnect it in the console under Account.\n", err)
				}
				if err := keys.Sessions.Delete(g.Profile); err != nil && !errors.Is(err, oauth.ErrNone) {
					return err
				}
				out["signed_out"] = true
			} else if !errors.Is(err, oauth.ErrNone) && !errors.Is(err, keychain.ErrUnavailable) {
				return err
			}
			err := keys.Delete(g.Profile)
			if err != nil && !errors.Is(err, keys.ErrNotFound) && !errors.Is(err, keychain.ErrUnavailable) {
				return err
			}
			out["removed"] = err == nil
			return output.Value(cmd.OutOrStdout(), out)
		},
	}
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func mode(key string) string {
	if strings.HasPrefix(key, "wd_test_") {
		return "test"
	}
	return "live"
}

// stdinHasData reports whether stdin is a pipe or a file (a key piped in),
// not an empty terminal-less stdin such as /dev/null.
func stdinHasData() bool {
	st, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeNamedPipe != 0 || st.Mode().IsRegular() && st.Size() > 0
}

func readKey(cmd *cobra.Command) (string, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(cmd.ErrOrStderr(), "Secret key: ")
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(cmd.ErrOrStderr())
		return strings.TrimSpace(string(b)), err
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("pipe the key on stdin, or run widar auth login --with-key in a terminal")
	}
	return strings.TrimSpace(line), nil
}
