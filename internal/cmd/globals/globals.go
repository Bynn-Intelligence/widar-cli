// Package globals holds what every command shares: the persistent flags and
// the client made from them.
package globals

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	widar "github.com/Bynn-Intelligence/widar-go"

	"github.com/Bynn-Intelligence/widar-cli/internal/auth"
	"github.com/Bynn-Intelligence/widar-cli/internal/buildinfo"
	"github.com/Bynn-Intelligence/widar-cli/internal/keychain"
	"github.com/Bynn-Intelligence/widar-cli/internal/redact"
)

// Globals are the root's persistent flags.
type Globals struct {
	BaseURL    string
	Profile    string
	JSON       bool
	Timeout    time.Duration
	MaxRetries int
	// Mode is a signed-in member's mode, live or test (Widar-Mode); a
	// key's mode is the key's own.
	Mode string

	once   sync.Once
	cred   string
	source auth.Source
	err    error
}

// Need is how a call uses a credential.
type Need int

const (
	// KeyRequired is a call that needs a key or a sign-in.
	KeyRequired Need = iota
	// KeyOptional is a call that works with or without one (credit buy,
	// widar api): a keychain that cannot be reached holds none.
	KeyOptional
	// NoKey is a call that takes no key (a verify page check): the sign-in
	// and the keychain are never opened, and only a key in the
	// environment, which the SDK reads anyway, is sent.
	NoKey
)

// Credential is what a call that needs one is made with (auth.Resolve),
// looked up once a process, so a sign-in is renewed at most once. With
// none found because the keychain cannot be reached, the error says how to
// give one.
func (g *Globals) Credential(ctx context.Context) (string, auth.Source, error) {
	g.once.Do(func() { g.cred, g.source, g.err = auth.Resolve(ctx, g.Profile) })
	return g.cred, g.source, g.err
}

// CredentialFor is what a call with that need is made with.
func (g *Globals) CredentialFor(ctx context.Context, need Need) (string, auth.Source, error) {
	if need == NoKey {
		if k := auth.Environment(); k != "" {
			return k, auth.FromEnv, nil
		}
		return "", auth.FromNone, nil
	}
	cred, from, err := g.Credential(ctx)
	if need == KeyOptional && errors.Is(err, keychain.ErrUnavailable) {
		return "", auth.FromNone, nil
	}
	return cred, from, err
}

// IsKey reports whether a credential is a workspace's key (its mode its
// own), not a member's token.
func IsKey(cred string) bool {
	for _, prefix := range []string{"wd_live_", "wd_test_", "wd_pub_", "wd_plg_"} {
		if strings.HasPrefix(cred, prefix) {
			return true
		}
	}
	return false
}

// ModeHeader is the Widar-Mode a call sends: a test key's test, so a
// call with no key (a verify page check) answers in the key's
// mode too; a member's the --mode flag or WIDAR_MODE, else none (live).
func (g *Globals) ModeHeader(cred string) (string, error) {
	if strings.HasPrefix(cred, "wd_test_") {
		return "test", nil
	}
	if IsKey(cred) {
		return "", nil
	}
	m := g.Mode
	if m == "" {
		m = os.Getenv("WIDAR_MODE")
	}
	switch m {
	case "", "live", "test":
		return m, nil
	}
	return "", fmt.Errorf("--mode is live or test, not %q", m)
}

// Client makes the SDK's client for a call that needs a credential.
func (g *Globals) Client() (*widar.Client, error) { return g.ClientFor(KeyRequired) }

// ClientFor makes the SDK's client: the credential from the environment, the
// sign-in or the keychain as the call's need allows, never from a flag.
func (g *Globals) ClientFor(need Need) (*widar.Client, error) {
	cred, _, err := g.CredentialFor(context.Background(), need)
	if err != nil {
		return nil, err
	}
	headers := map[string]string{"X-Widar-Client": "widar-cli/" + buildinfo.Version}
	mode, err := g.ModeHeader(cred)
	if err != nil {
		return nil, err
	}
	if mode != "" {
		headers["Widar-Mode"] = mode
	}
	opts := []widar.Option{
		widar.WithAPIKey(cred),
		widar.WithMaxRetries(g.MaxRetries),
		widar.WithHeaders(headers),
	}
	if g.Timeout > 0 {
		opts = append(opts, widar.WithTimeout(g.Timeout))
	}
	if base := g.Base(); base != "" {
		opts = append(opts, widar.WithBaseURL(base))
	}
	c, err := widar.NewClient(opts...)
	if err != nil {
		// the SDK quotes a base URL it refuses: its user, password and
		// query are cut, or the address withheld when it does not parse
		err = redact.Error(err)
		if cred == "" && need != NoKey {
			return nil, errors.Join(err, errors.New("sign in with widar login, or set WIDAR_API_KEY"))
		}
		return nil, err
	}
	return c, nil
}

// Base is the API's address: --base-url, else WIDAR_BASE_URL, else the
// SDK's default.
func (g *Globals) Base() string {
	if g.BaseURL != "" {
		return g.BaseURL
	}
	return os.Getenv("WIDAR_BASE_URL")
}
