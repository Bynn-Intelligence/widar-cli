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

// Credential is what the calls are made with (auth.Resolve), looked up
// once a process, so a sign-in is renewed at most once.
func (g *Globals) Credential(ctx context.Context) (string, auth.Source, error) {
	g.once.Do(func() { g.cred, g.source, g.err = auth.Resolve(ctx, g.Profile) })
	return g.cred, g.source, g.err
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

// Client makes the SDK's client: the credential from the environment, the
// sign-in or the keychain, never from a flag.
func (g *Globals) Client() (*widar.Client, error) {
	cred, _, err := g.Credential(context.Background())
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
		if cred == "" {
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
