// Package auth resolves the credential: WIDAR_API_KEY first, then an AI
// agent's token in WIDAR_TOKEN, then the member sign-in of `widar
// login` (renewed when near its end), then the key `widar auth login
// --with-key` stored in the system's keychain. A key is never a flag, so it
// stays out of shell history.
package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/Bynn-Intelligence/widar-cli/internal/keychain"
	"github.com/Bynn-Intelligence/widar-cli/internal/oauth"
)

// ErrNotFound means no key is stored for the profile.
var ErrNotFound = errors.New("no key stored in the keychain")

// Set stores a key for a profile.
func Set(profile, key string) error {
	if keychain.Off() {
		return errors.New("the keychain is off (WIDAR_NO_KEYCHAIN); set WIDAR_API_KEY instead")
	}
	err := keychain.Set(profile, key)
	if errors.Is(err, keychain.ErrUnavailable) {
		return fmt.Errorf("the key was not stored: %w; set WIDAR_API_KEY instead", err)
	}
	return err
}

// Get reads a profile's key: ErrNotFound when none is stored, an error
// wrapping keychain.ErrUnavailable when the keychain cannot be reached.
func Get(profile string) (string, error) {
	if keychain.Off() {
		return "", ErrNotFound
	}
	k, err := keychain.Get(profile)
	if errors.Is(err, keychain.ErrNotFound) {
		return "", ErrNotFound
	}
	return k, err
}

// Delete removes a profile's key.
func Delete(profile string) error {
	if keychain.Off() {
		return ErrNotFound
	}
	err := keychain.Delete(profile)
	if errors.Is(err, keychain.ErrNotFound) {
		return ErrNotFound
	}
	return err
}

// Source says where a credential came from.
type Source string

// Where a credential may come from.
const (
	FromEnv      Source = "environment"
	FromLogin    Source = "sign-in"
	FromKeychain Source = "keychain"
	FromNone     Source = "none"
)

// Sessions is where `widar login` keeps the sign-in (tests replace it).
var Sessions oauth.Store = oauth.DefaultStore()

// Environment is the credential the environment gives: WIDAR_API_KEY, else
// an AI agent member's token in WIDAR_TOKEN (wd_agent_), as its setup
// prompt names it; "" with neither.
func Environment() string {
	if k := os.Getenv("WIDAR_API_KEY"); k != "" {
		return k
	}
	return os.Getenv("WIDAR_TOKEN")
}

// Resolve finds the credential: the environment, then the sign-in, then
// the keychain's key. A sign-in near its end is renewed first; one the
// server ended is removed and named in the error.
//
// A keychain that cannot be reached (no secret service, as on most servers
// and containers) holds nothing. When nothing is found elsewhere either,
// the error wraps keychain.ErrUnavailable and says how to give a
// credential: a command that needs one shows it, one that works without
// one ignores it.
func Resolve(ctx context.Context, profile string) (string, Source, error) {
	if k := Environment(); k != "" {
		return k, FromEnv, nil
	}
	var unreachable error
	token, _, err := oauth.Token(ctx, Sessions, profile, &http.Client{Timeout: 30 * time.Second})
	switch {
	case errors.Is(err, keychain.ErrUnavailable):
		unreachable = err
	case err != nil:
		return "", FromNone, err
	case token != "":
		return token, FromLogin, nil
	}
	k, err := Get(profile)
	switch {
	case err == nil && k != "":
		return k, FromKeychain, nil
	case errors.Is(err, keychain.ErrUnavailable):
		unreachable = err
	}
	if unreachable != nil {
		return "", FromNone, fmt.Errorf("this command needs a key and none was found: %w. Set WIDAR_API_KEY, or WIDAR_TOKEN for an AI agent; or set WIDAR_NO_KEYCHAIN=1 and run widar login to keep the sign-in in a file only you may read", unreachable)
	}
	return "", FromNone, nil
}
