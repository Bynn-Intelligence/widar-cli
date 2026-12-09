// Package auth resolves the credential: WIDAR_API_KEY first, then an AI
// agent's token in WIDAR_TOKEN, then the member sign-in of `widar
// login` (renewed when near its end), then the key `widar auth login
// --with-key` stored in the system's keychain. A key is never a flag, so it
// stays out of shell history.
package auth

import (
	"context"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/Bynn-Intelligence/widar-cli/internal/oauth"
)

const service = "widar-cli"

// ErrNotFound means no key is stored for the profile.
var ErrNotFound = errors.New("no key stored in the keychain")

// keychainOff reports whether the keychain is not to be used (CI, tests).
func keychainOff() bool { return os.Getenv("WIDAR_NO_KEYCHAIN") != "" }

// Set stores a key for a profile.
func Set(profile, key string) error {
	if keychainOff() {
		return errors.New("the keychain is off (WIDAR_NO_KEYCHAIN); set WIDAR_API_KEY instead")
	}
	return keyring.Set(service, profile, key)
}

// Get reads a profile's key.
func Get(profile string) (string, error) {
	if keychainOff() {
		return "", ErrNotFound
	}
	k, err := keyring.Get(service, profile)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", ErrNotFound
	}
	return k, err
}

// Delete removes a profile's key.
func Delete(profile string) error {
	if keychainOff() {
		return ErrNotFound
	}
	err := keyring.Delete(service, profile)
	if errors.Is(err, keyring.ErrNotFound) {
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

// Resolve finds the credential: the environment, then the sign-in, then
// the keychain's key. A sign-in near its end is renewed first; one the
// server ended is removed and named in the error.
func Resolve(ctx context.Context, profile string) (string, Source, error) {
	if k := os.Getenv("WIDAR_API_KEY"); k != "" {
		return k, FromEnv, nil
	}
	// an AI agent member's token (wd_agent_), as its setup prompt names it
	if k := os.Getenv("WIDAR_TOKEN"); k != "" {
		return k, FromEnv, nil
	}
	token, _, err := oauth.Token(ctx, Sessions, profile, &http.Client{Timeout: 30 * time.Second})
	if err != nil {
		return "", FromNone, err
	}
	if token != "" {
		return token, FromLogin, nil
	}
	if k, err := Get(profile); err == nil && k != "" {
		return k, FromKeychain, nil
	}
	return "", FromNone, nil
}
