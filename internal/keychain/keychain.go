// Package keychain is the system's keychain (the macOS Keychain, the
// Windows Credential Manager, the Secret Service on Linux), where the CLI
// keeps widar login's sign-in and a key stored with widar auth login
// --with-key. A machine with no keychain (a server, a container, CI)
// answers ErrUnavailable.
package keychain

import (
	"errors"
	"fmt"
	"os"

	"github.com/zalando/go-keyring"
)

const service = "widar-cli"

var (
	// ErrNotFound means nothing is stored under the name.
	ErrNotFound = errors.New("nothing stored in the keychain")
	// ErrUnavailable means the keychain could not be reached: no secret
	// service on this machine, or one that refused.
	ErrUnavailable = errors.New("the system keychain is not available")
)

// Keyring is what the CLI uses of a keychain.
type Keyring interface {
	Get(service, user string) (string, error)
	Set(service, user, secret string) error
	Delete(service, user string) error
}

// System is the keychain the CLI reads and writes: the system's (tests
// replace it).
var System Keyring = system{}

type system struct{}

func (system) Get(s, u string) (string, error) { return keyring.Get(s, u) }
func (system) Set(s, u, secret string) error   { return keyring.Set(s, u, secret) }
func (system) Delete(s, u string) error        { return keyring.Delete(s, u) }

// Off reports whether the keychain is not to be used (WIDAR_NO_KEYCHAIN),
// read at each use.
func Off() bool { return os.Getenv("WIDAR_NO_KEYCHAIN") != "" }

// Get reads what is stored under name.
func Get(name string) (string, error) {
	v, err := System.Get(service, name)
	if err != nil {
		return "", wrap(err)
	}
	return v, nil
}

// Set stores secret under name.
func Set(name, secret string) error { return wrap(System.Set(service, name, secret)) }

// Delete removes what is stored under name.
func Delete(name string) error { return wrap(System.Delete(service, name)) }

// wrap names the keychain's answer: nothing stored, or a keychain that
// could not be reached, with the system's own words.
func wrap(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, keyring.ErrNotFound), errors.Is(err, ErrNotFound):
		return ErrNotFound
	case errors.Is(err, keyring.ErrSetDataTooBig), errors.Is(err, ErrUnavailable):
		return err
	}
	return fmt.Errorf("%w (%v)", ErrUnavailable, err)
}
