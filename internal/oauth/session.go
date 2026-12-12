package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/Bynn-Intelligence/widar-cli/internal/keychain"
)

// Session is a stored sign-in: the connection's tokens and what the access
// token says (for `widar auth status`; the API judges every call itself).
type Session struct {
	Site         string `json:"site"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresAt    int64  `json:"expires_at"`
	Scope        string `json:"scope"`
	User         string `json:"user,omitempty"`
	Workspace    string `json:"workspace,omitempty"`
	Role         string `json:"role,omitempty"`
}

// renewBefore: an access token this close to its end is renewed first, so
// it never ends while a call is on its way.
const renewBefore = 60 * time.Second

// Fresh reports whether the access token outlives the next minute.
func (s *Session) Fresh(now time.Time) bool {
	return s.AccessToken != "" && time.Unix(s.ExpiresAt, 0).After(now.Add(renewBefore))
}

// NewSession is the session a token answer makes.
func NewSession(site string, t *Tokens, now time.Time) *Session {
	s := &Session{Site: site}
	s.apply(t, now)
	return s
}

func (s *Session) apply(t *Tokens, now time.Time) {
	s.AccessToken, s.RefreshToken, s.Scope = t.AccessToken, t.RefreshToken, t.Scope
	life := t.ExpiresIn
	if life <= 0 {
		life = 3600
	}
	s.ExpiresAt = now.Add(time.Duration(life) * time.Second).Unix()
	var c struct {
		Sub  string `json:"sub"`
		Wid  string `json:"wid"`
		Role string `json:"role"`
		Exp  int64  `json:"exp"`
	}
	if claims(t.AccessToken, &c) == nil {
		s.User, s.Workspace, s.Role = c.Sub, c.Wid, c.Role
		if c.Exp > 0 && c.Exp < s.ExpiresAt {
			s.ExpiresAt = c.Exp
		}
	}
}

// claims reads a JWT's claims, unverified: for showing, never for trust.
func claims(token string, into any) error {
	parts := splitDots(token)
	if len(parts) != 3 {
		return errors.New("not a JWT")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, into)
}

func splitDots(s string) []string {
	out := []string{}
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// ErrNone means no sign-in is stored for the profile.
var ErrNone = errors.New("not signed in")

// Store keeps a profile's sign-in.
type Store interface {
	Load(profile string) (*Session, error)
	Save(profile string, s *Session) error
	Delete(profile string) error
	Where() string
}

// DefaultStore is the system's keychain, or with WIDAR_NO_KEYCHAIN set a
// file only this user may read (mode 0600) in the user's configuration
// folder. WIDAR_NO_KEYCHAIN is read at each use.
func DefaultStore() Store { return defaultStore{} }

type defaultStore struct{}

func (defaultStore) store() Store {
	if keychain.Off() {
		return FileStore{Dir: configDir()}
	}
	return keychainStore{}
}

func (d defaultStore) Load(profile string) (*Session, error) { return d.store().Load(profile) }
func (d defaultStore) Save(profile string, s *Session) error { return d.store().Save(profile, s) }
func (d defaultStore) Delete(profile string) error           { return d.store().Delete(profile) }
func (d defaultStore) Where() string                         { return d.store().Where() }

// keychainStore keeps the sign-in in the system's keychain. One that
// cannot be reached answers an error wrapping keychain.ErrUnavailable.
type keychainStore struct{}

func (keychainStore) account(profile string) string { return profile + "/login" }

func (k keychainStore) Load(profile string) (*Session, error) {
	raw, err := keychain.Get(k.account(profile))
	if errors.Is(err, keychain.ErrNotFound) {
		return nil, ErrNone
	}
	if err != nil {
		return nil, err
	}
	var s Session
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return nil, ErrNone
	}
	return &s, nil
}

func (k keychainStore) Save(profile string, s *Session) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return keychain.Set(k.account(profile), string(raw))
}

func (k keychainStore) Delete(profile string) error {
	err := keychain.Delete(k.account(profile))
	if errors.Is(err, keychain.ErrNotFound) {
		return ErrNone
	}
	return err
}

func (keychainStore) Where() string { return "keychain" }

// FileStore keeps each profile's sign-in in its own file, mode 0600.
type FileStore struct{ Dir string }

func (f FileStore) path(profile string) string {
	return filepath.Join(f.Dir, "login-"+safe(profile)+".json")
}

func (f FileStore) Load(profile string) (*Session, error) {
	raw, err := os.ReadFile(f.path(profile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNone
	}
	if err != nil {
		return nil, err
	}
	var s Session
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, ErrNone
	}
	return &s, nil
}

func (f FileStore) Save(profile string, s *Session) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(f.Dir, 0o700); err != nil {
		return err
	}
	tmp := f.path(profile) + ".new"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.path(profile))
}

func (f FileStore) Delete(profile string) error {
	err := os.Remove(f.path(profile))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNone
	}
	return err
}

func (f FileStore) Where() string { return f.Dir }

func configDir() string {
	if d := os.Getenv("XDG_CONFIG_HOME"); d != "" {
		return filepath.Join(d, "widar")
	}
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "widar")
	}
	return filepath.Join(os.TempDir(), "widar")
}

var plain = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func safe(profile string) string {
	if plain.MatchString(profile) {
		return profile
	}
	sum := sha256.Sum256([]byte(profile))
	return hex.EncodeToString(sum[:8])
}

// Token is the profile's access token, renewed first when it is near its
// end; "" with no error when no sign-in is stored. A sign-in the server
// ended is removed, and the error says to sign in again.
func Token(ctx context.Context, store Store, profile string, h *http.Client) (string, *Session, error) {
	s, err := store.Load(profile)
	if errors.Is(err, ErrNone) {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	if s.Fresh(time.Now()) {
		return s.AccessToken, s, nil
	}
	unlock, err := lock(profile)
	if err != nil {
		return "", nil, err
	}
	defer unlock()
	// another widar may have renewed it while this one waited
	if again, err := store.Load(profile); err == nil && again.Fresh(time.Now()) {
		return again.AccessToken, again, nil
	} else if err == nil {
		s = again
	}
	t, err := Refresh(ctx, h, s.Site, s.RefreshToken)
	if Ended(err) {
		_ = store.Delete(profile)
		return "", nil, errors.New("your sign-in has ended (signed out, disconnected or unused for 30 days); run widar login again")
	}
	if err != nil {
		return "", nil, err
	}
	s.apply(t, time.Now())
	if err := store.Save(profile, s); err != nil {
		return "", nil, fmt.Errorf("the renewed sign-in was not stored: %w", err)
	}
	return s.AccessToken, s, nil
}

// lock holds the profile's renewal to one process: a refresh token used
// twice ends the connection. At most 50 tries 100 ms apart; a lock left
// for 30 seconds by a process that died is taken over.
func lock(profile string) (func(), error) {
	dir := filepath.Join(os.TempDir(), "widar-cli")
	if d, err := os.UserCacheDir(); err == nil {
		dir = filepath.Join(d, "widar")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "login-"+safe(profile)+".lock")
	for try := 0; try < 50; try++ {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_ = f.Close()
			return func() { _ = os.Remove(path) }, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if st, err := os.Stat(path); err == nil && time.Since(st.ModTime()) > 30*time.Second {
			_ = os.Remove(path)
			continue
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, errors.New("another widar is renewing this sign-in; try again in a moment")
}
