// Package redact keeps a signature, a token or a password in an address
// out of the errors the CLI shows: an address is cut to its scheme, host
// and path, as the SDKs cut the addresses in their own errors, and one that
// cannot be read is withheld but for its scheme.
package redact

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
)

// Withheld stands in for an address that cannot be read, so cannot be cut.
const Withheld = "[address withheld]"

var (
	// address is an address's scheme, authority and path, at its start.
	address = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)([^?#]*)`)
	// unreadable is a character no address holds: a space or a control
	// character, a quote, a backslash (an escape in quoted text), and the
	// others RFC 3986 leaves out.
	unreadable = regexp.MustCompile("[\x00-\x20\x7f\"<>\\\\^`{|}]")
	userinfo   = regexp.MustCompile(`^[A-Za-z0-9._~%!$&'()*+,;=:-]*$`)
	host       = regexp.MustCompile(`^(?:\[[A-Za-z0-9:._~%-]*\]|[A-Za-z0-9._~%!$&'()*+,;=-]*)(?::[0-9]*)?$`)
	path       = regexp.MustCompile(`^[A-Za-z0-9._~%!$&'()*+,;=:@/-]*$`)
	// inText is an address in an error's text: one already withheld; one
	// in double quotes, read whole, escapes and all; one with a user, read
	// to its last @ before its path, spaces and all; or one written as it
	// is, up to a space, a quote or an angle bracket.
	inText = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://\[address withheld\]` +
		`|"[A-Za-z][A-Za-z0-9+.-]*://(?:[^"\\]|\\.)*"` +
		`|[A-Za-z][A-Za-z0-9+.-]*://[^/?#"'<>\r\n]*@[^\s"'<>]*` +
		`|[A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>]*`)
)

// URL is one address cut to its scheme, host and path: never its user,
// query or fragment. An address that does not read as one (a space, a
// control character or a second @ in it, a host or path no address has)
// is withheld but for its scheme, since what in it is a user or a query
// cannot be told.
func URL(raw string) string {
	m := address.FindStringSubmatch(raw)
	if m == nil {
		return Withheld
	}
	withheld := m[1] + "://" + Withheld
	if unreadable.MatchString(raw) {
		return withheld
	}
	authority := m[2]
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		if !userinfo.MatchString(authority[:at]) {
			return withheld
		}
		authority = authority[at+1:]
	}
	if !host.MatchString(authority) || !path.MatchString(m[3]) {
		return withheld
	}
	return m[1] + "://" + authority + m[3]
}

// URLs is s with every address in it cut as URL cuts it.
func URLs(s string) string {
	return inText.ReplaceAllStringFunc(s, func(m string) string {
		if m[0] == '"' {
			return `"` + URL(m[1:len(m)-1]) + `"`
		}
		return URL(m)
	})
}

// Error is err as it may be shown: a *url.Error (what net/http answers a
// request it could not send or make) with its address cut and the error
// under it kept; any other error with every address in its text cut, and
// errors.Is still answered for what it wrapped. Nothing it returns hands
// the uncut error to errors.As.
func Error(err error) error {
	if err == nil {
		return nil
	}
	if ue, ok := err.(*url.Error); ok {
		return &url.Error{Op: ue.Op, URL: URL(ue.URL), Err: Error(ue.Err)}
	}
	if s := err.Error(); URLs(s) != s {
		return &cut{text: URLs(s), from: err}
	}
	return err
}

// cut is an error whose text had an address cut.
type cut struct {
	text string
	from error
}

func (c *cut) Error() string { return c.text }

// Is answers errors.Is for what the uncut error wrapped (a sentinel such
// as context.Canceled) without handing that error itself out.
func (c *cut) Is(target error) bool { return errors.Is(c.from, target) }
