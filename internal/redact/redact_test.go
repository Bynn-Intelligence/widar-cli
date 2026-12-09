package redact

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

// An address in an error keeps its scheme, host and path: never its user,
// query or fragment, where a signed address carries its signature.
func TestAnAddressInAnErrorKeepsNoSignature(t *testing.T) {
	for text, want := range map[string]string{
		`Put "http://127.0.0.1:9/_storage/upl_1?X-Signature=sig#sig": dial tcp`:  `Put "http://127.0.0.1:9/_storage/upl_1": dial tcp`,
		`https://user:pw@s3.example.com/b/k?X-Amz-Signature=sig and ftp://a/b#c`: `https://s3.example.com/b/k and ftp://a/b`,
		`no address here`: `no address here`,
	} {
		if got := URLs(text); got != want {
			t.Errorf("%s: %q, want %q", text, got, want)
		}
	}
	for raw, want := range map[string]string{
		"https://u:p@api.example.com/v1/x?token=sig#sig": "https://api.example.com/v1/x",
		"http://[::1]:9/_storage/upl_1?X-Signature=sig":  "http://[::1]:9/_storage/upl_1",
		"http://u:p%40x@127.0.0.1:9/a@b/c?sig":           "http://127.0.0.1:9/a@b/c",
		"//u:p@api.example.com/v1/x?token=sig":           Withheld,
	} {
		if got := URL(raw); got != want {
			t.Errorf("%q: %q, want %q", raw, got, want)
		}
	}
	err := Error(&url.Error{Op: "Get", URL: "https://u:p@api.example.com/v1/x?token=sig#sig", Err: context.DeadlineExceeded})
	if strings.Contains(err.Error(), "sig") || strings.Contains(err.Error(), "u:p") {
		t.Errorf("the error keeps the signature: %s", err)
	}
	var ue *url.Error
	if !errors.As(err, &ue) || ue.URL != "https://api.example.com/v1/x" || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the error is not the address cut to its path, with its cause: %v", err)
	}
	wrapped := Error(fmt.Errorf("refused: %w: %w", context.Canceled, &url.Error{Op: "Post", URL: "https://api.example.com/v1/x?token=sig", Err: errors.New("EOF")}))
	if wrapped.Error() != `refused: context canceled: Post "https://api.example.com/v1/x": EOF` {
		t.Errorf("a wrapped error keeps the query: %s", wrapped)
	}
	if errors.As(wrapped, &ue) || !errors.Is(wrapped, context.Canceled) {
		t.Errorf("a wrapped error hands out the address whole, or forgets what it wrapped: %v", wrapped)
	}
}

// An address that does not parse cannot be cut, since what in it is a
// user or a query cannot be told: it is withheld but for its scheme, in
// an error's text (quoted, as Go quotes one) and as a *url.Error's own
// address.
func TestAnAddressThatDoesNotParseIsWithheld(t *testing.T) {
	for raw, want := range map[string]string{
		"http://u:p@127.0.0.1:9/v1/x?c=a\x7fsig":    "http://" + Withheld,
		"https://us er:p@ss@host/v1?token=sig#sig":  "https://" + Withheld,
		"https://user:p ss@host/x?token=sig":        "https://" + Withheld,
		"https://agent-sig:pw@sig@host/x?token=sig": "https://" + Withheld,
		"user:pw-sig@host/x?token=sig":              Withheld,
	} {
		if got := URL(raw); got != want {
			t.Errorf("%q: %q, want %q", raw, got, want)
		}
		if quoted := fmt.Sprintf("parse %q: invalid", raw); strings.Contains(raw, "://") && URLs(quoted) != fmt.Sprintf("parse %q: invalid", want) {
			t.Errorf("%s: %q", quoted, URLs(quoted))
		}
		err := Error(&url.Error{Op: "parse", URL: raw, Err: errors.New("invalid")})
		if strings.Contains(err.Error(), "sig") || strings.Contains(err.Error(), "p ss") || strings.Contains(err.Error(), "p@ss") || strings.Contains(err.Error(), "u:p") {
			t.Errorf("%q: the error keeps a secret: %s", raw, err)
		}
	}
	for text, want := range map[string]string{
		`the API's address "https://u:pw-sig@[::1/v1?k=sig" is not an address`:                                                      `the API's address "https://` + Withheld + `" is not an address`,
		`Request cannot be constructed from a URL that includes credentials: http://agent sig:pw-sig@127.0.0.1:9/x?X-Signature=sig`: `Request cannot be constructed from a URL that includes credentials: http://` + Withheld,
		`error sending request for url (http://agent-sig:pw@sig@127.0.0.1:9/x?sig)`:                                                 `error sending request for url (http://` + Withheld,
		`refused: http://` + Withheld + ` and "https://` + Withheld + `"`:                                                           `refused: http://` + Withheld + ` and "https://` + Withheld + `"`,
	} {
		if got := URLs(text); got != want {
			t.Errorf("%s: %q, want %q", text, got, want)
		}
	}
}
