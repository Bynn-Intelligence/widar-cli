package dynamic

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/Bynn-Intelligence/widar-cli/internal/buildinfo"
	"github.com/Bynn-Intelligence/widar-cli/internal/cmd/globals"
	"github.com/Bynn-Intelligence/widar-cli/internal/redact"
)

// Raw sends one call by its method and path, for `widar api` and for an
// operation newer than this release's SDK. A 2xx answer's body is returned;
// any other is an error holding the API's body. The route may be one that
// takes no key, so a keychain that cannot be reached holds none.
func Raw(ctx context.Context, g *globals.Globals, method, path string, values map[string]any) ([]byte, error) {
	return raw(ctx, g, globals.KeyOptional, method, path, nil, values)
}

func raw(ctx context.Context, g *globals.Globals, need globals.Need, method, template string, args []string, values map[string]any) ([]byte, error) {
	client, err := g.ClientFor(need)
	if err != nil {
		return nil, err
	}
	p := template
	for _, a := range args {
		if a == "" || a == "." || a == ".." || strings.ContainsAny(a, "/\\") {
			// a dot segment would be normalised away, and the key would
			// reach another route
			return nil, fmt.Errorf("%q is not an id", a)
		}
		i := strings.Index(p, "{")
		j := strings.Index(p, "}")
		if i < 0 || j < i {
			break
		}
		p = p[:i] + url.PathEscape(a) + p[j+1:]
	}
	base, u, err := apiURL(client.BaseURL(), p)
	if err != nil {
		return nil, err
	}
	var body io.Reader
	method = strings.ToUpper(method)
	if method == http.MethodGet || method == http.MethodDelete {
		q := url.Values{}
		for k, v := range values {
			if v != nil {
				q.Set(k, fmt.Sprint(v))
			}
		}
		if len(q) > 0 {
			if u.RawQuery != "" {
				u.RawQuery += "&"
			}
			u.RawQuery += q.Encode()
		}
	} else {
		b, err := json.Marshal(values)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, redact.Error(err)
	}
	key, _, err := g.CredentialFor(ctx, need)
	if err != nil {
		return nil, err
	}
	// the key goes to the API's own address and nowhere else
	if req.URL.Scheme != base.Scheme || req.URL.Host != base.Host {
		return nil, fmt.Errorf("%q leaves the API's address; nothing was sent", template)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	if mode, err := g.ModeHeader(key); err != nil {
		return nil, err
	} else if mode != "" {
		req.Header.Set("Widar-Mode", mode)
	}
	req.Header.Set("User-Agent", "widar-cli/"+buildinfo.Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Do(req)
	if err != nil {
		// the address is cut to its scheme, host and path: a token in
		// its query never reaches the error
		return nil, fmt.Errorf("could not reach the API: %w", redact.Error(err))
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, redact.Error(err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return out, fmt.Errorf("%d: %s", resp.StatusCode, strings.TrimSpace(string(out)))
	}
	return out, nil
}

// apiURL is the address of a path of the API: the base address with the
// path joined after its own, and the path's query. A path is refused unless
// it starts with exactly one "/" and holds no backslash: "@host/x",
// "//host/x" or a backslash after the base would name another host, and the
// key would go there. The address it makes keeps the base's scheme and
// host, or is refused too.
func apiURL(baseURL, path string) (base, u *url.URL, err error) {
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.Contains(path, `\`) {
		return nil, nil, fmt.Errorf("%q is not a path of the API: a path starts with one /", path)
	}
	base, err = url.Parse(baseURL)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return nil, nil, fmt.Errorf("the API's address %q is not an address", redact.URL(baseURL))
	}
	ref, err := url.Parse(path)
	if err != nil || ref.Scheme != "" || ref.Host != "" || ref.User != nil || ref.Opaque != "" {
		return nil, nil, fmt.Errorf("%q is not a path of the API", path)
	}
	u = base.JoinPath(ref.EscapedPath())
	if !strings.HasPrefix(u.Path, "/") {
		u.Path = "/" + u.Path
		if u.RawPath != "" {
			u.RawPath = "/" + u.RawPath
		}
	}
	u.RawQuery, u.Fragment, u.RawFragment = ref.RawQuery, "", ""
	if u.Scheme != base.Scheme || u.Host != base.Host {
		return nil, nil, fmt.Errorf("%q leaves the API's address", path)
	}
	return base, u, nil
}
