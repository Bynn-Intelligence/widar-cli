// Package spec reads what the command tree is made from: the registry's
// entries and the API's OpenAPI document. The embedded copies are the
// release's; `widar sync` caches the API's current document, whose
// operations with no registry entry still get a command.
package spec

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Bynn-Intelligence/widar-cli/api"
)

// Schema is the part of JSON Schema the CLI reads to turn flags into values.
type Schema struct {
	Type        any                `json:"type"`
	Properties  map[string]*Schema `json:"properties"`
	Required    []string           `json:"required"`
	Enum        []any              `json:"enum"`
	Items       *Schema            `json:"items"`
	AnyOf       []*Schema          `json:"anyOf"`
	Default     any                `json:"default"`
	Description string             `json:"description"`
	Minimum     *float64           `json:"minimum"`
	Maximum     *float64           `json:"maximum"`
	MinLength   *int               `json:"minLength"`
	MaxLength   *int               `json:"maxLength"`
	Pattern     string             `json:"pattern"`
	Format      string             `json:"format"`
	// Also is a second form a flag's text may take, set by the CLI (never
	// read from a registry): where the console's registry takes JSON and
	// the SDKs' text or a list for the same parameter (or the other way
	// round), and the API takes both, text that is JSON is sent as JSON
	// and any other text in the other form.
	Also *Schema `json:"-"`
}

// Kind is how a flag's text becomes a value: boolean, integer, number,
// string, list (comma-separated strings) or json.
func (s *Schema) Kind() string {
	if s == nil {
		return "json"
	}
	switch t := s.Type.(type) {
	case string:
		if t == "array" && s.Items != nil && s.Items.Kind() == "string" {
			return "list"
		}
		if t == "array" || t == "object" {
			return "json"
		}
		return t
	case []any:
		for _, x := range t {
			if x != "null" {
				return (&Schema{Type: x, Items: s.Items}).Kind()
			}
		}
	}
	for _, a := range s.AnyOf {
		if a.Type != "null" {
			return a.Kind()
		}
	}
	return "json"
}

// Nullable reports whether null is a value the parameter takes.
func (s *Schema) Nullable() bool {
	if s == nil {
		return false
	}
	if t, ok := s.Type.([]any); ok {
		for _, x := range t {
			if x == "null" {
				return true
			}
		}
	}
	for _, a := range s.AnyOf {
		if a.Type == "null" {
			return true
		}
	}
	return false
}

// Entry is one action or read of the registry.
type Entry struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Title       string `json:"title"`
	Description string `json:"description"`
	MembersOnly bool   `json:"members_only"`
	Caller      string `json:"caller"`
	API         struct {
		Method string `json:"method"`
		Path   string `json:"path"`
		// Headers names the parameters sent as request headers, by the
		// header's name (sign_up's idempotency_key as Idempotency-Key).
		Headers map[string]string `json:"headers"`
		// Alternate is the route called instead when its parameter is
		// given: a registered key's import by its id, a visitor's
		// request for a trust page's documents by the page's slug.
		Alternate *Alternate `json:"alternate"`
	} `json:"api"`
	// Content says the call sends a file's bytes as its body, its other
	// parameters in the query; nothing of the file is kept.
	Content *Content `json:"content"`
	// Operation is the API operation the entry calls, when it is not the
	// entry's own id (check url calls public_verifications.create).
	Operation string `json:"operation"`
	CLI       struct {
		Command    string   `json:"command"`
		Args       []string `json:"args"`
		Usage      string   `json:"usage"`
		FromFile   []string `json:"from_file"`
		LocalFlags []string `json:"local_flags"`
		// Accept is the media type a call that answers a file asks for
		// (a receipt's application/pdf), so the CLI saves the file where
		// --output says instead of printing a JSON form.
		Accept string `json:"accept"`
	} `json:"cli"`
	Docs struct {
		Page   string `json:"page"`
		Anchor string `json:"anchor"`
	} `json:"docs"`
	Params *Schema `json:"params"`
	// Origin is "docs" for a call the docs write out that the console's
	// registry does not hold (api/console.json only); in the SDKs'
	// registry, "console" for a call it takes from the console's registry
	// (whose entry makes the command) and "api" for one only the API's
	// document describes.
	Origin string `json:"origin"`
}

// Alternate is a second route of one entry, called when Param is given.
type Alternate struct {
	Param     string `json:"param"`
	Operation string `json:"operation"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	Caller    string `json:"caller"`
}

// Content is how an entry sends a file as its body.
type Content struct {
	Body     string   `json:"body"`
	Types    []string `json:"types"`
	Required bool     `json:"required"`
	// JSON names the parameters sent as a JSON body instead when no file
	// is given (a URL or a text to check).
	JSON []string `json:"json"`
}

// OperationID is the API operation the entry calls.
func (e *Entry) OperationID() string {
	if e.Operation != "" {
		return e.Operation
	}
	return e.ID
}

// HasLocalFlag reports whether the CLI handles the named flag itself on
// the entry's command.
func (e *Entry) HasLocalFlag(name string) bool {
	for _, f := range e.CLI.LocalFlags {
		if f == name {
			return true
		}
	}
	return false
}

// Words are the command's words after `widar`.
func (e *Entry) Words() []string {
	w := strings.Fields(e.CLI.Command)
	if len(w) < 2 {
		return nil
	}
	return w[1:]
}

// DocsURL is where the docs explain the entry.
func (e *Entry) DocsURL() string {
	return fmt.Sprintf("https://widar.com/docs/%s#%s", e.Docs.Page, e.Docs.Anchor)
}

// Op is one operation of the OpenAPI document.
type Op struct {
	ID, Method, Path, Summary, Tag string
	PathParams                     []string
	Public                         bool
}

// Registry reads the embedded entries.
func Registry() ([]Entry, error) {
	var doc struct {
		Entries []Entry `json:"entries"`
	}
	if err := json.Unmarshal(api.Registry, &doc); err != nil {
		return nil, fmt.Errorf("registry: %w", err)
	}
	// a call the SDKs' registry took from the console's is the console
	// entry's command, made from api/console.json in the docs' own form
	out := doc.Entries[:0]
	for _, e := range doc.Entries {
		if e.Origin != "console" {
			out = append(out, e)
		}
	}
	return out, nil
}

// Groups reads each group of commands' help line, by its words after
// widar ("settings security"): the registry's, and the console's for a
// group only the console's registry has or names differently.
func Groups() (map[string]string, error) {
	var doc struct {
		Groups map[string]string `json:"groups"`
	}
	if err := json.Unmarshal(api.Registry, &doc); err != nil {
		return nil, fmt.Errorf("registry: %w", err)
	}
	var console struct {
		Groups map[string]string `json:"groups"`
	}
	if err := json.Unmarshal(api.Console, &console); err != nil {
		return nil, fmt.Errorf("console registry: %w", err)
	}
	out := make(map[string]string, len(doc.Groups)+len(console.Groups))
	for k, v := range doc.Groups {
		out[k] = v
	}
	for k, v := range console.Groups {
		out[k] = v
	}
	return out, nil
}

// Console reads the console's registry (api/console.json): every action and read the docs show, with the command,
// arguments and flags the docs name for it and the route it calls.
func Console() ([]Entry, error) {
	var doc struct {
		Entries []Entry `json:"entries"`
	}
	if err := json.Unmarshal(api.Console, &doc); err != nil {
		return nil, fmt.Errorf("console registry: %w", err)
	}
	return doc.Entries, nil
}

// CachePath is where `widar sync` keeps the API's document.
func CachePath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "widar", "cache", "openapi.json")
}

// MaxAge is how long a synced document is used.
const MaxAge = 24 * time.Hour

// Operations reads the cached document when it is fresh, else the
// embedded one.
func Operations() ([]Op, error) {
	raw := api.OpenAPI
	if os.Getenv("WIDAR_NO_SYNC") == "" {
		if info, err := os.Stat(CachePath()); err == nil && time.Since(info.ModTime()) < MaxAge {
			if b, err := os.ReadFile(CachePath()); err == nil {
				raw = b
			}
		}
	}
	return Parse(raw)
}

// Parse reads the operations of an OpenAPI document.
func Parse(raw []byte) ([]Op, error) {
	var doc struct {
		Paths map[string]map[string]struct {
			OperationID string           `json:"operationId"`
			Summary     string           `json:"summary"`
			Tags        []string         `json:"tags"`
			Security    *json.RawMessage `json:"security"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("openapi: %w", err)
	}
	var ops []Op
	for path, item := range doc.Paths {
		for method, op := range item {
			if op.OperationID == "" {
				continue
			}
			var names []string
			for _, seg := range strings.Split(path, "/") {
				if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
					names = append(names, seg[1:len(seg)-1])
				}
			}
			tag := strings.SplitN(op.OperationID, ".", 2)[0]
			public := op.Security != nil && strings.TrimSpace(string(*op.Security)) == "[]"
			ops = append(ops, Op{ID: op.OperationID, Method: strings.ToUpper(method), Path: path, Summary: op.Summary, Tag: tag, PathParams: names, Public: public})
		}
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i].ID < ops[j].ID })
	return ops, nil
}
