// Package dynamic makes one command per registry entry: its words, its
// arguments in order, a flag per other parameter, the parameters the CLI
// reads from a file, and the flags it handles itself (where a download is
// saved, a key file, how many files at once). An operation of the API's
// document with no entry still gets a command under its resource, taking
// --data.
package dynamic

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	widar "github.com/Bynn-Intelligence/widar-go"
	"github.com/spf13/cobra"

	"github.com/Bynn-Intelligence/widar-cli/internal/cmd/globals"
	"github.com/Bynn-Intelligence/widar-cli/internal/files"
	"github.com/Bynn-Intelligence/widar-cli/internal/output"
	"github.com/Bynn-Intelligence/widar-cli/internal/spec"
)

// ErrShown means the command already wrote its error.
var ErrShown = errors.New("shown")

// Build adds every entry's command, every command of the console's
// registry (console.go), and a command for each operation neither covers.
// An entry with no command (a key's material, sent only as part of a
// register or an import) covers its route all the same, so no command of
// its own is made for it. A group of commands takes its help line from
// groups, by its words.
func Build(root *cobra.Command, entries, console []spec.Entry, groups map[string]string, ops []spec.Op, g *globals.Globals) {
	covered := map[string]bool{}
	byRoute := map[string][]*spec.Entry{}
	for i := range entries {
		e := &entries[i]
		byRoute[entryRoute(e)] = append(byRoute[entryRoute(e)], e)
	}
	byWords := map[string]*spec.Entry{}
	for i := range console {
		c := &console[i]
		w := strings.Join(c.Words(), " ")
		if w == "" {
			continue
		}
		// the registry's entry is the command of its words; a call the
		// docs write out under the same words is its variant
		if had := byWords[w]; had == nil || (had.Origin == "docs" && c.Origin != "docs") {
			byWords[w] = c
		}
	}
	placed := map[*spec.Entry]bool{}
	// retired are the registry's words for calls the docs name otherwise,
	// each with the docs' usage line for it
	type retiredWords struct {
		words []string
		now   string
	}
	var retired []retiredWords
	for i := range entries {
		e := &entries[i]
		covered[entryRoute(e)] = true
		if a := e.API.Alternate; a != nil {
			covered[routeKey(a.Method, a.Path)] = true
		}
		words := e.Words()
		if len(words) == 0 {
			continue
		}
		c := byWords[strings.Join(words, " ")]
		if c != nil && !sameCall(e, c) {
			// the docs name these words for another route: the console's
			// entry is the command, made below
			continue
		}
		parent := group(root, words[:len(words)-1], groups)
		leaf := child(parent, words[len(words)-1])
		if c == nil {
			configure(leaf, e, g)
			continue
		}
		placed[c] = true
		m := mergeOf(e, c)
		configure(leaf, withDocs(e, m), g)
		m.apply(leaf, e)
	}
	// the registry's entries before the calls the docs write out, so a
	// call under the words of an entry is that command's variant
	order := make([]*spec.Entry, 0, len(console))
	for i := range console {
		if console[i].Origin != "docs" {
			order = append(order, &console[i])
		}
	}
	for i := range console {
		if console[i].Origin == "docs" {
			order = append(order, &console[i])
		}
	}
	for _, c := range order {
		covered[entryRoute(c)] = true
		words := c.Words()
		if placed[c] || len(words) == 0 {
			continue
		}
		parent := group(root, words[:len(words)-1], groups)
		leaf := child(parent, words[len(words)-1])
		if leaf.RunE != nil {
			// a call the docs write out under the words of another
			// command: chosen by its own flags (certificate-log proof
			// --first --second, external-schemes list --public)
			if c.Origin == "docs" && leaf.Annotations[entryAnnotation] != "" {
				attachVariant(leaf, c, g)
			}
			continue
		}
		if s := registryFor(c, byRoute); s != nil {
			m := mergeOf(s, c)
			configure(leaf, withDocs(s, m), g)
			m.apply(leaf, s)
			// a command of one word (widar verify) stays in the help
			if w := strings.Join(s.Words(), " "); byWords[w] == nil && len(s.Words()) > 1 {
				retired = append(retired, retiredWords{s.Words(), c.CLI.Usage})
			}
			continue
		}
		configure(leaf, c, g)
		ownMerge(c).apply(leaf, c)
	}
	// the registry's words for a call the docs name otherwise still work,
	// out of the help, which lists the docs' words
	for _, r := range retired {
		hide(root, r.words, r.now)
	}
	for _, op := range ops {
		if covered[routeKey(op.Method, op.Path)] {
			continue
		}
		parent := group(root, []string{kebab(op.Tag)}, groups)
		leaf := child(parent, kebab(strings.SplitN(op.ID, ".", 2)[1]))
		if leaf.RunE != nil {
			continue
		}
		configureOp(leaf, op, g)
	}
	trimExamples(root)
}

// trimExamples drops an example a command writes in its own words that
// names a flag the command does not take (a docs' usage line can name a
// parameter the CLI sends otherwise), while another example is left.
func trimExamples(c *cobra.Command) {
	if c.Example != "" {
		lines := strings.Split(c.Example, "\n")
		kept := make([]string, 0, len(lines))
		for _, l := range lines {
			if strings.HasPrefix(strings.TrimSpace(l), c.CommandPath()+" ") && lacksFlag(c, l) {
				continue
			}
			kept = append(kept, l)
		}
		if len(kept) > 0 && len(kept) < len(lines) {
			c.Example = strings.Join(kept, "\n")
		}
	}
	for _, s := range c.Commands() {
		trimExamples(s)
	}
}

// lacksFlag reports whether a usage line names a flag command c does not
// show: neither its own nor one it inherits.
func lacksFlag(c *cobra.Command, usage string) bool {
	for _, w := range usageFlags(usage) {
		f := c.Flags().Lookup(w)
		if f == nil {
			f = c.InheritedFlags().Lookup(w)
		}
		if f == nil || f.Hidden {
			return true
		}
	}
	return false
}

// hide takes the command of words out of the help, and each group above
// it whose commands are all out of it. Each says the docs' words for it,
// now: its usage line, and a group hidden whole the lines of its commands.
func hide(root *cobra.Command, words []string, now string) {
	c, rest, err := root.Find(words)
	if err != nil || len(rest) != 0 || c == root {
		return
	}
	c.Hidden = true
	if now != "" {
		c.Long += "\n\nIn the docs' words: " + now
	}
	for p := c.Parent(); p != nil && p != root; p = p.Parent() {
		if p.Runnable() {
			// a command of its own (legal-entity messages, above the
			// registry's legal-entity messages list): it stays in the help
			return
		}
		for _, s := range p.Commands() {
			if !s.Hidden {
				return
			}
		}
		p.Hidden = true
		for _, s := range p.Commands() {
			if line := docsWords(s); line != "" && !strings.Contains(p.Example, line) {
				p.Example = strings.TrimPrefix(p.Example+"\n  "+line, "\n")
			}
		}
		if p.Example != "" {
			p.Long = sentence(p.Short) + " Its commands are now named as the docs name them (examples below); these words still work."
		}
	}
}

// docsWords is the docs' usage line a retired command names, or "".
func docsWords(c *cobra.Command) string {
	const mark = "\n\nIn the docs' words: "
	if at := strings.LastIndex(c.Long, mark); at >= 0 {
		return c.Long[at+len(mark):]
	}
	return ""
}

// sameCall reports whether the console's entry c calls the route of
// registry entry e, or the route e calls when its alternate parameter is
// given.
func sameCall(e, c *spec.Entry) bool {
	if entryRoute(e) == entryRoute(c) {
		return true
	}
	a := e.API.Alternate
	return a != nil && routeKey(a.Method, a.Path) == entryRoute(c)
}

func kebab(s string) string { return strings.ReplaceAll(s, "_", "-") }

func group(root *cobra.Command, words []string, help map[string]string) *cobra.Command {
	c := root
	for i, w := range words {
		c = child(c, w)
		if c.Short == "" {
			c.Short = help[strings.Join(words[:i+1], " ")]
		}
	}
	return c
}

func child(parent *cobra.Command, name string) *cobra.Command {
	for _, c := range parent.Commands() {
		if c.Name() == name {
			return c
		}
	}
	c := &cobra.Command{Use: name}
	parent.AddCommand(c)
	return c
}

// positional is the usage's words after the command, up to its first flag.
func positional(e *spec.Entry) string {
	rest := strings.TrimSpace(strings.TrimPrefix(e.CLI.Usage, e.CLI.Command))
	var out []string
	for _, w := range strings.Fields(rest) {
		if strings.HasPrefix(w, "--") || strings.HasPrefix(w, "[--") {
			break
		}
		out = append(out, w)
	}
	return strings.Join(out, " ")
}

func variadic(e *spec.Entry) bool { return strings.Contains(positional(e), "...") }

// takesFile reports whether the command's last positional is a path the
// CLI reads.
func takesFile(e *spec.Entry) bool { return len(e.CLI.FromFile) > 0 && !fileFlag(e) }

// alternateArg reports whether the alternate route's parameter may be
// given as a positional (watermark-keys import <watermark_key_id>).
func alternateArg(e *spec.Entry) bool {
	a := e.API.Alternate
	return a != nil && !takesFile(e) && !contains(e.CLI.Args, a.Param) && contains(pathNames(a.Path), a.Param)
}

// argRange is how many positionals the command takes: its arguments, the
// file it reads (optional where the call also takes a URL or a text), the
// alternate route's id, none with --all.
func argRange(e *spec.Entry) (int, int) {
	if variadic(e) {
		if e.Content != nil && !e.Content.Required {
			// markings create names an upload in place of its files
			return 0, -1
		}
		return 1, -1
	}
	n := len(e.CLI.Args)
	if takesFile(e) {
		n++
	}
	lo, hi := n, n
	if e.Content != nil && !e.Content.Required && takesFile(e) {
		lo--
	}
	if alternateArg(e) {
		hi++
	}
	if e.HasLocalFlag("all") {
		lo = 0
	}
	return lo, hi
}

func configure(c *cobra.Command, e *spec.Entry, g *globals.Globals) {
	if c.Annotations == nil {
		c.Annotations = map[string]string{}
	}
	c.Annotations[entryAnnotation] = e.ID
	defer setAliases(c, nil)
	name := c.Name()
	c.Use = strings.TrimSpace(name + " " + positional(e))
	c.Short = e.Title
	long := e.Description + "\n\nDocs: " + e.DocsURL()
	if e.MembersOnly {
		long += "\n\nOnly a signed-in member may do this (widar login): the API answers a key 403."
	}
	if e.Caller == "public" {
		long += "\n\nNeeds no key."
	} else if a := e.API.Alternate; a != nil && a.Caller == "public" {
		long += fmt.Sprintf("\n\nWith --%s it needs no key.", kebab(a.Param))
	}
	switch e.ID {
	case certificateRequest:
		long += "\n\nUnless --csr or --key-location widar_key_store (--managed-key) is given, the CLI makes the key on this machine (or reads --key-file) and sends only a PKCS#10 request for the domain: a Level 1 certificate. The private key never leaves this machine and is never a flag. --csr takes the request in PEM, or the file holding it. A key in your HSM (--key-location customer_hsm, --assurance-level 2, --attestation) comes with --csr, the request made with that key: the CLI never makes it."
	case certificateRenew:
		long += "\n\nA key widar keeps is renewed there. A key on this machine is replaced by a new one, made here and written beside it as <key-file>.new, moved over it once the renewal is answered. --all renews every issued certificate due; without --key-file only those whose key widar keeps, listing the others. It stops at a refusal no other certificate would pass (401, 402, 403, 429) or after two failures in a row."
	}
	if e.Content != nil {
		long += "\n\nThe file is sent exactly as it is."
		if !e.Content.Required && len(e.Content.JSON) > 0 {
			alt := make([]string, len(e.Content.JSON))
			for i, n := range e.Content.JSON {
				alt[i] = "--" + kebab(n)
			}
			long += " Give a file, or " + strings.Join(alt, " or ") + " in its place."
		}
		if e.ID == "markings.create" {
			long += fmt.Sprintf(" Each marked file is saved beside its file as <name>.marked<ext>, never over a file already there; --output names the file for one (- for stdout) or the folder for several. With --delivery external the credential is a file of its own, saved beside the marked file as <name>.marked.c2pa. --parallel sends up to %d at once. A refusal no other file would pass (401, 402, 403, 429), or two failures in a row, stops the run; the files not sent are listed as skipped. A long audio or video file is uploaded first (widar uploads create <file> --purpose marking) and marked with --upload and no file: the answer is the marking job.", maxParallel)
		}
	}
	c.Long = long
	c.Example = "  " + e.CLI.Usage
	switch lo, hi := argRange(e); {
	case hi < 0:
		c.Args = cobra.MinimumNArgs(lo)
	case lo == hi:
		c.Args = cobra.ExactArgs(lo)
	default:
		c.Args = cobra.RangeArgs(lo, hi)
	}
	flags := params(e)
	for _, f := range flags {
		help, kind := flagHelp(f)
		if f.kind == "boolean" {
			c.Flags().Bool(f.flag, false, help)
		} else {
			// the help names the value's kind (int, number, list, json,
			// string), the registry's, never string for a number
			c.Flags().Var(&typedText{kind: kind}, f.flag, help)
		}
	}
	for _, lf := range e.CLI.LocalFlags {
		switch lf {
		case "output":
			help := "where to save the file (default its own name here; - for stdout)"
			if e.Content != nil {
				help = "where to save the marked file (default <name>.marked<ext> beside it; a folder for several; - for stdout)"
			}
			c.Flags().StringP("output", "o", "", help)
		case "file":
			c.Flags().StringP("file", "f", "", "the file whose text is sent as data")
		case "key_file":
			c.Flags().String("key-file", "", keyFileHelp(e))
		case "parallel":
			c.Flags().Int("parallel", 1, fmt.Sprintf("how many files are sent at once, 1 to %d", maxParallel))
		case "all":
			c.Flags().Bool("all", false, "renew every certificate due: 30 days or more since it was issued")
		}
	}
	c.Flags().String("data", "", "the call's parameters as a JSON object, or @file.json; flags win over it")
	if e.API.Method != "GET" {
		c.Flags().String("idempotency-key", "", "makes a repeat safe; one is made when not given")
	}
	if e.ID == "events.stream" {
		c.Flags().Bool("once", false, "print the events after --last-event-id as one page, and stop")
	}
	c.RunE = func(cmd *cobra.Command, args []string) error {
		return run(cmd, args, e, flags, g)
	}
	switch e.ID {
	case buyEntry:
		// a machine payment, its challenges printed and its credential
		// sent as a header
		configureBuy(c, e, g)
	case certificateRequest, certificateRenew:
		c.RunE = func(cmd *cobra.Command, args []string) error {
			return certificate(cmd, args, e, flags, g)
		}
		if f := c.Flags().Lookup("csr"); f != nil {
			f.Usage = "a PKCS#10 request in PEM, or the file holding it (PEM or DER), made with a key you hold"
		}
		if f := c.Flags().Lookup("managed-key"); f != nil {
			f.Usage = "widar makes and keeps the key: sent as --key-location " + keyStore
		}
	case keySend:
		// the key from --key-file, wrapped to the key's one-time wrapping
		// key and sent once: never a file argument or a flag value
		c.Use = c.Name() + " <watermark_key_id>"
		c.Args = cobra.ExactArgs(1)
		c.RunE = func(cmd *cobra.Command, args []string) error {
			return sendKey(cmd, args, e, g)
		}
	}
}

// keySend is the console's command that sends a registered key's material
// on its own (watermark-keys send).
const keySend = "watermark_keys.send"

func keyFileHelp(e *spec.Entry) string {
	switch e.ID {
	case certificateRequest:
		return "the private key on this machine the request is made with: read when it is there, else made here (ECDSA P-384) with mode 0600 (default <domain>.key). The key never leaves this machine"
	case certificateRenew:
		return "the private key file the new key replaces once the renewal is answered, mode 0600 (default <domain>.key); with --all, the folder holding <domain>.key for each certificate. The key never leaves this machine"
	}
	return "the file holding the key, read on this machine, wrapped there and sent once; its bytes are sent exactly as they are and are never shown again"
}

type param struct {
	name   string
	flag   string
	kind   string
	schema *spec.Schema
}

// ownFlags are the flags the CLI defines itself on an entry's command. A
// parameter of the same name gets no second flag (pflag panics on one,
// and the whole command tree with it): sign_up's idempotency_key is the
// CLI's own --idempotency-key, sent as the header its entry names, and
// any other is still given with --data.
var ownFlags = map[string]bool{
	"data": true, "idempotency-key": true, "output": true, "file": true,
	"key-file": true, "parallel": true, "all": true, "once": true, "help": true,
}

// buyFlags are the flags credit buy's own run defines (configureBuy): its
// credential parameters are those flags, never a second one. Any other
// command's credential (a passkey's) is a flag like any parameter.
var buyFlags = map[string]bool{"credential": true, "payment-signature": true}

// params are the entry's parameters taken as flags: every one but its
// arguments and what the CLI reads from the file.
func params(e *spec.Entry) []param {
	skip := map[string]bool{}
	for _, a := range e.CLI.Args {
		skip[a] = true
	}
	for _, f := range e.CLI.FromFile {
		skip[f] = true
	}
	var out []param
	if e.Params == nil {
		return out
	}
	names := make([]string, 0, len(e.Params.Properties))
	for n := range e.Params.Properties {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if skip[n] || ownFlags[kebab(n)] || (e.ID == buyEntry && buyFlags[kebab(n)]) {
			continue
		}
		s := e.Params.Properties[n]
		out = append(out, param{name: n, flag: kebab(n), kind: s.Kind(), schema: s})
	}
	return out
}

// typedText is a flag's text, read by convert once the command runs, with
// the kind its help shows.
type typedText struct {
	text string
	kind string
}

func (t *typedText) String() string     { return t.text }
func (t *typedText) Set(v string) error { t.text = v; return nil }
func (t *typedText) Type() string       { return t.kind }

// typeName is a parameter kind as a flag's help names it.
func typeName(kind string) string {
	switch kind {
	case "integer":
		return "int"
	case "number", "list", "json":
		return kind
	default:
		return "string"
	}
}

// flagHelp is a flag's help and the kind it names. An amount the API
// takes as {"usd": n} is given as the number alone (`--daily-spend-cap
// 2.50`), so its help names no JSON. On the
// command line null is typed none, so a parameter that takes null says
// none ("none removes the cap").
func flagHelp(f param) (help, kind string) {
	help, kind = describe(f.schema), typeName(f.kind)
	if _, ok := moneyField(f.schema); ok {
		help, kind = f.schema.Description, "usd"
		if help == "" {
			help = "an amount in US dollars, such as 2.50"
		}
	}
	if f.schema.Nullable() {
		help = nullWord.ReplaceAllString(help, "none")
		if kind == "usd" {
			kind = "usd|none"
		}
	}
	return help, kind
}

// nullWord is null as a description names the value.
var nullWord = regexp.MustCompile(`\bnull\b`)

// what says what a parameter with no description of its own takes, from
// its schema: its kind and its bounds.
func what(s *spec.Schema) string {
	bound := func(lo, hi *float64) string {
		// a bound past the largest whole number a JSON number holds
		// exactly bounds nothing
		if lo != nil && *lo <= -maxSafe {
			lo = nil
		}
		if hi != nil && *hi >= maxSafe {
			hi = nil
		}
		switch {
		case lo != nil && hi != nil:
			return fmt.Sprintf(" from %v to %v", *lo, *hi)
		case lo != nil:
			return fmt.Sprintf(" from %v", *lo)
		case hi != nil:
			return fmt.Sprintf(" up to %v", *hi)
		}
		return ""
	}
	switch s.Kind() {
	case "boolean":
		return "yes or no"
	case "integer":
		return "a whole number" + bound(s.Minimum, s.Maximum)
	case "number":
		return "a number" + bound(s.Minimum, s.Maximum)
	case "list":
		return "a list"
	case "json":
		return "a JSON value"
	}
	if pre := idPrefix(s.Pattern); pre != "" {
		return "an id starting with " + pre
	}
	if s.Format == "date-time" {
		return "a time, RFC 3339"
	}
	if s.Format == "email" {
		return "an email address"
	}
	if s.Format == "uri" {
		return "an address (https://...)"
	}
	if s.MaxLength != nil {
		return fmt.Sprintf("text, up to %d characters", *s.MaxLength)
	}
	return "text"
}

// idPrefix is the prefix an id pattern such as ^que_[A-Za-z0-9]+$ starts with.
func idPrefix(pattern string) string {
	p := strings.TrimPrefix(pattern, "^")
	at := strings.IndexByte(p, '_')
	if at <= 0 || at > 6 {
		return ""
	}
	for _, r := range p[:at] {
		if r < 'a' || r > 'z' {
			return ""
		}
	}
	return p[:at+1]
}

// maxSafe is the largest whole number a JSON number holds exactly.
const maxSafe = 1<<53 - 1

func describe(s *spec.Schema) string {
	var parts []string
	// a back-quoted word in a flag's help is taken by pflag for the
	// flag's value name (`--key-location widar_key_store`): the console's
	// descriptions quote values so, and are shown without the quotes
	if d := strings.TrimSuffix(strings.TrimSpace(strings.ReplaceAll(s.Description, "`", "")), "."); d != "" {
		parts = append(parts, d)
	} else if len(s.Enum) == 0 {
		parts = append(parts, what(s))
	}
	if len(s.Enum) > 0 {
		vals := make([]string, len(s.Enum))
		for i, v := range s.Enum {
			vals[i] = fmt.Sprint(v)
		}
		parts = append(parts, "one of "+strings.Join(vals, ", "))
	}
	switch s.Kind() {
	case "list":
		parts = append(parts, "comma-separated")
	case "json":
		parts = append(parts, "JSON")
	}
	if s.Also != nil {
		switch s.Also.Kind() {
		case "json":
			parts = append(parts, "or JSON")
		case "list":
			parts = append(parts, "or a comma-separated list")
		default:
			parts = append(parts, "or text")
		}
	}
	if dataURLPattern(s) != "" {
		parts = append(parts, "the file's name: its bytes are sent")
	}
	if s.Default != nil {
		parts = append(parts, fmt.Sprintf("default %v", s.Default))
	}
	return strings.Join(parts, "; ")
}

// call is one request a command makes: the operation (or route) and what
// is sent with it.
type call struct {
	op       string
	method   string
	template string
	path     []string
	values   map[string]any
	opts     []widar.CallOption
}

// collect reads --data, then every flag given over it.
func collect(cmd *cobra.Command, flags []param) (map[string]any, error) {
	values, err := readData(cmd)
	if err != nil {
		return nil, err
	}
	for _, f := range flags {
		if !cmd.Flags().Changed(f.flag) {
			continue
		}
		if f.kind == "boolean" {
			b, _ := cmd.Flags().GetBool(f.flag)
			values[f.name] = b
			continue
		}
		raw := cmd.Flags().Lookup(f.flag).Value.String()
		v, err := convert(raw, f)
		if err != nil {
			return nil, fmt.Errorf("--%s: %w", f.flag, err)
		}
		values[f.name] = v
	}
	return values, nil
}

// split separates the entry's own arguments from the positionals after
// them (the files it reads, or the alternate route's id).
func split(e *spec.Entry, args []string) (own, rest []string) {
	n := len(e.CLI.Args)
	if n > len(args) {
		n = len(args)
	}
	return args[:n], args[n:]
}

// prepare makes the call of an entry from its arguments and values: the
// alternate route when its parameter is given, the path parameters from
// the arguments or the flags, the headers the entry names, the
// idempotency key and the media type asked for.
func prepare(cmd *cobra.Command, e *spec.Entry, own []string, values map[string]any) (*call, error) {
	c := &call{op: e.OperationID(), method: e.API.Method, template: e.API.Path, values: values}
	for i, a := range e.CLI.Args {
		if i < len(own) {
			values[a] = own[i]
		}
	}
	if a := e.API.Alternate; a != nil {
		if v, given := values[a.Param]; given && v != nil && fmt.Sprint(v) != "" {
			c.op, c.method, c.template = a.Operation, a.Method, a.Path
		}
	}
	// An entry whose path carries a fixed query: the route is the part
	// before it, and its pairs are sent as values unless a flag gave them.
	if at := strings.IndexByte(c.template, '?'); at >= 0 {
		if fixed, err := url.ParseQuery(c.template[at+1:]); err == nil {
			for k := range fixed {
				if _, given := values[k]; !given {
					values[k] = fixed.Get(k)
				}
			}
		}
		c.template = c.template[:at]
	}
	for _, n := range pathNames(c.template) {
		v, given := values[n]
		if !given || v == nil || fmt.Sprint(v) == "" {
			return nil, fmt.Errorf("%w: %s is required (give it as --%s)", widar.ErrInvalidArgument, n, kebab(n))
		}
		c.path = append(c.path, fmt.Sprint(v))
		delete(values, n)
	}
	// a parameter the entry sends as a header (from --data or a flag) is
	// a header, never a body field the API would refuse as unknown
	for _, name := range sortedKeys(e.API.Headers) {
		v, given := values[name]
		if !given {
			continue
		}
		delete(values, name)
		if header := e.API.Headers[name]; strings.EqualFold(header, "Idempotency-Key") {
			c.opts = append(c.opts, widar.WithIdempotencyKey(fmt.Sprint(v)))
		} else {
			c.opts = append(c.opts, widar.WithHeader(header, fmt.Sprint(v)))
		}
	}
	if c.method != "GET" && cmd.Flags().Lookup("idempotency-key") != nil {
		if k, _ := cmd.Flags().GetString("idempotency-key"); k != "" {
			c.opts = append(c.opts, widar.WithIdempotencyKey(k))
		}
	}
	if e.CLI.Accept != "" {
		// a call that answers a file: ask for the file, saved by write
		c.opts = append(c.opts, widar.WithHeader("Accept", e.CLI.Accept))
	}
	return c, nil
}

// send makes the call through the SDK: by its operation when the SDK
// knows it at this route, else by its route, the same way.
func send(ctx context.Context, client *widar.Client, c *call, extra ...widar.CallOption) (*widar.Result, error) {
	opts := append(append([]widar.CallOption{}, c.opts...), extra...)
	if op, known := widar.Operations[c.op]; known && op.Method == c.method && op.Path == c.template {
		return client.Request(ctx, c.op, c.path, c.values, opts...)
	}
	return client.Do(ctx, c.method, c.template, c.path, c.values, opts...)
}

func run(cmd *cobra.Command, args []string, e *spec.Entry, flags []param, g *globals.Globals) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	values, err := collect(cmd, flags)
	if err != nil {
		return err
	}
	own, rest := split(e, args)
	client, err := g.ClientFor(needOf(e, values, rest))
	if err != nil {
		return err
	}
	switch {
	case contains(e.CLI.FromFile, "files"):
		return uploadFiles(ctx, cmd, client, rest, values)
	case contains(e.CLI.FromFile, "uploads"):
		ids, err := uploadAll(ctx, client, rest, "document")
		if err != nil {
			return show(cmd, err)
		}
		values["uploads"] = ids
	case fileFlag(e):
		if err := readFileFlag(cmd, e, values); err != nil {
			return show(cmd, err)
		}
	case e.Content != nil:
		// the file is the body; read below
	case takesFile(e) && len(rest) > 0:
		if err := fromFile(e, rest[0], values); err != nil {
			return show(cmd, err)
		}
	case alternateArg(e) && len(rest) > 0:
		values[e.API.Alternate.Param] = rest[0]
	}
	var key []byte
	if e.HasLocalFlag("key_file") {
		if key, err = readKeyFile(cmd); err != nil {
			return show(cmd, err)
		}
		defer clear(key)
	}
	c, err := prepare(cmd, e, own, values)
	if err != nil {
		return show(cmd, err)
	}
	if e.ID == "events.stream" {
		once, _ := cmd.Flags().GetBool("once")
		if !once {
			return tail(ctx, cmd, g, values)
		}
		c.opts = append(c.opts, widar.WithHeader("Accept", "application/json"))
	}
	if e.Content != nil {
		if e.ID == "markings.create" {
			return markFiles(ctx, cmd, client, e, c, rest)
		}
		return sendContent(ctx, cmd, client, e, c, rest)
	}
	res, err := send(ctx, client, c)
	if err != nil {
		return show(cmd, err)
	}
	if key != nil {
		if res, err = sendKeyMaterial(ctx, client, res, key); err != nil {
			return show(cmd, err)
		}
	}
	return write(cmd, e, res)
}

// needOf is how the entry's call uses a credential: none for a route that
// takes no key (its own, or its alternate when that route's parameter is
// given), so the keychain is never opened for it.
func needOf(e *spec.Entry, values map[string]any, rest []string) globals.Need {
	if e.Caller == "public" {
		return globals.NoKey
	}
	a := e.API.Alternate
	if a == nil || a.Caller != "public" {
		return globals.KeyRequired
	}
	if v, given := values[a.Param]; given && v != nil && fmt.Sprint(v) != "" {
		return globals.NoKey
	}
	if alternateArg(e) && len(rest) > 0 {
		return globals.NoKey
	}
	return globals.KeyRequired
}

// fromFile fills the parameters an entry reads from its file: its name,
// type, size, digests and, where the entry takes it in JSON, its bytes in
// base64. Any other parameter read from the file is the file's JSON where
// the parameter is JSON (a conversation to save), else its text.
func fromFile(e *spec.Entry, path string, values map[string]any) error {
	info, err := files.Describe(path)
	if err != nil {
		return fmt.Errorf("%w: %v", widar.ErrInvalidArgument, err)
	}
	names := e.CLI.FromFile
	if _, takes := props(e)["file_name"]; takes || e.Params == nil {
		names = append([]string{"file_name"}, names...)
	}
	for _, f := range names {
		switch f {
		case "file_name":
			values["file_name"] = info.Name
		case "content_type":
			values["content_type"] = info.ContentType
		case "byte_size":
			values["byte_size"] = info.Size
		case "checksum":
			values["checksum"] = info.MD5
		case "sha256":
			values["sha256"] = info.SHA256
		case "content":
			values["content"] = base64Std(info.Data)
		default:
			if s := props(e)[f]; s != nil && s.Kind() == "json" {
				v, err := decodeJSON(info.Data)
				if err != nil {
					return fmt.Errorf("%w: %s is not JSON: %v", widar.ErrInvalidArgument, info.Name, err)
				}
				values[f] = v
			} else {
				values[f] = string(info.Data)
			}
		}
	}
	return nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func pathNames(path string) []string {
	var out []string
	for _, seg := range strings.Split(path, "/") {
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
			out = append(out, seg[1:len(seg)-1])
		}
	}
	return out
}

// show writes an error the API (or the SDK) gave, and marks it written.
func show(cmd *cobra.Command, err error) error {
	output.Error(cmd.OutOrStdout(), cmd.ErrOrStderr(), err)
	return ErrShown
}

// write prints a JSON answer, or saves a file answer. With --output, a
// JSON answer is saved there too (an evidence record as JSON).
func write(cmd *cobra.Command, e *spec.Entry, res *widar.Result) error {
	if res.IsJSON() {
		if hasOutput(e) && cmd.Flags().Changed("output") {
			if target, _ := cmd.Flags().GetString("output"); target != "-" {
				return keep(cmd, target, "application/json", strings.NewReader(string(res.Body)), res.RequestID)
			}
		}
		return output.JSON(cmd.OutOrStdout(), res.Body)
	}
	return save(cmd, e, res)
}

// SafeName is the file name a download is saved under when no --output is
// given: the last part of the name the server sent, or fallback when that
// is empty, ".", "..", starts with a dot or holds a control character. A
// name such as "../../x" or "/etc/x" is saved as "x", here.
func SafeName(sent, fallback string) string {
	name := filepath.Base(filepath.Clean("/" + strings.ReplaceAll(sent, "\\", "/")))
	if name == "/" || name == "." || name == ".." || strings.HasPrefix(name, ".") || strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return fallback
	}
	return name
}

func save(cmd *cobra.Command, e *spec.Entry, res *widar.Result) error {
	target := ""
	if cmd.Flags().Lookup("output") != nil {
		target, _ = cmd.Flags().GetString("output")
	}
	if target == "-" {
		_, err := cmd.OutOrStdout().Write(res.Body)
		return err
	}
	replace := target != ""
	if target == "" {
		// The server's name is a name, never a path: only its last part is
		// kept, here, and a file already here is never replaced.
		target = SafeName(res.FileName, strings.ReplaceAll(e.ID, ".", "-")+files.ExtensionOf(res.ContentType))
	}
	n, err := writeFile(target, bytes.NewReader(res.Body), replace, false)
	if err != nil {
		return err
	}
	return output.Value(cmd.OutOrStdout(), map[string]any{"saved": target, "content_type": res.ContentType, "byte_size": n, "request_id": res.RequestID})
}
