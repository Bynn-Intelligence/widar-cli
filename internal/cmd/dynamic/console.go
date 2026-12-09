package dynamic

// The console's registry beside the SDKs': every command the docs show is a
// command of the CLI, in the docs' words, with the docs' arguments and flags.
//
//   - On a route a registry entry also calls, the command runs as that
//     entry's (its files, uploads, key files and downloads), and takes the
//     docs' form too: an id the docs give as an argument where the entry
//     takes a flag (`policies list <system_id>` beside `--system`), a flag
//     the docs name otherwise (`--system-id` for `--system`), and a
//     parameter only the docs name, sent under the docs' name.
//   - Where the docs name a command for another route than the registry's
//     entry of the same words, the docs' route is the command (the
//     registry's entry is still a command wherever the docs name its route).
//   - Any other entry of the console's registry is a command of its own.

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	widar "github.com/Bynn-Intelligence/widar-go"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/Bynn-Intelligence/widar-cli/internal/cmd/globals"
	"github.com/Bynn-Intelligence/widar-cli/internal/files"
	"github.com/Bynn-Intelligence/widar-cli/internal/spec"
)

// synonyms are names the docs give a parameter the registry names
// otherwise: the docs' flag sets the registry's parameter, sent under the
// registry's name (the API reads system_id as system's alias).
var synonyms = map[string]string{"system_id": "system"}

// globalFlags are the flags every command has from the root.
var globalFlags = map[string]bool{"base-url": true, "profile": true, "json": true, "timeout": true, "max-retries": true, "mode": true}

// routeKey is a route with its parameters' names left out, so the
// registry's /v1/systems/{system}/policies is the console's
// /v1/systems/{system_id}/policies: "GET /v1/systems/{}/policies".
func routeKey(method, path string) string {
	if at := strings.IndexByte(path, '?'); at >= 0 {
		path = path[:at]
	}
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
			segs[i] = "{}"
		}
	}
	return strings.ToUpper(method) + " " + strings.Join(segs, "/")
}

func entryRoute(e *spec.Entry) string { return routeKey(e.API.Method, e.API.Path) }

// merge is how a command also takes the docs' form of it.
type merge struct {
	console *spec.Entry
	// aliases are flag names the docs use for the command's own flags.
	aliases map[string]string
	// plan is what each of the docs' positionals fills, in order: a flag's
	// name, or "" for the command's own positional at that place. Nil when
	// the docs' positionals are the command's.
	plan []string
	// optional is how many of the docs' last positionals may be left out.
	optional int
	// extra are parameters only the docs name, taken as flags.
	extra map[string]*spec.Schema
	// output is set when the docs save the answer where --output says.
	output bool
	// facts are the parameters a file named by --file fills.
	facts []string
	// hidden are parameters only a positional fills, never a flag given.
	hidden []string
	// retyped are parameters both registries name with values of another
	// kind, by the command's own name: the console's schema, the form the
	// API serves (assurance_level 1 or 2, a number, where the SDKs'
	// registry wrote level_1 or level_2).
	retyped map[string]*spec.Schema
	// retypedFlag is the docs' flag name of each retyped parameter.
	retypedFlag map[string]string
}

// retype is the schema a parameter both registries name is sent with:
// nil when both take the same kind of value; else the console's, the form
// the API serves, also taking the SDKs' form where one of the two is JSON
// and the other text or a list (the API takes either: a legal entity's
// address as one line or its parts, a trust page's documents as views or
// as packs and views). A parameter the console takes as a data URL (a
// listing's logo, where the SDKs' registry wrote an upload id) is the
// console's too: the file named is sent as one.
func retype(s, c *spec.Schema) *spec.Schema {
	if s == nil || c == nil {
		return nil
	}
	sk, ck := s.Kind(), c.Kind()
	if sk == ck && (dataURLPattern(c) == "" || dataURLPattern(s) != "") {
		return nil
	}
	t := *c
	simple := func(k string) bool { return k == "string" || k == "list" }
	if (ck == "json" && simple(sk)) || (sk == "json" && simple(ck)) {
		t.Also = s
	}
	return &t
}

// entryAnnotation names, on a command, the entry it was made from.
const entryAnnotation = "widar-entry"

// aliasPrefix marks, on a command, a flag name it takes for another.
const aliasPrefix = "widar-alias:"

// setAliases makes command c take each flag name of aliases for the flag
// it names, beside its own, and --system-id for --system (or --system for
// --system-id): either spelling sets the command's own parameter, sent
// under its own name. Each is said in the flag's help.
func setAliases(c *cobra.Command, aliases map[string]string) {
	if c.Annotations == nil {
		c.Annotations = map[string]string{}
	}
	all := map[string]string{}
	for k, v := range c.Annotations {
		if strings.HasPrefix(k, aliasPrefix) {
			all[strings.TrimPrefix(k, aliasPrefix)] = v
		}
	}
	add := map[string]string{}
	for from, to := range aliases {
		add[from] = to
	}
	for from, to := range synonyms {
		add[kebab(from)], add[kebab(to)] = kebab(to), kebab(from)
	}
	names := make([]string, 0, len(add))
	for from := range add {
		names = append(names, from)
	}
	sort.Strings(names)
	for _, from := range names {
		to := add[from]
		if _, had := all[from]; had || c.Flags().Lookup(from) != nil {
			continue
		}
		f := c.Flags().Lookup(to)
		if f == nil {
			continue
		}
		all[from] = to
		c.Annotations[aliasPrefix+from] = to
		f.Usage = strings.TrimSpace(f.Usage + " (also --" + from + ")")
	}
	if len(all) == 0 {
		return
	}
	c.Flags().SetNormalizeFunc(func(_ *pflag.FlagSet, name string) pflag.NormalizedName {
		if to, ok := all[name]; ok {
			return pflag.NormalizedName(to)
		}
		return pflag.NormalizedName(name)
	})
}

// attachVariant makes command c run call b of the docs instead when one
// of b's own flags is given: a parameter c does not take, or a flag b's
// usage names that is no parameter (external-schemes list --public calls
// the route that needs no key).
func attachVariant(c *cobra.Command, b *spec.Entry, g *globals.Globals) {
	var selectors []string
	bf := params(b)
	for _, f := range bf {
		if c.Flags().Lookup(f.flag) != nil {
			continue
		}
		help, kind := flagHelp(f)
		if f.kind == "boolean" {
			c.Flags().Bool(f.flag, false, help)
		} else {
			c.Flags().Var(&typedText{kind: kind}, f.flag, help)
		}
		selectors = append(selectors, f.flag)
	}
	for _, w := range usageFlags(b.CLI.Usage) {
		if c.Flags().Lookup(w) != nil || ownFlags[w] {
			continue
		}
		c.Flags().Bool(w, false, lowerFirst(b.Title))
		selectors = append(selectors, w)
	}
	if len(selectors) == 0 {
		return
	}
	lo, hi := argRange(b)
	variantArgs := cobra.RangeArgs(lo, hi)
	ownArgs, ownRun := c.Args, c.RunE
	chosen := func(cmd *cobra.Command) bool {
		for _, f := range selectors {
			if cmd.Flags().Changed(f) {
				return true
			}
		}
		return false
	}
	c.Args = func(cmd *cobra.Command, args []string) error {
		if chosen(cmd) {
			return variantArgs(cmd, args)
		}
		return ownArgs(cmd, args)
	}
	c.RunE = func(cmd *cobra.Command, args []string) error {
		if chosen(cmd) {
			return run(cmd, args, b, bf, g)
		}
		return ownRun(cmd, args)
	}
	c.Example += "\n  " + b.CLI.Usage
	c.Long += fmt.Sprintf("\n\nWith --%s: %s Docs: %s", strings.Join(selectors, " or --"), sentence(b.Description), b.DocsURL())
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// sentence is text ending in a full stop.
func sentence(s string) string {
	s = strings.TrimSpace(s)
	if s != "" && !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

// usageFlags are the flag names a usage line writes.
func usageFlags(usage string) []string {
	var out []string
	for _, w := range strings.Fields(usage) {
		w = strings.Trim(w, "[]")
		if strings.HasPrefix(w, "--") {
			name := strings.TrimPrefix(w, "--")
			if at := strings.IndexByte(name, '='); at >= 0 {
				name = name[:at]
			}
			if name != "" && !contains(out, name) {
				out = append(out, name)
			}
		}
	}
	return out
}

func props(e *spec.Entry) map[string]*spec.Schema {
	if e.Params == nil {
		return nil
	}
	return e.Params.Properties
}

// fileLike reports whether the docs' positional a is the file the command
// reads.
func fileLike(e *spec.Entry, a string) bool {
	switch a {
	case "file", "file_name", "files", "uploads":
		return true
	}
	return contains(e.CLI.FromFile, a)
}

// readsFiles reports whether the command takes its file (or files) as
// positionals.
func readsFiles(e *spec.Entry) bool {
	return takesFile(e) || e.Content != nil || variadic(e)
}

// optionalTail is how many of the usage's last positionals are written in
// brackets.
func optionalTail(e *spec.Entry) int {
	n := 0
	for _, w := range strings.Fields(positional(e)) {
		if strings.HasPrefix(w, "[") {
			n++
		} else {
			n = 0
		}
	}
	return n
}

// noExtra are parameters the docs name that a command sending a file as
// its body never sends: they belong to another form of the call (the
// console's sample marking), and the API refuses them beside a file.
var noExtra = map[string]map[string]bool{
	"markings.create": {"check": true, "mode": true},
}

// mergeOf is how the command of registry entry s takes the docs' form of
// it, from the console's entry c for the same route.
func mergeOf(s, c *spec.Entry) *merge {
	m := &merge{console: c, aliases: map[string]string{}, extra: map[string]*spec.Schema{}, retyped: map[string]*spec.Schema{}, retypedFlag: map[string]string{}}
	sp, cp := props(s), props(c)
	slot := map[string]string{}
	sNames, cNames := pathNames(routeOnly(s.API.Path)), pathNames(routeOnly(c.API.Path))
	if len(sNames) == len(cNames) {
		for i, n := range cNames {
			slot[n] = sNames[i]
		}
	}
	counterpart := func(n string) string {
		if _, ok := sp[n]; ok {
			return n
		}
		if q, ok := slot[n]; ok {
			return q
		}
		if q, ok := synonyms[n]; ok {
			if _, has := sp[q]; has {
				return q
			}
		}
		return ""
	}
	differs := false
	named := false
	for i, a := range c.CLI.Args {
		if fileLike(c, a) {
			named = true
			if fileFlag(s) {
				m.plan = append(m.plan, "file")
				differs = true
			} else {
				m.plan = append(m.plan, "")
			}
			continue
		}
		q := counterpart(a)
		if q != "" && i < len(s.CLI.Args) && s.CLI.Args[i] == q {
			m.plan = append(m.plan, "")
			continue
		}
		if q == "" {
			q = a
			m.extra[a] = cp[a]
		}
		m.plan = append(m.plan, kebab(q))
		differs = true
	}
	// a file the docs take after the arguments without naming it: the
	// entry's own file; else the text of the parameter the docs read from
	// it (classifications create <file> sends the file's text as text,
	// routes import <file> as content), a flag of the entry's or, hidden,
	// one of the docs'; else the entry's --file
	if !named && takesFile(c) {
		text := ""
		if !readsFiles(s) {
			for _, f := range c.CLI.FromFile {
				q := counterpart(f)
				if q == "" && kindOf(cp[f]) == "string" {
					m.extra[f], q = cp[f], f
					m.hidden = append(m.hidden, f)
				}
				if q != "" && (kindOf(sp[q]) == "string" || sp[q] == nil) {
					text = q
					break
				}
			}
		}
		switch {
		case readsFiles(s):
			m.plan = append(m.plan, "")
		case text != "":
			m.plan = append(m.plan, "@"+kebab(text))
			differs = true
		case fileFlag(s):
			m.plan = append(m.plan, "file")
			differs = true
		}
	}
	if differs {
		m.optional = optionalTail(c)
	} else {
		m.plan = nil
	}
	skip := noExtra[s.ID]
	for _, n := range sortedSchemaKeys(cp) {
		if contains(c.CLI.Args, n) || contains(c.CLI.FromFile, n) || ownFlags[kebab(n)] || globalFlags[kebab(n)] || skip[n] {
			continue
		}
		if q := counterpart(n); q != "" {
			if q != n && !contains(s.CLI.Args, q) && !contains(s.CLI.FromFile, q) {
				m.aliases[kebab(n)] = kebab(q)
			}
			// the same parameter, but a value of another kind: the API
			// serves the console's form, so the flag sends that
			if t := retype(sp[q], cp[n]); t != nil && !contains(s.CLI.Args, q) && !contains(s.CLI.FromFile, q) {
				m.retyped[q], m.retypedFlag[q] = t, kebab(n)
			}
			continue
		}
		m.extra[n] = cp[n]
	}
	m.output = hasOutput(c) && !hasOutput(s)
	// --file names a file whose facts (name, type, size) are sent, the
	// file itself staying here: a legal entity reply's document
	if fileFlag(c) && !fileFlag(s) && !takesFile(s) {
		for _, f := range c.CLI.FromFile {
			if _, known := factOf[f]; known {
				if counterpart(f) == "" {
					m.extra[f] = cp[f]
				}
				m.facts = append(m.facts, f)
			}
		}
	}
	return m
}

// factOf is a file's fact by the name of the parameter that sends it.
var factOf = map[string]func(*files.Info) any{
	"document_name": func(i *files.Info) any { return i.Name },
	"document_type": func(i *files.Info) any { return i.ContentType },
	"document_size": func(i *files.Info) any { return i.Size },
}

// addFacts gives the command --file when the docs send a file's facts:
// the flags those facts fill are hidden, set from the file.
func (m *merge) addFacts(c *cobra.Command) {
	if len(m.facts) == 0 || c.Flags().Lookup("file") != nil {
		return
	}
	c.Flags().StringP("file", "f", "", "a file whose name, type and size are sent with it; the file itself stays on this machine")
	for _, f := range m.facts {
		_ = c.Flags().MarkHidden(kebab(f))
	}
	run := c.RunE
	c.RunE = func(cmd *cobra.Command, args []string) error {
		if path, _ := cmd.Flags().GetString("file"); path != "" {
			info, err := files.Describe(path)
			if err != nil {
				return show(cmd, fmt.Errorf("%w: %v", widar.ErrInvalidArgument, err))
			}
			clear(info.Data)
			for _, f := range m.facts {
				if err := cmd.Flags().Set(kebab(f), fmt.Sprint(factOf[f](info))); err != nil {
					return err
				}
			}
		}
		return run(cmd, args)
	}
}

func kindOf(s *spec.Schema) string {
	if s == nil {
		return "string"
	}
	return s.Kind()
}

// ownMerge is the docs' own form for a command made from the console's
// entry: the registry's spelling --system beside the docs' --system-id.
func ownMerge(c *spec.Entry) *merge {
	m := &merge{console: c, aliases: map[string]string{}}
	cp := props(c)
	for from, to := range synonyms {
		if _, has := cp[from]; !has {
			continue
		}
		if _, taken := cp[to]; taken || contains(c.CLI.Args, from) {
			continue
		}
		m.aliases[kebab(to)] = kebab(from)
	}
	return m
}

func routeOnly(path string) string {
	if at := strings.IndexByte(path, '?'); at >= 0 {
		return path[:at]
	}
	return path
}

func sortedSchemaKeys(m map[string]*spec.Schema) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// withDocs is a copy of registry entry s as the docs show it: their title,
// description and docs anchor, their parameters it lacks, and --output
// where the docs save the answer.
func withDocs(s *spec.Entry, m *merge) *spec.Entry {
	e := *s
	c := m.console
	e.Title, e.Description, e.Docs = c.Title, c.Description, c.Docs
	if len(m.extra) > 0 || len(m.retyped) > 0 {
		p := spec.Schema{}
		if s.Params != nil {
			p = *s.Params
		}
		p.Properties = map[string]*spec.Schema{}
		for k, v := range props(s) {
			p.Properties[k] = v
		}
		for k, v := range m.extra {
			if v == nil {
				v = &spec.Schema{Type: "string"}
			}
			p.Properties[k] = v
		}
		for k, v := range m.retyped {
			p.Properties[k] = v
		}
		e.Params = &p
	}
	if m.output {
		e.CLI.LocalFlags = append(append([]string{}, s.CLI.LocalFlags...), "output")
	}
	// a call that sends a file as its body takes, in the file's place,
	// what the docs give instead: a URL, a text or an upload, as JSON
	if s.Content != nil {
		ct := *s.Content
		ct.JSON = append([]string{}, s.Content.JSON...)
		for _, n := range []string{"url", "text", "upload_id"} {
			if _, docs := m.extra[n]; docs && !contains(ct.JSON, n) {
				ct.JSON = append(ct.JSON, n)
			}
		}
		if len(ct.JSON) > 0 && strings.Contains(positional(c), "[<") {
			ct.Required = false
		}
		e.Content = &ct
	}
	return &e
}

// apply makes command c, configured from its entry, take the docs' form
// too: their flag names, and their positionals where they differ.
func (m *merge) apply(c *cobra.Command, own *spec.Entry) {
	for _, f := range m.hidden {
		_ = c.Flags().MarkHidden(kebab(f))
	}
	m.addFacts(c)
	m.readFileFlags(c)
	setAliases(c, m.aliases)
	usage := m.console.CLI.Usage
	if own != m.console && own.CLI.Usage != "" && own.CLI.Command == m.console.CLI.Command && own.CLI.Usage != usage {
		usage += "\n  " + m.ownUsage(own.CLI.Usage)
	}
	c.Example = "  " + usage
	if m.plan == nil {
		return
	}
	c.Use = strings.TrimSpace(c.Name() + " " + positional(m.console))
	ownArgs, ownRun := c.Args, c.RunE
	c.Args = func(cmd *cobra.Command, args []string) error {
		if _, ok, _ := m.docsForm(cmd, args, ownArgs, false); ok {
			return nil
		}
		return ownArgs(cmd, args)
	}
	c.RunE = func(cmd *cobra.Command, args []string) error {
		rest, ok, err := m.docsForm(cmd, args, ownArgs, true)
		if err != nil {
			return show(cmd, err)
		}
		if ok {
			args = rest
		}
		return ownRun(cmd, args)
	}
}

// fileValue is a text flag the docs write as --flag <file>.
var fileValue = regexp.MustCompile(`--([a-z0-9-]+) <file>`)

// readFileFlags makes each text flag the docs write as `--flag <file>`
// read the file it names, when it names one: its text, or its bytes in
// base64 when they are not text (attestations create --evidence <file>:
// a key's attestation JSON, or a Nitro Enclaves document). A value that
// names no file is sent as given.
func (m *merge) readFileFlags(c *cobra.Command) {
	var names []string
	for _, at := range fileValue.FindAllStringSubmatch(m.console.CLI.Usage, -1) {
		f := c.Flags().Lookup(at[1])
		if f == nil || ownFlags[at[1]] || f.Value.Type() != "string" || contains(names, at[1]) {
			continue
		}
		f.Usage = strings.TrimSpace(f.Usage + "; or the file holding it")
		names = append(names, at[1])
	}
	if len(names) == 0 {
		return
	}
	run := c.RunE
	c.RunE = func(cmd *cobra.Command, args []string) error {
		for _, n := range names {
			if !cmd.Flags().Changed(n) {
				continue
			}
			path := cmd.Flags().Lookup(n).Value.String()
			if st, err := os.Stat(path); err != nil || !st.Mode().IsRegular() {
				continue
			}
			data, err := readCapped(path, paramFileMax)
			if err != nil {
				return show(cmd, fmt.Errorf("%w: --%s: %v", widar.ErrInvalidArgument, n, err))
			}
			text := string(data)
			if !utf8.Valid(data) {
				text = base64Std(data)
			}
			if err := cmd.Flags().Set(n, text); err != nil {
				return err
			}
		}
		return run(cmd, args)
	}
}

// ownUsage is the registry's usage line with the docs' value of each
// retyped flag (`--assurance-level <1|2>`, never `<level_1|level_2>`,
// which the API refuses).
func (m *merge) ownUsage(usage string) string {
	for _, q := range sortedSchemaKeys(m.retyped) {
		value := placeholder(m.console.CLI.Usage, m.retypedFlag[q])
		if value == "" {
			continue
		}
		re := regexp.MustCompile(`--` + regexp.QuoteMeta(kebab(q)) + ` <[^>]*>`)
		usage = re.ReplaceAllLiteralString(usage, "--"+kebab(q)+" "+value)
	}
	return usage
}

// placeholder is the value a usage line writes after --flag: <1|2>.
func placeholder(usage, flag string) string {
	at := regexp.MustCompile(`--` + regexp.QuoteMeta(flag) + ` (<[^>]*>)`).FindStringSubmatch(usage)
	if at == nil {
		return ""
	}
	return at[1]
}

// docsForm reports whether args are the docs' positionals (none of the
// flags they fill given as flags, the command's own positionals then
// valid), and the command's own positionals they leave. With set, the
// flags they fill are set.
func (m *merge) docsForm(cmd *cobra.Command, args []string, ownArgs cobra.PositionalArgs, set bool) ([]string, bool, error) {
	if len(args) < len(m.plan)-m.optional {
		return nil, false, nil
	}
	for _, f := range m.plan {
		if f != "" && cmd.Flags().Changed(strings.TrimPrefix(f, "@")) {
			return nil, false, nil
		}
	}
	var rest []string
	fill := map[string]string{}
	for i, a := range args {
		if i < len(m.plan) && m.plan[i] != "" {
			fill[m.plan[i]] = a
			continue
		}
		rest = append(rest, a)
	}
	if ownArgs != nil && ownArgs(cmd, rest) != nil {
		return nil, false, nil
	}
	if set {
		for f, v := range fill {
			if strings.HasPrefix(f, "@") {
				// the file whose text the flag sends
				b, err := readCapped(v, paramFileMax)
				if err != nil {
					return nil, false, fmt.Errorf("%w: %v", widar.ErrInvalidArgument, err)
				}
				f, v = f[1:], string(b)
			}
			if err := cmd.Flags().Set(f, v); err != nil {
				return nil, false, fmt.Errorf("--%s: %w", f, err)
			}
		}
	}
	return rest, true, nil
}

// registryFor is the registry entry with a command of its own that calls
// the route of the console's entry c: the one of the same id, else the
// first. Nil when none does.
func registryFor(c *spec.Entry, byRoute map[string][]*spec.Entry) *spec.Entry {
	var first *spec.Entry
	for _, s := range byRoute[entryRoute(c)] {
		if s.CLI.Command == "" {
			continue
		}
		if s.ID == c.ID {
			return s
		}
		if first == nil {
			first = s
		}
	}
	return first
}
