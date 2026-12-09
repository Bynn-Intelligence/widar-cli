package dynamic

// Certificates whose key is kept on this machine: the CLI makes the key
// (ECDSA P-384, the key widar certifies) or reads it from --key-file,
// writes a new one with mode 0600, and sends only a PKCS#10 request for the
// domain. The private key never leaves this machine and is never a flag
// value. A key widar keeps (--key-location widar_key_store, or the SDKs'
// --managed-key) needs none of this, and a key in the customer's HSM comes
// with its own request (--csr): the CLI never makes a key it would send as
// a hardware key.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	widar "github.com/Bynn-Intelligence/widar-go"
	"github.com/spf13/cobra"

	"github.com/Bynn-Intelligence/widar-cli/internal/cmd/globals"
	"github.com/Bynn-Intelligence/widar-cli/internal/output"
	"github.com/Bynn-Intelligence/widar-cli/internal/spec"
)

const (
	certificateRequest = "certificates.create"
	certificateRenew   = "certificates.renew"

	// keyStore and hsm are the key locations: a key widar makes and keeps,
	// and a key in the customer's HSM, which comes with its own request.
	keyStore = "widar_key_store"
	hsm      = "customer_hsm"

	// renewAfter is how long after issue a certificate is due: renewed
	// every 30 days, valid 60.
	renewAfter = 30 * 24 * time.Hour
	// maxCertificatePages caps the pages renew --all reads.
	maxCertificatePages = 50
)

// certificate runs certificates request and certificates renew.
func certificate(cmd *cobra.Command, args []string, e *spec.Entry, flags []param, g *globals.Globals) error {
	client, err := g.Client()
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	values, err := collect(cmd, flags)
	if err != nil {
		return err
	}
	if err := readCSR(values); err != nil {
		return show(cmd, err)
	}
	keyFile, _ := cmd.Flags().GetString("key-file")
	if e.ID == certificateRequest {
		return requestCertificate(ctx, cmd, client, e, args, values, keyFile)
	}
	if all, _ := cmd.Flags().GetBool("all"); all {
		if len(args) > 0 {
			return fmt.Errorf("give a certificate id or --all, not both")
		}
		for _, k := range []string{"csr", "attestation", "accept_level_1"} {
			if _, given := values[k]; given {
				return fmt.Errorf("--%s is for one certificate; --all makes a new key for each", kebab(k))
			}
		}
		return renewAll(ctx, cmd, client, e, keyFile)
	}
	if len(args) == 0 {
		return fmt.Errorf("give a certificate id, or --all to renew every certificate due")
	}
	item, err := renewOne(ctx, cmd, client, e, args[0], values, keyFile)
	if err != nil {
		return show(cmd, err)
	}
	return output.Value(cmd.OutOrStdout(), item)
}

// requestCertificate requests a certificate with a request made here, or
// as given: --csr, or a key widar keeps (--key-location widar_key_store,
// or --managed-key, sent as that key location).
func requestCertificate(ctx context.Context, cmd *cobra.Command, client *widar.Client, e *spec.Entry, args []string, values map[string]any, keyFile string) error {
	_, csrGiven := values["csr"]
	loc, _ := values["key_location"].(string)
	if v, given := values["managed_key"]; given {
		// the SDKs' registry's word for a key widar keeps: the API takes
		// it as key_location, and refuses managed_key
		delete(values, "managed_key")
		if v == true {
			if loc != "" && loc != keyStore {
				return fmt.Errorf("--managed-key is --key-location %s, not %s: give one of them", keyStore, loc)
			}
			loc = keyStore
			values["key_location"] = loc
		}
	}
	managed := loc == keyStore
	_, attested := values["attestation"]
	switch {
	case managed && csrGiven:
		return fmt.Errorf("--key-location %s: widar makes and keeps the key, so leave --csr out", keyStore)
	case managed && keyFile != "":
		return fmt.Errorf("--key-location %s keeps the key with widar; --key-file is for a key on this machine", keyStore)
	case csrGiven && keyFile != "":
		return fmt.Errorf("--csr was made from a key you hold; --key-file is for a key the CLI makes or reads")
	case !csrGiven && !managed && (loc == hsm || attested || fmt.Sprint(values["assurance_level"]) == "2"):
		return fmt.Errorf("a key in your HSM (--key-location %s, --assurance-level 2, --attestation) needs --csr: the request made with that key. The CLI makes keys only in a file on this machine", hsm)
	}
	written := ""
	if !csrGiven && !managed {
		raw, _ := values["domain"].(string)
		if raw == "" {
			return show(cmd, fmt.Errorf("%w: --domain is required: the request names it", widar.ErrInvalidArgument))
		}
		domain, err := domainName(ctx, client, raw)
		if err != nil {
			return show(cmd, err)
		}
		if keyFile == "" {
			if keyFile, err = keyPathFor(".", domain); err != nil {
				return show(cmd, err)
			}
		}
		key, made, err := loadOrMakeKey(keyFile)
		if err != nil {
			return show(cmd, err)
		}
		csr, err := csrFor(key, domain)
		if err != nil {
			return show(cmd, err)
		}
		values["csr"] = csr
		written = keyFile
		if made {
			fmt.Fprintf(cmd.ErrOrStderr(), "made a new key in %s (mode 0600); keep it, it never leaves this machine\n", keyFile)
		}
	}
	c, err := prepare(cmd, e, args, values)
	if err != nil {
		return show(cmd, err)
	}
	res, err := send(ctx, client, c)
	if err != nil {
		return show(cmd, err)
	}
	if written == "" {
		return write(cmd, e, res)
	}
	m, err := res.Map()
	if err != nil {
		return write(cmd, e, res)
	}
	m["key_file"] = written
	return output.Value(cmd.OutOrStdout(), m)
}

// renewOne renews one certificate: a key widar keeps renewed there; a key
// on this machine replaced by a new one, written beside the old as .new and
// moved over it once the renewal is answered.
func renewOne(ctx context.Context, cmd *cobra.Command, client *widar.Client, e *spec.Entry, id string, values map[string]any, keyFile string) (map[string]any, error) {
	if _, given := values["csr"]; given {
		if keyFile != "" {
			return nil, fmt.Errorf("--csr was made from a key you hold; --key-file is for a key the CLI makes")
		}
		return renewWith(ctx, cmd, client, e, id, values)
	}
	if _, given := values["attestation"]; given {
		return nil, fmt.Errorf("--attestation is the proof of a new key in your HSM: give --csr, the request made with that key")
	}
	cert, err := getCertificate(ctx, client, id)
	if err != nil {
		return nil, err
	}
	if managedKey(cert) {
		if keyFile != "" {
			return nil, fmt.Errorf("%s has its key kept by widar; --key-file is not used", id)
		}
		return renewWith(ctx, cmd, client, e, id, values)
	}
	if hsmKey(cert) {
		return nil, fmt.Errorf("%s has its key in your HSM: %s", id, hsmRenewal)
	}
	domain, err := certificateDomain(ctx, client, cert)
	if err != nil {
		return nil, err
	}
	if keyFile == "" {
		if keyFile, err = keyPathFor(".", domain); err != nil {
			return nil, err
		}
	}
	return renewLocal(ctx, cmd, client, e, id, domain, keyFile, values)
}

// renewLocal makes a new key in <keyFile>.new, sends its request, and on
// success moves it over keyFile; on failure the new key is removed.
func renewLocal(ctx context.Context, cmd *cobra.Command, client *widar.Client, e *spec.Entry, id, domain, keyFile string, values map[string]any) (map[string]any, error) {
	next := keyFile + ".new"
	if err := notALink(keyFile); err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	// a .new left by a renewal that failed was never certified: replaced
	if _, err := writeFile(next, bytes.NewReader(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), true, true); err != nil {
		return nil, err
	}
	clear(der)
	csr, err := csrFor(key, domain)
	if err != nil {
		_ = os.Remove(next)
		return nil, err
	}
	values["csr"] = csr
	item, err := renewWith(ctx, cmd, client, e, id, values)
	if err != nil {
		_ = os.Remove(next)
		return nil, err
	}
	if err := notALink(keyFile); err != nil {
		return nil, fmt.Errorf("%s was renewed, but its new key is still in %s: %v", id, next, err)
	}
	if err := os.Rename(next, keyFile); err != nil {
		return nil, fmt.Errorf("%s was renewed, but its new key is still in %s: %v", id, next, err)
	}
	item["key_file"] = keyFile
	return item, nil
}

func renewWith(ctx context.Context, cmd *cobra.Command, client *widar.Client, e *spec.Entry, id string, values map[string]any) (map[string]any, error) {
	c, err := prepare(cmd, e, []string{id}, values)
	if err != nil {
		return nil, err
	}
	res, err := send(ctx, client, c)
	if err != nil {
		return nil, err
	}
	m, err := res.Map()
	if err != nil {
		return nil, fmt.Errorf("the renewal of %s did not answer JSON: %v", id, err)
	}
	return m, nil
}

// renewAll renews every issued certificate due. A key widar keeps is
// renewed there; a key on this machine only with --key-file, the folder
// holding <domain>.key, else it is listed as skipped. Its exits: every
// certificate due tried; at once on a refusal no other would pass (401,
// 402, 403, 429); after two failures in a row; at most
// maxCertificatePages pages read. Each one not renewed says why.
func renewAll(ctx context.Context, cmd *cobra.Command, client *widar.Client, e *spec.Entry, folder string) error {
	if folder != "" {
		if st, err := os.Stat(folder); err != nil || !st.IsDir() {
			return fmt.Errorf("with --all, --key-file is the folder holding <domain>.key for each certificate: %s is not a folder", folder)
		}
	}
	due, listed, err := certificatesDue(ctx, client, time.Now())
	if err != nil {
		return show(cmd, err)
	}
	items := []map[string]any{}
	stopped, inARow, failed, skipped, renewed := "", 0, 0, 0, 0
	for _, cert := range due {
		id, _ := cert["id"].(string)
		item := map[string]any{"certificate_id": id}
		items = append(items, item)
		if stopped != "" {
			item["skipped"] = stopped
			skipped++
			continue
		}
		if hsmKey(cert) {
			item["skipped"] = "its key is in your HSM: " + hsmRenewal
			skipped++
			continue
		}
		var answer map[string]any
		var err error
		if managedKey(cert) {
			answer, err = renewWith(ctx, cmd, client, e, id, map[string]any{})
		} else {
			domain, derr := certificateDomain(ctx, client, cert)
			switch {
			case derr != nil:
				err = derr
			case folder == "":
				item["domain"] = domain
				item["skipped"] = "its key is on this machine: give --key-file with the folder holding " + domain + ".key"
				skipped++
				continue
			default:
				item["domain"] = domain
				var path string
				if path, err = keyPathFor(folder, domain); err == nil {
					answer, err = renewLocal(ctx, cmd, client, e, id, domain, path, map[string]any{})
				}
			}
		}
		if err != nil {
			failed++
			inARow++
			item["error"] = errorBody(err)
			switch {
			case fatal(err):
				stopped = "stopped after a refusal no other certificate would pass: " + err.Error()
			case inARow >= 2:
				stopped = "stopped after two failures in a row"
			}
			continue
		}
		inARow = 0
		renewed++
		item["renewed"] = answer
	}
	out := map[string]any{"object": "list", "items": items, "due": len(due), "renewed": renewed}
	if listed != "" {
		out["listing"] = listed
	}
	if stopped != "" {
		out["stopped"] = stopped
	}
	if err := output.Value(cmd.OutOrStdout(), out); err != nil {
		return err
	}
	if failed > 0 || stopped != "" {
		return fmt.Errorf("%d of %d certificates due failed or were stopped", failed+skipped, len(due))
	}
	return nil
}

// certificatesDue lists issued certificates and keeps those 30 days or
// more past issue. listed says why the listing stopped early, if it did.
func certificatesDue(ctx context.Context, client *widar.Client, now time.Time) ([]map[string]any, string, error) {
	var due []map[string]any
	cursor := ""
	for page := 0; ; page++ {
		if page == maxCertificatePages {
			return due, fmt.Sprintf("stopped after %d pages; run it again for the rest", maxCertificatePages), nil
		}
		params := widar.Params{"state": "issued", "limit": 200}
		if cursor != "" {
			params["cursor"] = cursor
		}
		res, err := client.Request(ctx, "certificates.list", nil, params)
		if err != nil {
			return nil, "", err
		}
		var list struct {
			Items      []map[string]any `json:"items"`
			NextCursor *string          `json:"next_cursor"`
		}
		if err := json.Unmarshal(res.Body, &list); err != nil {
			return nil, "", fmt.Errorf("the certificate list is not JSON: %v", err)
		}
		for _, cert := range list.Items {
			if issued, ok := issuedAt(cert); ok && now.Sub(issued) >= renewAfter {
				due = append(due, cert)
			}
		}
		if list.NextCursor == nil || *list.NextCursor == "" || *list.NextCursor == cursor {
			return due, "", nil
		}
		cursor = *list.NextCursor
	}
}

// issuedAt is when a certificate was issued: its not_before, else its
// issued_at.
func issuedAt(cert map[string]any) (time.Time, bool) {
	for _, k := range []string{"not_before", "issued_at"} {
		if s, ok := cert[k].(string); ok {
			if t, err := time.Parse(time.RFC3339, s); err == nil {
				return t, true
			}
		}
	}
	return time.Time{}, false
}

// hsmKey reports whether the certificate's key is in the customer's HSM:
// its renewal is a new key made there, never one the CLI makes.
func hsmKey(cert map[string]any) bool { return cert["key_custody"] == hsm }

// hsmRenewal says how a certificate whose key is in an HSM is renewed.
const hsmRenewal = "make a new key there and renew with --csr, its request (and --attestation for Level 2)"

// readCSR makes --csr the request itself: as given when it is PEM; else
// the file it names, PEM or DER (sent as PEM); else, naming no file, as
// given when it is base64, which the API also reads.
func readCSR(values map[string]any) error {
	v, ok := values["csr"].(string)
	if !ok {
		return nil
	}
	if strings.Contains(v, "-----BEGIN") {
		values["csr"] = strings.TrimSpace(v)
		return nil
	}
	if _, err := os.Stat(v); err != nil {
		if errors.Is(err, os.ErrNotExist) && len(v) >= 100 && base64Text.MatchString(v) {
			return nil
		}
		return fmt.Errorf("%w: --csr is a certificate request in PEM, or the file holding one: cannot read %s", widar.ErrInvalidArgument, v)
	}
	data, err := readCapped(v, paramFileMax)
	if err != nil {
		return fmt.Errorf("%w: --csr: %v", widar.ErrInvalidArgument, err)
	}
	for rest := data; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if strings.HasSuffix(block.Type, "CERTIFICATE REQUEST") {
			values["csr"] = pemText(block.Type, block.Bytes)
			return nil
		}
	}
	if _, err := x509.ParseCertificateRequest(data); err == nil {
		values["csr"] = pemText("CERTIFICATE REQUEST", data)
		return nil
	}
	return fmt.Errorf("%w: --csr: %s holds no certificate request (PEM or DER)", widar.ErrInvalidArgument, v)
}

// base64Text is a request given as base64 rather than PEM.
var base64Text = regexp.MustCompile(`^[A-Za-z0-9+/=\s]+$`)

// managedKey reports whether widar keeps the certificate's key.
func managedKey(cert map[string]any) bool {
	if cert["managed_key"] == true {
		return true
	}
	switch cert["key_custody"] {
	case "widar", "widar_key_store", "key_store", "managed":
		return true
	}
	return false
}

func getCertificate(ctx context.Context, client *widar.Client, id string) (map[string]any, error) {
	res, err := client.Request(ctx, "certificates.get", []string{id}, nil)
	if err != nil {
		return nil, err
	}
	return res.Map()
}

// certificateDomain is the certificate's domain name: its domain field as
// a name, an object with a name, or a dom_ id looked up.
func certificateDomain(ctx context.Context, client *widar.Client, cert map[string]any) (string, error) {
	switch d := cert["domain"].(type) {
	case string:
		if d != "" {
			return domainName(ctx, client, d)
		}
	case map[string]any:
		if n, _ := d["name"].(string); n != "" {
			return hostname(n)
		}
	}
	id, _ := cert["id"].(string)
	return "", fmt.Errorf("certificate %s names no domain", id)
}

// domainName is a domain's name: as given, or looked up from a dom_ id.
func domainName(ctx context.Context, client *widar.Client, raw string) (string, error) {
	if !strings.HasPrefix(raw, "dom_") {
		return hostname(raw)
	}
	res, err := client.Request(ctx, "domains.get", []string{raw}, nil)
	if err != nil {
		return "", err
	}
	m, err := res.Map()
	if err != nil {
		return "", err
	}
	for _, k := range []string{"name", "domain"} {
		if n, _ := m[k].(string); n != "" {
			return hostname(n)
		}
	}
	return "", fmt.Errorf("domain %s answered no name", raw)
}

// hostname is a domain name checked strictly before it names anything on
// this machine: labels of letters, digits and hyphens, 1 to 63 characters
// each and never starting or ending with a hyphen, at least two, joined by
// dots, 253 characters in all; lower case. Anything else (a slash, a
// backslash, "..", a leading or trailing dot, a space) is refused.
func hostname(raw string) (string, error) {
	bad := func(why string) (string, error) {
		return "", fmt.Errorf("%w: %q is not a domain name: %s", widar.ErrInvalidArgument, raw, why)
	}
	name := strings.ToLower(raw)
	switch {
	case name == "":
		return bad("it is empty")
	case len(name) > 253:
		return bad("it is longer than 253 characters")
	case strings.HasPrefix(name, ".") || strings.HasSuffix(name, "."):
		return bad("it starts or ends with a dot")
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return bad("it needs at least two labels, such as example.com")
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return bad("each label is 1 to 63 characters")
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return bad("a label never starts or ends with a hyphen")
		}
		for _, r := range l {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return bad("only letters, digits, hyphens and dots")
			}
		}
	}
	return name, nil
}

// keyPathFor is <domain>.key in folder, for a checked domain name, and
// only when the cleaned path stays in that folder.
func keyPathFor(folder, domain string) (string, error) {
	name, err := hostname(domain)
	if err != nil {
		return "", err
	}
	path := filepath.Join(folder, name+".key")
	rel, err := filepath.Rel(filepath.Clean(folder), path)
	if err != nil || rel != name+".key" {
		return "", fmt.Errorf("%w: the key file for %q would not be in %s", widar.ErrInvalidArgument, domain, folder)
	}
	return path, nil
}

// notALink refuses a key file that is a symbolic link: a key is never
// written through one.
func notALink(path string) error {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symbolic link; a key is never written through one", path)
	}
	return nil
}

// loadOrMakeKey reads the private key in path, or makes an ECDSA P-384 key
// and writes it there with mode 0600, never over a file already there.
func loadOrMakeKey(path string) (crypto.Signer, bool, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		key, perr := parseKey(data)
		clear(data)
		if perr != nil {
			return nil, false, fmt.Errorf("%s holds no private key this CLI reads (%v); it is left as it is", path, perr)
		}
		return key, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, false, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, false, err
	}
	defer clear(der)
	if _, err := writeFile(path, bytes.NewReader(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), false, true); err != nil {
		return nil, false, err
	}
	return key, true, nil
}

// parseKey reads a PEM private key: PKCS #8, SEC 1 EC or PKCS #1 RSA.
func parseKey(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("not PEM")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if s, ok := k.(crypto.Signer); ok {
			return s, nil
		}
		return nil, fmt.Errorf("a key that cannot sign")
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	return nil, fmt.Errorf("not a private key")
}

// csrFor is a PKCS#10 request in PEM for the domain, as its common name
// and its DNS name, signed with the key.
func csrFor(key crypto.Signer, domain string) (string, error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: domain},
		DNSNames: []string{domain},
	}, key)
	if err != nil {
		return "", fmt.Errorf("could not make the certificate request: %v", err)
	}
	return pemText("CERTIFICATE REQUEST", der), nil
}

// pemText is der in PEM, from its BEGIN line to its END line: the form
// the API's schema writes, with no line after it.
func pemText(kind string, der []byte) string {
	return strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})))
}
