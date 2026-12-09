package dynamic_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/pflag"

	"github.com/Bynn-Intelligence/widar-cli/internal/cmd"
)

// createBody is POST /v1/certificates's body as the API reads it
// (its certificate request body): unknown fields
// refused, the assurance level a whole number.
type createBody struct {
	Kind           *string          `json:"kind"`
	System         *string          `json:"system"`
	Domain         *string          `json:"domain"`
	LegalEntity    *string          `json:"legal_entity"`
	AssuranceLevel *int64           `json:"assurance_level"`
	CSR            *string          `json:"csr"`
	KeyCustody     *string          `json:"key_custody"`
	KeyLocation    *string          `json:"key_location"`
	Attestation    *attestationBody `json:"attestation"`
	AcceptLevel1   *bool            `json:"accept_level_1"`
}

// attestationBody is Level 2's evidence as the API reads it: unknown fields
// refused.
type attestationBody struct {
	Format   string `json:"format"`
	Evidence string `json:"evidence"`
	Nonce    string `json:"nonce"`
	Platform *struct {
		Format   string `json:"format"`
		Evidence string `json:"evidence"`
	} `json:"platform"`
}

// certificateAPI is a stand-in for the certificate routes that reads a
// request's body the way the API does, refusing what it refuses, and keeps
// each body it took.
func certificateAPI(t *testing.T) (*httptest.Server, func() []createBody, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var bodies []createBody
	var routes []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		routes = append(routes, r.Method+" "+r.URL.Path)
		mu.Unlock()
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		var b createBody
		if err := d.Decode(&b); err != nil {
			jsonAnswer(w, 400, `{"error":{"code":"invalid_request","message":"`+strings.ReplaceAll(err.Error(), `"`, `'`)+`"}}`)
			return
		}
		mu.Lock()
		bodies = append(bodies, b)
		mu.Unlock()
		jsonAnswer(w, 201, `{"object":"certificate","id":"crt_1","state":"pending"}`)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []createBody {
			mu.Lock()
			defer mu.Unlock()
			return append([]createBody{}, bodies...)
		}, func() []string {
			mu.Lock()
			defer mu.Unlock()
			return append([]string{}, routes...)
		}
}

// aCSR is a certificate signing request for domain, in PEM and in DER.
func aCSR(t *testing.T, domain string) (string, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: domain}, DNSNames: []string{domain}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))), der
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// The docs' certificate requests reach the API in the form it reads: the
// assurance level a number (1 or 2), never the text "1" or level_1, which
// it refuses.
func TestTheDocsCertificateRequestsSendTheLevelAsANumber(t *testing.T) {
	dir := inDir(t)
	srv, bodies, _ := certificateAPI(t)
	if out, err := run(t, srv.URL, "certificates", "request", "sys_7Yc3mVq8KtRb", "--domain", "voice.lumenlabs.example", "--assurance-level", "1"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	b := bodies()
	if len(b) != 1 || b[0].AssuranceLevel == nil || *b[0].AssuranceLevel != 1 || str(b[0].System) != "sys_7Yc3mVq8KtRb" || !strings.HasPrefix(str(b[0].CSR), "-----BEGIN CERTIFICATE REQUEST-----") {
		t.Fatalf("sent %+v", b)
	}
	if _, err := os.Stat(dir + "/voice.lumenlabs.example.key"); err != nil {
		t.Fatalf("the key was not made here: %v", err)
	}
	// Level 2: a key in the customer's HSM, its request and its proof
	csr, _ := aCSR(t, "image.lumenlabs.example")
	attestation := `{"format":"AWS_NitroEnclaveAttestation","evidence":"hEShATgioFkRbqlp","nonce":"9f3c1a7e5b2d48f0c6e1a9b3d7f25c80e4a6b1d9c3f7e2a5b8d0c4f6a1e3b7d9"}`
	if out, err := run(t, srv.URL, "certificates", "request", "sys_4kT9qWm2RbXe", "--domain", "image.lumenlabs.example", "--assurance-level", "2", "--key-location", "customer_hsm", "--csr", csr, "--attestation", attestation); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	b = bodies()
	if len(b) != 2 || b[1].AssuranceLevel == nil || *b[1].AssuranceLevel != 2 || str(b[1].KeyLocation) != "customer_hsm" || str(b[1].CSR) != csr || b[1].Attestation == nil || b[1].Attestation.Format != "AWS_NitroEnclaveAttestation" {
		t.Fatalf("sent %+v", b[1])
	}
	if _, err := os.Stat(dir + "/image.lumenlabs.example.key"); err == nil {
		t.Fatal("a key was made here for a key in the customer's HSM")
	}
	// the JSON type itself, as the API's deny_unknown_fields body sees it
	srv2, got := recorder(t, nil)
	if _, err := run(t, srv2.URL, "certificates", "request", "sys_1", "--domain", "voice.lumenlabs.example", "--assurance-level", "1"); err != nil {
		t.Fatal(err)
	}
	if level, ok := got()[0].body["assurance_level"].(float64); !ok || level != 1 {
		t.Fatalf("assurance_level sent as %T %v, want the number 1", got()[0].body["assurance_level"], got()[0].body["assurance_level"])
	}
}

// A key widar keeps is asked for with key_location widar_key_store: no key
// made here, no request; --managed-key (the SDKs' word) is sent so too.
func TestAKeyWidarKeepsIsAskedForWithItsKeyLocation(t *testing.T) {
	dir := inDir(t)
	srv, bodies, _ := certificateAPI(t)
	for _, args := range [][]string{
		{"certificates", "request", "sys_1", "--domain", "d.example", "--key-location", "widar_key_store"},
		{"certificates", "request", "--system", "sys_1", "--domain", "d.example", "--managed-key"},
	} {
		if out, err := run(t, srv.URL, args...); err != nil {
			t.Fatalf("%v: %v: %s", args, err, out)
		}
	}
	b := bodies()
	if len(b) != 2 {
		t.Fatalf("sent %+v", b)
	}
	for _, x := range b {
		if str(x.KeyLocation) != "widar_key_store" || x.CSR != nil || str(x.System) != "sys_1" {
			t.Fatalf("sent %+v", x)
		}
	}
	if _, err := os.Stat(dir + "/d.example.key"); err == nil {
		t.Fatal("a key was made here for a key widar keeps")
	}
	// what the API would refuse, refused here, and nothing sent
	csr, _ := aCSR(t, "d.example")
	for _, args := range [][]string{
		{"certificates", "request", "sys_1", "--domain", "d.example", "--key-location", "widar_key_store", "--csr", csr},
		{"certificates", "request", "sys_1", "--domain", "d.example", "--managed-key", "--key-location", "customer_hsm", "--csr", csr},
		{"certificates", "request", "sys_1", "--domain", "d.example", "--key-location", "customer_hsm"},
		{"certificates", "request", "sys_1", "--domain", "d.example", "--assurance-level", "2"},
		{"certificates", "request", "sys_1", "--domain", "d.example", "--attestation", `{"format":"AWS_NitroEnclaveAttestation","evidence":"e","nonce":"n"}`},
	} {
		if _, err := run(t, srv.URL, args...); err == nil {
			t.Errorf("%v was not refused", args)
		}
	}
	if len(bodies()) != 2 {
		t.Fatalf("a refused request was sent: %+v", bodies())
	}
	if _, err := os.Stat(dir + "/d.example.key"); err == nil {
		t.Fatal("a key was made here for a key in an HSM")
	}
}

// --csr takes the request's PEM, or the file holding it, PEM or DER.
func TestTheCSRIsReadFromItsFile(t *testing.T) {
	inDir(t)
	csr, der := aCSR(t, "lumenlabs.example")
	if err := os.WriteFile("lumen-docs.csr.pem", []byte(csr), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("lumen-docs.csr", der, 0o600); err != nil {
		t.Fatal(err)
	}
	srv, bodies, routes := certificateAPI(t)
	if out, err := run(t, srv.URL, "certificates", "request", "sys_6Dq2xLr9WnKe", "--domain", "lumenlabs.example", "--kind", "pdf_signing", "--csr", "lumen-docs.csr.pem"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if _, err := run(t, srv.URL, "certificates", "request", "sys_6Dq2xLr9WnKe", "--domain", "lumenlabs.example", "--csr", "lumen-docs.csr"); err != nil {
		t.Fatal(err)
	}
	b := bodies()
	if len(b) != 2 || str(b[0].CSR) != csr || str(b[0].Kind) != "pdf_signing" || str(b[1].CSR) != csr {
		t.Fatalf("sent %+v", b)
	}
	// a renewal's request, read the same way, sent at once
	if _, err := run(t, srv.URL, "certificates", "renew", "crt_1Rw6mYb3QsNa", "--csr", "lumen-docs.csr.pem"); err != nil {
		t.Fatal(err)
	}
	r := routes()
	if b = bodies(); len(b) != 3 || str(b[2].CSR) != csr || r[len(r)-1] != "POST /v1/certificates/crt_1Rw6mYb3QsNa/renew" {
		t.Fatalf("sent %v %+v", r, b)
	}
	// a name that is no file, and no request, is refused here
	if _, err := run(t, srv.URL, "certificates", "request", "sys_1", "--domain", "lumenlabs.example", "--csr", "missing.csr"); err == nil {
		t.Fatal("a missing request file was not refused")
	}
	if err := os.WriteFile("notes.txt", []byte("not a request"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, srv.URL, "certificates", "renew", "crt_1", "--csr", "notes.txt"); err == nil {
		t.Fatal("a file holding no request was not refused")
	}
	if len(routes()) != 3 {
		t.Fatalf("a refused request was sent: %v", routes())
	}
}

// The help of a parameter both registries name says the form the API
// takes: the docs' <1|2>, never level_1, and no value name taken from a
// back-quoted word.
func TestTheHelpSaysTheFormTheAPITakes(t *testing.T) {
	root, err := cmd.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := root.Find([]string{"certificates", "request"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(c.Example, "level_1") || strings.Contains(c.Flags().Lookup("assurance-level").Usage, "level_1") || !strings.Contains(c.Example, "--assurance-level <1|2>") {
		t.Fatalf("the help names level_1:\n%s\n%s", c.Example, c.Flags().Lookup("assurance-level").Usage)
	}
	for _, words := range [][]string{{"certificates", "request"}, {"certificates", "renew"}} {
		c, _, _ := root.Find(words)
		c.Flags().VisitAll(func(f *pflag.Flag) {
			if name, _ := pflag.UnquoteUsage(f); strings.Contains(f.Usage, "`") || name == "widar_key_store" || name == "true" || name == "1" {
				t.Errorf("%v --%s: value name %q from %q", words, f.Name, name, f.Usage)
			}
		})
	}
}

// Where one registry takes JSON and the other text or a list, and the API
// both, the flag takes both: JSON text as JSON, any other in the other form.
func TestAFlagTakesTextOrJSONWhereTheAPITakesBoth(t *testing.T) {
	c := callOnce(t, "legal-entity", "update", "--address", "Keizersgracht 1, 1015 CJ Amsterdam")
	if c.method != "PATCH" || c.path != "/v1/legal_entity" || c.body["address"] != "Keizersgracht 1, 1015 CJ Amsterdam" {
		t.Fatalf("sent %s %s %v", c.method, c.path, c.body)
	}
	c = callOnce(t, "legal-entity", "update", "--address", `{"street":"Keizersgracht 1","city":"Amsterdam","postal_code":"1015 CJ"}`)
	if a, ok := c.body["address"].(map[string]any); !ok || a["city"] != "Amsterdam" {
		t.Fatalf("sent %v", c.body)
	}
	c = callOnce(t, "trust-page", "update", "--documents", "summary,article50_california")
	if d, ok := c.body["documents"].([]any); !ok || len(d) != 2 || d[1] != "article50_california" {
		t.Fatalf("sent %v", c.body)
	}
	c = callOnce(t, "trust-page", "update", "--documents", `[{"evidence_pack_id":"evp_1","view":"full"}]`)
	if d, ok := c.body["documents"].([]any); !ok || len(d) != 1 || d[0].(map[string]any)["view"] != "full" {
		t.Fatalf("sent %v", c.body)
	}
	c = callOnce(t, "policies", "compare", "sys_1", "--from", "1", "--to", "2")
	if c.path != "/v1/systems/sys_1/policies/compare" || c.query.Get("from") != "1" || c.query.Get("to") != "2" {
		t.Fatalf("sent %s %s", c.path, c.query)
	}
}

// A logo is the file named, sent as the data URL the API takes; a file of
// another type is refused here, and none removes the logo.
func TestALogoIsSentAsADataURL(t *testing.T) {
	inDir(t)
	png := []byte("\x89PNG\r\n\x1a\n a logo")
	svg := []byte(`<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"/>`)
	for name, data := range map[string][]byte{"logo.png": png, "logo.svg": svg, "logo.jpg": []byte("\xff\xd8\xff a photo")} {
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := callOnce(t, "partner-brand", "update", "--logo", "logo.png", "--name", "Lumen Labs")
	if c.method != "PATCH" || c.path != "/v1/partner/brand" || c.body["logo"] != "data:image/png;base64,"+base64.StdEncoding.EncodeToString(png) {
		t.Fatalf("sent %s %s %v", c.method, c.path, c.body)
	}
	c = callOnce(t, "member-listing", "update", "--logo", "logo.svg")
	if c.path != "/v1/member_listing" || c.body["logo"] != "data:image/svg+xml;base64,"+base64.StdEncoding.EncodeToString(svg) {
		t.Fatalf("sent %s %v", c.path, c.body)
	}
	c = callOnce(t, "member-listing", "update", "--logo", "none")
	if v, has := c.body["logo"]; !has || v != nil {
		t.Fatalf("sent %v", c.body)
	}
	srv, got := recorder(t, nil)
	if _, err := run(t, srv.URL, "partner-brand", "update", "--logo", "logo.jpg"); err == nil || len(got()) != 0 {
		t.Fatalf("a JPEG logo was sent (%v)", err)
	}
}

// A file the docs' form reads into a parameter is read only up to a bound.
func TestAFileReadIntoAParameterIsBounded(t *testing.T) {
	inDir(t)
	f, err := os.Create("huge.txt")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(5 << 20); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	srv, got := recorder(t, nil)
	if _, err := run(t, srv.URL, "classifications", "create", "huge.txt", "--system-id", "sys_1"); err == nil || len(got()) != 0 {
		t.Fatalf("a 5 MB file was read and sent (%v)", err)
	}
}

// Words under a group that name none of its commands are an error, not
// the group's help with success.
func TestAnUnknownCommandUnderAGroupIsAnError(t *testing.T) {
	root, err := cmd.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.UnknownCommand(root, []string{"timestamps", "creat", "x"}); err == nil || !strings.Contains(err.Error(), `"creat"`) {
		t.Fatalf("got %v", err)
	}
	for _, args := range [][]string{{"timestamps"}, {"timestamps", "--help"}, {"timestamps", "create", "--help"}, {"alerts", "list"}} {
		if err := cmd.UnknownCommand(root, args); err != nil {
			t.Errorf("%v: %v", args, err)
		}
	}
}

// A text flag the docs write as --flag <file> reads the file it names:
// its text, or its bytes in base64 when they are not text.
func TestAFlagTheDocsWriteAsAFileReadsIt(t *testing.T) {
	inDir(t)
	keyJSON := `{"name":"projects/lumen/locations/eu/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"}`
	nitro := []byte{0x84, 0x44, 0xa1, 0x01, 0x38, 0x22, 0xff, 0xfe}
	if err := os.WriteFile("key-attestation.json", []byte(keyJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("nitro.cbor", nitro, 0o600); err != nil {
		t.Fatal(err)
	}
	nonce := strings.Repeat("9f", 32)
	c := callOnce(t, "attestations", "create", "--format", "GoogleCloud_CloudHSMKeyAttestation", "--evidence", "key-attestation.json", "--nonce", nonce)
	if c.method != "POST" || c.path != "/v1/certificates/attestations" || c.body["evidence"] != keyJSON || c.body["nonce"] != nonce {
		t.Fatalf("sent %s %s %v", c.method, c.path, c.body)
	}
	c = callOnce(t, "attestations", "create", "--format", "AWS_NitroEnclaveAttestation", "--evidence", "nitro.cbor", "--nonce", nonce)
	if c.body["evidence"] != base64.StdEncoding.EncodeToString(nitro) {
		t.Fatalf("sent %v", c.body)
	}
	// a value that names no file is the evidence itself
	c = callOnce(t, "attestations", "create", "--format", "AWS_NitroEnclaveAttestation", "--evidence", "hEShATgioFkRbqlp", "--nonce", nonce)
	if c.body["evidence"] != "hEShATgioFkRbqlp" {
		t.Fatalf("sent %v", c.body)
	}
}
