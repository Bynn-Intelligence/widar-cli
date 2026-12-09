package dynamic_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Bynn-Intelligence/widar-cli/internal/cmd"
)

// `widar credit buy` prints the 402's challenges as its answer, then
// settles with --credential, sent as Payment-Authorization, and prints the
// credit and the receipt header.
func TestCreditIsBoughtWithAMachinePayment(t *testing.T) {
	var sent struct {
		authorization, credential, signature string
		body                                 map[string]any
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/credit" {
			http.NotFound(w, r)
			return
		}
		sent.authorization = r.Header.Get("Authorization")
		sent.credential = r.Header.Get("Payment-Authorization")
		sent.signature = r.Header.Get("PAYMENT-SIGNATURE")
		sent.body = nil
		_ = json.NewDecoder(r.Body).Decode(&sent.body)
		switch sent.credential {
		case "":
			w.Header().Add("WWW-Authenticate", `Payment id="a", method="stripe"`)
			w.Header().Add("WWW-Authenticate", `Payment id="b", method="tempo"`)
			w.Header().Set("PAYMENT-REQUIRED", "eyJ4NDAyVmVyc2lvbiI6Mn0")
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusPaymentRequired)
			_, _ = w.Write([]byte(`{"status":402,"error_type":"payment_required"}`))
		case "Payment bad":
			w.Header().Add("WWW-Authenticate", `Payment id="c", method="stripe"`)
			w.WriteHeader(http.StatusPaymentRequired)
			_, _ = w.Write([]byte(`{"status":402,"error_type":"malformed_credential"}`))
		default:
			w.Header().Set("Payment-Receipt", "eyJzdGF0dXMiOiJzdWNjZXNzIn0")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"workspace_id":"ws_1","credit":{"added_micros":20000000},"receipt":{"id":"rcp_1"}}`))
		}
	}))
	defer srv.Close()

	out, err := run(t, srv.URL, "credit", "buy", "--amount", "20.00")
	if err != nil {
		t.Fatalf("the offer is the answer: %v", err)
	}
	var offer struct {
		Status          int      `json:"status"`
		Challenges      []string `json:"challenges"`
		PaymentRequired string   `json:"payment_required"`
	}
	if err := json.Unmarshal([]byte(out), &offer); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if offer.Status != 402 || len(offer.Challenges) != 2 || offer.PaymentRequired == "" {
		t.Fatalf("offer %+v", offer)
	}
	if sent.body["amount"] != "20.00" || sent.authorization == "" {
		t.Fatalf("sent %+v", sent)
	}

	out, err = run(t, srv.URL, "credit", "buy", "--credential", "Payment ok")
	if err != nil {
		t.Fatal(err)
	}
	var paid struct {
		Status         int             `json:"status"`
		PaymentReceipt string          `json:"payment_receipt"`
		Body           json.RawMessage `json:"body"`
	}
	if err := json.Unmarshal([]byte(out), &paid); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if paid.Status != 200 || paid.PaymentReceipt == "" || len(paid.Body) == 0 || sent.credential != "Payment ok" {
		t.Fatalf("paid %+v, sent %+v", paid, sent)
	}

	// A credential refused is the command's error, with the fresh challenges printed.
	if _, err := run(t, srv.URL, "credit", "buy", "--credential", "bad"); err == nil {
		t.Fatal("a refused credential was not an error")
	}
	if _, err := run(t, srv.URL, "credit", "buy", "--credential", "x", "--payment-signature", "y"); err == nil {
		t.Fatal("both credentials were sent")
	}
}

// runIn is run with stdin.
func runIn(t *testing.T, base, stdin string, args ...string) (string, error) {
	t.Helper()
	t.Setenv("WIDAR_API_KEY", "wd_test_"+strings.Repeat("0123456789abcdef", 4))
	t.Setenv("WIDAR_BASE_URL", base)
	t.Setenv("WIDAR_NO_KEYCHAIN", "1")
	t.Setenv("WIDAR_NO_SYNC", "1")
	root, err := cmd.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(io.Discard)
	root.SetIn(strings.NewReader(stdin))
	root.SetArgs(cmd.Args(root, args))
	err = root.Execute()
	return out.String(), err
}

// A payment's credential stays off the command line: `--credential -`
// reads it from stdin, and WIDAR_PAYMENT_CREDENTIAL (or
// WIDAR_PAYMENT_SIGNATURE) gives it without the flag; the flag wins
// over the environment.
func TestACredentialIsReadFromStdinOrTheEnvironment(t *testing.T) {
	var credential, signature string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		credential = r.Header.Get("Payment-Authorization")
		signature = r.Header.Get("PAYMENT-SIGNATURE")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"credit_purchase","workspace_id":"ws_1"}`))
	}))
	defer srv.Close()

	if _, err := runIn(t, srv.URL, "Payment from-stdin\n", "credit", "buy", "--credential", "-"); err != nil {
		t.Fatal(err)
	}
	if credential != "Payment from-stdin" {
		t.Fatalf("stdin: sent %q", credential)
	}
	if _, err := runIn(t, srv.URL, "", "credit", "buy", "--credential", "-"); err == nil {
		t.Fatal("an empty stdin was sent as a credential")
	}

	t.Setenv("WIDAR_PAYMENT_CREDENTIAL", "from-env")
	if _, err := runIn(t, srv.URL, "", "credit", "buy"); err != nil {
		t.Fatal(err)
	}
	if credential != "Payment from-env" {
		t.Fatalf("environment: sent %q", credential)
	}
	if _, err := runIn(t, srv.URL, "", "credit", "buy", "--credential", "Payment flag"); err != nil {
		t.Fatal(err)
	}
	if credential != "Payment flag" {
		t.Fatalf("the flag did not win: sent %q", credential)
	}
	t.Setenv("WIDAR_PAYMENT_CREDENTIAL", "")

	t.Setenv("WIDAR_PAYMENT_SIGNATURE", "eyJwYXlsb2FkIjp7fX0")
	if _, err := runIn(t, srv.URL, "", "credit", "buy"); err != nil {
		t.Fatal(err)
	}
	if signature != "eyJwYXlsb2FkIjp7fX0" || credential != "" {
		t.Fatalf("signature from the environment: sent %q, %q", signature, credential)
	}
}
