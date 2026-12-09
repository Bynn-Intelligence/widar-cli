package dynamic_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A key's daily spend cap is given as the amount alone, as the usage
// says, and sent as the {"usd": n} the API takes; none removes it.
func TestASpendCapIsGivenAsTheAmountAlone(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body = nil
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"api_key","id":"key_1"}`))
	}))
	defer srv.Close()
	if _, err := run(t, srv.URL, "keys", "update", "key_1", "--daily-spend-cap", "2.5"); err != nil {
		t.Fatal(err)
	}
	cap, _ := body["daily_spend_cap"].(map[string]any)
	if cap["usd"] != 2.5 || len(cap) != 1 {
		t.Fatalf("body %v", body)
	}
	if _, err := run(t, srv.URL, "keys", "update", "key_1", "--daily-spend-cap", "none"); err != nil {
		t.Fatal(err)
	}
	if v, sent := body["daily_spend_cap"]; !sent || v != nil {
		t.Fatalf("body %v", body)
	}
	if _, err := run(t, srv.URL, "keys", "update", "key_1", "--daily-spend-cap", "lots"); err == nil {
		t.Fatal("an amount that is not a number was sent")
	}
	// Sent as written, never through a float: the API refuses
	// a third decimal rather than a double rounding it onto a cent.
	var raw []byte
	exact := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"api_key","id":"key_1"}`))
	}))
	defer exact.Close()
	if _, err := run(t, exact.URL, "keys", "update", "key_1", "--daily-spend-cap", "0.0100000000000000001"); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"usd":0.0100000000000000001`)) {
		t.Fatalf("body %s", raw)
	}
	for _, bad := range []string{"1e2", "-1", " 2.5", "2,50"} {
		if _, err := run(t, exact.URL, "keys", "update", "key_1", "--daily-spend-cap", bad); err == nil {
			t.Fatalf("%q was sent", bad)
		}
	}
}

// The cap's flag says what it takes: an amount in dollars (never JSON)
// or none, which removes the cap.
func TestTheSpendCapFlagSaysWhatItTakes(t *testing.T) {
	out, err := run(t, "http://127.0.0.1:1", "keys", "update", "--help")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "--daily-spend-cap ") {
			found = true
			if !strings.Contains(line, "usd|none") || strings.Contains(strings.ToLower(line), "json") {
				t.Fatalf("help: %q", line)
			}
		}
	}
	if !found {
		t.Fatalf("help: %s", out)
	}
}

// A receipt is saved as its PDF where --output says: the CLI asks for the
// file itself, never the JSON that carries it in base64.
func TestAReceiptIsSavedAsItsPDF(t *testing.T) {
	pdf := []byte("%PDF-1.7 a receipt")
	var accept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accept = r.Header.Get("Accept")
		if accept != "application/pdf" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"receipt_file","content_base64":"JVBERg=="}`))
			return
		}
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", `attachment; filename="WD-100000.pdf"`)
		_, _ = w.Write(pdf)
	}))
	defer srv.Close()
	target := filepath.Join(t.TempDir(), "receipt.pdf")
	if _, err := run(t, srv.URL, "receipts", "download", "rcp_1", "--output", target); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(saved, pdf) || accept != "application/pdf" {
		t.Fatalf("saved %q (%v), accept %q", saved, err, accept)
	}
}
