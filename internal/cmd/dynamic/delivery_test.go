package dynamic_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

// A marking with its credential delivered as a file of its own saves the
// marked file and, beside it, the .c2pa file the API keeps for it.
func TestAnExternalCredentialIsSavedBesideTheMarkedFile(t *testing.T) {
	inDir(t)
	doc := []byte("PK\x03\x04 a document")
	if err := os.WriteFile("report.docx", doc, 0o600); err != nil {
		t.Fatal(err)
	}
	var marked *http.Request
	var manifestPath, manifestAccept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			manifestPath, manifestAccept = r.URL.Path, r.Header.Get("Accept")
			w.Header().Set("Content-Type", "application/c2pa")
			_, _ = w.Write([]byte("c2pa store"))
			return
		}
		marked = r
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", r.Header.Get("Content-Type"))
		w.Header().Set("Widar-Mark-Id", "mrk_1")
		w.Header().Set("Widar-Manifest-Id", "mft_1")
		w.Header().Set("Widar-Delivery", "external")
		w.Header().Set("Widar-Watermark", "skipped")
		w.Header().Set("Widar-Watermark-Reason", "credential_only")
		w.WriteHeader(201)
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	out, err := run(t, srv.URL, "markings", "create", "report.docx", "--system", "sys_1", "--delivery", "external")
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if marked.URL.Query().Get("delivery") != "external" || marked.Header.Get("Content-Type") != "application/vnd.openxmlformats-officedocument.wordprocessingml.document" {
		t.Fatalf("sent %s as %q", marked.URL, marked.Header.Get("Content-Type"))
	}
	if manifestPath != "/v1/manifests/mft_1/c2pa" || manifestAccept != "application/c2pa" {
		t.Fatalf("fetched %s (%s)", manifestPath, manifestAccept)
	}
	var printed map[string]any
	if err := json.Unmarshal([]byte(out), &printed); err != nil {
		t.Fatalf("printed %q", out)
	}
	if printed["saved"] != "report.marked.docx" || printed["manifest_saved"] != "report.marked.c2pa" || printed["delivery"] != "external" || printed["watermark"] != "skipped" || printed["watermark_reason"] != "credential_only" {
		t.Fatalf("printed %v", printed)
	}
	store, err := os.ReadFile("report.marked.c2pa")
	if err != nil || !bytes.Equal(store, []byte("c2pa store")) {
		t.Fatalf("saved %q (%v)", store, err)
	}
}

// A long file uploaded with purpose marking is marked by naming the
// upload: no body is sent, the parameters go in the query, and the job is
// printed.
func TestALongFileIsMarkedByItsUpload(t *testing.T) {
	inDir(t)
	var got *http.Request
	var sent []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		sent, _ = io.ReadAll(r.Body)
		jsonAnswer(w, 202, `{"object":"marking_job","id":"mjb_1","state":"queued"}`)
	}))
	defer srv.Close()
	out, err := run(t, srv.URL, "markings", "create", "--system", "sys_1", "--upload", "upl_0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got.URL.Query().Get("upload") != "upl_0123456789abcdef0123456789abcdef" || got.URL.Query().Get("system") != "sys_1" || len(sent) != 0 {
		t.Fatalf("sent %s with %q", got.URL, sent)
	}
	if !bytes.Contains([]byte(out), []byte("mjb_1")) {
		t.Fatalf("printed %q", out)
	}
	if _, err := run(t, srv.URL, "markings", "create", "--system", "sys_1"); err == nil {
		t.Fatal("a marking with no file and no upload must be refused here")
	}
}
