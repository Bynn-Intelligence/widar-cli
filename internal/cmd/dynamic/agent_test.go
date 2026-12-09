package dynamic_test

// An agent's start with no person: sign_up's idempotency_key is the
// Idempotency-Key header its entry names, never a body field the API
// refuses as unknown, whether it comes from the flag or from --data.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSignUpSendsItsIdempotencyKeyAsTheHeader(t *testing.T) {
	cases := map[string][]string{
		"flag": {"signup", "--email", "agent@agents.example.com", "--workspace-name", "Agent run", "--country", "GB", "--idempotency-key", "signup-once"},
		"data": {"signup", "--data", `{"email":"agent@agents.example.com","workspace_name":"Agent run","country":"GB","idempotency_key":"signup-once"}`},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			var header string
			var body map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				header = r.Header.Get("Idempotency-Key")
				raw, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(raw, &body)
				jsonAnswer(w, 201, `{"object":"signup","id":"sgn_1"}`)
			}))
			defer srv.Close()
			if _, err := run(t, srv.URL, args...); err != nil {
				t.Fatal(err)
			}
			if header != "signup-once" {
				t.Fatalf("Idempotency-Key was %q", header)
			}
			if _, sent := body["idempotency_key"]; sent || body["email"] != "agent@agents.example.com" || body["country"] != "GB" {
				t.Fatalf("the body was %v", body)
			}
		})
	}
}
