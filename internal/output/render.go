// Package output writes what the API answered: JSON, indented, exactly the
// fields and numbers the API sent, so an agent or a script reads it as the
// API's own answer.
package output

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"

	widar "github.com/Bynn-Intelligence/widar-go"
	"golang.org/x/term"
)

// IsTTY reports whether stdout is a terminal.
func IsTTY() bool { return term.IsTerminal(int(os.Stdout.Fd())) }

// JSON writes raw JSON indented, keeping its key order and numbers.
func JSON(w io.Writer, raw []byte) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = []byte("null")
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		_, err = w.Write(raw)
		return err
	}
	buf.WriteByte('\n')
	_, err := w.Write(buf.Bytes())
	return err
}

// Value writes any value as indented JSON.
func Value(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return JSON(w, b)
}

// Error writes an API error as the API's own envelope on stdout, with its
// status and request id, and one line on stderr for a person.
func Error(stdout, stderr io.Writer, err error) {
	var e *widar.Error
	if ok := asError(err, &e); ok {
		body := map[string]any{"error": map[string]any{
			"type": e.Kind.String(), "status": nonZero(e.Status), "code": nonEmpty(e.Code), "message": e.Message,
			"request_id": nonEmpty(e.RequestID), "doc_url": nonEmpty(e.DocURL), "issues": e.Issues, "details": e.Details,
		}}
		_ = Value(stdout, body)
	}
	fmt.Fprintln(stderr, "Error:", err.Error())
}

func nonZero(n int) any {
	if n == 0 {
		return nil
	}
	return n
}

func nonEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}
