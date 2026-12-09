package dynamic

// Files a command reads or writes beside the API's own parameters:
//
//   - an entry whose data comes from a file named by --file (routes
//     import sends the file's text as data), and
//   - a file a command saves (a download, a marked file), written through
//     a file beside it renamed once whole, never over a file already there
//     unless --output names it.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	widar "github.com/Bynn-Intelligence/widar-go"
	"github.com/spf13/cobra"

	"github.com/Bynn-Intelligence/widar-cli/internal/output"
	"github.com/Bynn-Intelligence/widar-cli/internal/spec"
)

// fileFlag reports whether the entry reads its data from --file.
func fileFlag(e *spec.Entry) bool { return e.HasLocalFlag("file") }

// hasOutput reports whether the entry saves a file where --output says.
func hasOutput(e *spec.Entry) bool { return e.HasLocalFlag("output") }

// readFileFlag fills the entry's data parameter from its --file: the
// file's text whole when data is text, else the file's JSON. A format
// parameter not given is the file's extension when the entry takes it
// (csv or json). The file is never changed; what it holds is the API's to
// judge. Without --file the data comes from --data or the flags.
func readFileFlag(cmd *cobra.Command, e *spec.Entry, values map[string]any) error {
	path, _ := cmd.Flags().GetString("file")
	if path == "" {
		// the data given otherwise: --data, or the file the docs' form
		// read as content (routes import <file>)
		for _, name := range []string{"data", "content"} {
			if _, given := values[name]; given {
				return nil
			}
		}
		return fmt.Errorf("%w: --file is required: the file to read (or give data with --data)", widar.ErrInvalidArgument)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("%w: cannot read %s: %v", widar.ErrInvalidArgument, path, err)
	}
	var props map[string]*spec.Schema
	if e.Params != nil {
		props = e.Params.Properties
	}
	if f := props["format"]; f != nil {
		if _, given := values["format"]; !given {
			ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(path)), ".")
			for _, v := range f.Enum {
				if fmt.Sprint(v) == ext {
					values["format"] = ext
				}
			}
		}
	}
	if s := props["data"]; s == nil || s.Kind() == "string" {
		values["data"] = string(data)
		return nil
	}
	v, err := decodeJSON(data)
	if err != nil {
		return fmt.Errorf("%w: %s is not JSON: %v", widar.ErrInvalidArgument, path, err)
	}
	values["data"] = v
	return nil
}

// paramFileMax is the most a file read into a parameter may hold (a text
// to classify, routes to import, a logo, a certificate request): far over
// what the API takes in a JSON body, and never a whole disk read into
// memory.
const paramFileMax = 4 << 20

// readCapped reads a file of at most max bytes whole; a larger one is
// refused before it is read.
func readCapped(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %v", path, err)
	}
	defer f.Close()
	tooLarge := func(n int64) error {
		return fmt.Errorf("%s is %s; a file read into a parameter is at most %s", path, sizeWords(n), sizeWords(max))
	}
	if st, err := f.Stat(); err == nil && st.Mode().IsRegular() && st.Size() > max {
		return nil, tooLarge(st.Size())
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %v", path, err)
	}
	if int64(len(data)) > max {
		return nil, tooLarge(int64(len(data)))
	}
	return data, nil
}

func decodeJSON(data []byte) (any, error) {
	var v any
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// writeFile writes r to target through a new file beside it with a
// random name (made exclusively, mode 0600), synced and then moved over
// the target, so a partial file is never left as if whole and no file of
// a known name is ever followed. With replace false a file already at
// target is never replaced. With secret true (key material) a target that
// is a symbolic link is refused. It answers the bytes written.
func writeFile(target string, r io.Reader, replace, secret bool) (int64, error) {
	already := fmt.Errorf("%s is already here; pass --output to choose where to save", target)
	exists := func() error {
		if _, err := os.Lstat(target); err == nil {
			return already
		}
		return nil
	}
	link := func() error {
		if fi, err := os.Lstat(target); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symbolic link; a key is never written through one", target)
		}
		return nil
	}
	if !replace {
		if err := exists(); err != nil {
			return 0, err
		}
	}
	if secret {
		if err := link(); err != nil {
			return 0, err
		}
	}
	f, err := os.CreateTemp(filepath.Dir(target), "."+filepath.Base(target)+".*.part")
	if err != nil {
		return 0, errors.Join(fmt.Errorf("could not save %s", target), err)
	}
	part := f.Name()
	n, err := io.Copy(f, r)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && secret {
		err = link()
	}
	switch {
	case err != nil:
	case replace:
		err = os.Rename(part, target)
	default:
		// a hard link never replaces a file made here meanwhile; where
		// the file system has none, it is checked again, then moved
		if lerr := os.Link(part, target); errors.Is(lerr, os.ErrExist) {
			err = already
		} else if lerr != nil {
			if err = exists(); err == nil {
				err = os.Rename(part, target)
			}
		}
	}
	_ = os.Remove(part) // gone after a rename; after a link or an error, removed here
	if err != nil {
		return 0, errors.Join(fmt.Errorf("could not save %s", target), err)
	}
	return n, nil
}

// keep writes a file where --output says (- for stdout) and says what was
// saved.
func keep(cmd *cobra.Command, target, contentType string, r io.Reader, requestID string) error {
	if target == "-" {
		_, err := io.Copy(cmd.OutOrStdout(), r)
		return err
	}
	n, err := writeFile(target, r, true, false)
	if err != nil {
		return err
	}
	return output.Value(cmd.OutOrStdout(), map[string]any{"saved": target, "content_type": contentType, "byte_size": n, "request_id": requestID})
}
