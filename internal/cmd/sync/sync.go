// Package sync is `widar sync`: fetch the API's current OpenAPI document
// so an operation newer than this release still gets a command.
package sync

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/Bynn-Intelligence/widar-cli/internal/cmd/globals"
	"github.com/Bynn-Intelligence/widar-cli/internal/output"
	"github.com/Bynn-Intelligence/widar-cli/internal/redact"
	"github.com/Bynn-Intelligence/widar-cli/internal/spec"
)

// New makes the command.
func New(g *globals.Globals) *cobra.Command {
	return &cobra.Command{
		Use:   "sync",
		Short: "Fetch the API's current operations",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// the API's document takes no key
			client, err := g.ClientFor(globals.NoKey)
			if err != nil {
				return err
			}
			resp, err := http.Get(client.BaseURL() + "/openapi.json")
			if err != nil {
				return fmt.Errorf("could not reach the API: %w", redact.Error(err))
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
			if err != nil {
				return redact.Error(err)
			}
			ops, err := spec.Parse(body)
			if err != nil {
				return err
			}
			path := spec.CachePath()
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				return err
			}
			tmp := path + ".tmp"
			if err := os.WriteFile(tmp, body, 0o600); err != nil {
				return err
			}
			if err := os.Rename(tmp, path); err != nil {
				return err
			}
			return output.Value(cmd.OutOrStdout(), map[string]any{"operations": len(ops), "cached": path})
		},
	}
}
