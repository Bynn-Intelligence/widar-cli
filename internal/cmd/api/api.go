// Package api is `widar api <METHOD> <path>`: any call of the API by its
// path, with the key, for what no command covers yet.
package api

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/Bynn-Intelligence/widar-cli/internal/cmd/dynamic"
	"github.com/Bynn-Intelligence/widar-cli/internal/cmd/globals"
	"github.com/Bynn-Intelligence/widar-cli/internal/output"
	"github.com/Bynn-Intelligence/widar-cli/internal/redact"
)

// New makes the command.
func New(g *globals.Globals) *cobra.Command {
	c := &cobra.Command{
		Use:     "api <METHOD> <path>",
		Short:   "Call any route of the API by its path",
		Example: "  widar api GET /v1/documents --data '{\"verdict\":\"high_risk\"}'",
		Args:    cobra.ExactArgs(2),
	}
	c.Flags().String("data", "", "the parameters as a JSON object (the query of a GET or a DELETE, else the body)")
	c.RunE = func(cmd *cobra.Command, args []string) error {
		values := map[string]any{}
		if raw, _ := cmd.Flags().GetString("data"); raw != "" {
			if err := jsonObject(raw, &values); err != nil {
				return fmt.Errorf("--data is not a JSON object: %w", err)
			}
		}
		out, err := dynamic.Raw(cmd.Context(), g, args[0], args[1], values)
		if len(out) > 0 {
			_ = output.JSON(cmd.OutOrStdout(), out)
			if err != nil {
				return dynamic.ErrShown
			}
		}
		// a call that was never answered (refused here, or the API not
		// reached) says why, with any address in it cut to its scheme,
		// host and path
		return redact.Error(err)
	}
	return c
}
