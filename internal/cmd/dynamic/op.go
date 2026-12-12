package dynamic

import (
	"context"
	"fmt"
	"strings"

	widar "github.com/Bynn-Intelligence/widar-go"
	"github.com/spf13/cobra"

	"github.com/Bynn-Intelligence/widar-cli/internal/cmd/globals"
	"github.com/Bynn-Intelligence/widar-cli/internal/output"
	"github.com/Bynn-Intelligence/widar-cli/internal/spec"
)

// configureOp makes a command for an operation of the API's document that
// no registry entry of this release covers: its path parameters in order,
// everything else in --data.
func configureOp(c *cobra.Command, op spec.Op, g *globals.Globals) {
	placeholders := make([]string, len(op.PathParams))
	for i, n := range op.PathParams {
		placeholders[i] = "<" + n + ">"
	}
	c.Use = strings.TrimSpace(c.Name() + " " + strings.Join(placeholders, " "))
	c.Short = op.Summary
	c.Long = fmt.Sprintf("%s: %s %s. Its parameters go in --data as one JSON object.", op.Summary, op.Method, op.Path)
	c.Args = cobra.ExactArgs(len(op.PathParams))
	c.Flags().String("data", "", "the call's parameters as a JSON object, or @file.json")
	need := globals.KeyRequired
	if op.Public {
		need = globals.NoKey
	}
	c.RunE = func(cmd *cobra.Command, args []string) error {
		client, err := g.ClientFor(need)
		if err != nil {
			return err
		}
		values, err := readData(cmd)
		if err != nil {
			return err
		}
		ctx := cmd.Context()
		if ctx == nil {
			ctx = context.Background()
		}
		if _, known := widar.Operations[op.ID]; !known {
			res, err := raw(ctx, g, need, op.Method, op.Path, args, values)
			if err != nil {
				return show(cmd, err)
			}
			return output.JSON(cmd.OutOrStdout(), res)
		}
		res, err := client.Request(ctx, op.ID, args, values)
		if err != nil {
			return show(cmd, err)
		}
		return output.JSON(cmd.OutOrStdout(), res.Body)
	}
}
