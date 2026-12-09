// Command widar is widar's API from a terminal, a script or a pipeline:
// every action and read of the console, `widar <resource> <verb>`.
package main

import (
	"os"

	"github.com/Bynn-Intelligence/widar-cli/internal/cmd"
)

func main() {
	os.Exit(cmd.Execute())
}
