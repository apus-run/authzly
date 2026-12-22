// Package buildinfo reports the release identity before loading configuration.
package buildinfo

import (
	"fmt"
	"io"
)

// Release builds set these variables at link time.
var (
	version  = "dev"
	revision = "unknown"
)

// PrintVersion handles only the standalone flag. In particular, migrate
// version must still query the database schema version.
func PrintVersion(args []string, out io.Writer) bool {
	if len(args) != 1 || args[0] != "--version" {
		return false
	}
	fmt.Fprintf(out, "authzly %s (%s)\n", version, revision)
	return true
}
