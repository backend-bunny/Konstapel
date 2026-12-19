// Package cli is a minimal Cobra command tree for the boundary tests.
package cli

import "github.com/spf13/cobra"

// Root returns an empty root command.
func Root() *cobra.Command { return &cobra.Command{Use: "linkscobra"} }
