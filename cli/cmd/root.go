package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

// ANSI color codes used across the CLI's pretty-printers.
const (
	reset     = "\033[0m"
	bold      = "\033[1m"
	dim       = "\033[2m"
	red       = "\033[31m"
	green     = "\033[32m"
	yellow    = "\033[33m"
	cyan      = "\033[36m"
	brightRed = "\033[91m"
)

// colorEnabled reports whether ANSI color should be emitted. Color is disabled
// when NO_COLOR is set (any value) or when stdout is not a TTY.
func colorEnabled() bool {
	if _, ok := os.LookupEnv("NO_COLOR"); ok {
		return false
	}
	return isTerminal(os.Stdout)
}

// colorize wraps s in the given ANSI code(s) when color is enabled.
func colorize(code, s string) string {
	if !colorEnabled() {
		return s
	}
	return code + s + reset
}

// apiURL holds the value of the persistent --api flag. It is consulted by
// newClient() to resolve the base URL.
var apiURL string

// rootCmd is the base "aegis" command.
var rootCmd = &cobra.Command{
	Use:   "aegis",
	Short: "Aegis CLI — AI firmware-vulnerability-triage client",
	Long: `aegis is the command-line client for the Aegis AI firmware-vulnerability
triage platform. It talks to the Aegis service over REST.

The base API URL is read from the AEGIS_API_URL environment variable
(default http://localhost:8088) and may be overridden with the --api flag.`,
	SilenceUsage:  true,
	SilenceErrors: true,
}

func init() {
	rootCmd.PersistentFlags().StringVar(&apiURL, "api", "",
		"base URL of the Aegis service (overrides $AEGIS_API_URL)")

	rootCmd.AddCommand(
		healthCmd,
		inventoryCmd,
		scanCmd,
		triageCmd,
	)
}

// Execute runs the root command and exits non-zero on error.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, colorize(red, "error:")+" "+err.Error())
		os.Exit(1)
	}
}
