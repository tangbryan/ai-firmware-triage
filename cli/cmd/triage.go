package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

var triageCmd = &cobra.Command{
	Use:   "triage <node_id>",
	Short: "Show the latest stored triage report for a node",
	Long: `GET /triage/{node_id} and pretty-print the most recent triage report for
the node (the same output as the scan command). If no report exists yet,
a friendly hint is shown.`,
	Example: `  aegis triage node-001`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		report, err := newClient().GetTriage(args[0])
		if err != nil {
			if isNotFound(err) {
				return fmt.Errorf("no report yet for %q — run `aegis scan %s`", args[0], args[0])
			}
			return err
		}
		printReport(report)
		return nil
	},
}
