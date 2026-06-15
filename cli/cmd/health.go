package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

var healthCmd = &cobra.Command{
	Use:   "health",
	Short: "Check the Aegis service health",
	Long: `Query GET /health and print the service status along with the number of
CVEs and inventory nodes the service currently knows about.`,
	Example: `  aegis health
  aegis --api http://aegis.internal:8088 health`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		h, err := newClient().GetHealth()
		if err != nil {
			return err
		}

		healthy := h.Status == "ok" || h.Status == "healthy"
		if healthy {
			fmt.Printf("%s  status: %s\n", colorize(green, "●"), colorize(green+bold, h.Status))
		} else {
			fmt.Printf("%s  status: %s\n", colorize(red, "●"), colorize(red+bold, h.Status))
		}

		fmt.Printf("  vector store loaded: %s\n", boolBadge(h.VectorStoreLoaded))
		fmt.Printf("  risk model loaded:   %s\n", boolBadge(h.RiskModelLoaded))
		fmt.Printf("  CVEs known:          %d\n", h.CVECount)
		fmt.Printf("  inventory nodes:     %d\n", h.NodeCount)
		return nil
	},
}

// boolBadge renders a boolean as a colored yes/no.
func boolBadge(b bool) string {
	if b {
		return colorize(green, "yes")
	}
	return colorize(red, "no")
}
