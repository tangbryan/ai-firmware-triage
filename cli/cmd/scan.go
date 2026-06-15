package cmd

import (
	"fmt"
	"sort"

	"github.com/spf13/cobra"
)

var scanCmd = &cobra.Command{
	Use:   "scan <node_id>",
	Short: "Run a triage scan on a node and print the report",
	Long: `POST /scan for the given node, then pretty-print the resulting triage
report: a header, the executive summary, and the findings sorted by
priority with color-coded priority labels.`,
	Example: `  aegis scan node-001`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		report, err := newClient().Scan(args[0])
		if err != nil {
			if isNotFound(err) {
				return fmt.Errorf("no node with id %q in the inventory", args[0])
			}
			return err
		}
		printReport(report)
		return nil
	},
}

// priorityRank orders priorities from most to least urgent for sorting.
var priorityRank = map[string]int{
	"P0_immediate":   0,
	"P1_urgent":      1,
	"P2_scheduled":   2,
	"P3_monitor":     3,
	"P4_accept_risk": 4,
}

// priorityColor maps a priority to its ANSI color code.
func priorityColor(p string) string {
	switch p {
	case "P0_immediate":
		return brightRed + bold
	case "P1_urgent":
		return red
	case "P2_scheduled":
		return yellow
	case "P3_monitor":
		return cyan
	case "P4_accept_risk":
		return dim
	default:
		return reset
	}
}

// printReport renders a TriageReport to stdout. It is shared by `scan` and
// `triage`.
func printReport(r *TriageReport) {
	fmt.Println()
	fmt.Printf("%s %s  (%s)\n", colorize(bold, "Triage report:"), r.Hostname, r.NodeID)
	if r.GeneratedAt != "" {
		fmt.Printf("  generated:   %s\n", r.GeneratedAt)
	}
	fmt.Printf("  model:       %s\n", r.Model)
	fmt.Printf("  scanned:     %d component(s), %d CVE(s) considered\n",
		r.ComponentsScanned, r.CVEsConsidered)

	if r.ExecutiveSummary != "" {
		fmt.Printf("\n%s\n%s\n", colorize(bold, "Executive summary"), r.ExecutiveSummary)
	}

	fmt.Printf("\n%s (%d)\n", colorize(bold, "Findings"), len(r.Findings))
	if len(r.Findings) == 0 {
		fmt.Println("  no findings — nothing to remediate.")
		return
	}

	findings := make([]VulnerabilityFinding, len(r.Findings))
	copy(findings, r.Findings)
	sort.SliceStable(findings, func(i, j int) bool {
		ri, ok := priorityRank[findings[i].Priority]
		if !ok {
			ri = 99
		}
		rj, ok := priorityRank[findings[j].Priority]
		if !ok {
			rj = 99
		}
		if ri != rj {
			return ri < rj
		}
		// Within the same priority, higher risk first.
		return findings[i].RiskScore > findings[j].RiskScore
	})

	for _, f := range findings {
		label := colorize(priorityColor(f.Priority), f.Priority)
		fmt.Printf("\n  %s  %s / %s  [%s]  risk %s\n",
			label, f.ComponentID, f.CVEID, f.Severity, fmt.Sprintf("%.2f", f.RiskScore))
		if f.Rationale != "" {
			fmt.Printf("    %s %s\n", colorize(dim, "rationale: "), f.Rationale)
		}
		if f.Remediation != "" {
			fmt.Printf("    %s %s\n", colorize(dim, "remediation:"), f.Remediation)
		}
	}
}
