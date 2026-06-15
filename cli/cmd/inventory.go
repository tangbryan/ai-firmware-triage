package cmd

import (
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/spf13/cobra"
)

var inventoryCmd = &cobra.Command{
	Use:   "inventory [node_id]",
	Short: "List inventory nodes or show one node's detail",
	Long: `With no arguments, list every server node in the inventory as a table.

With a node_id, show that node's details and a table of its firmware
components.`,
	Example: `  aegis inventory
  aegis inventory node-001`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c := newClient()
		if len(args) == 1 {
			return showNode(c, args[0])
		}
		return listInventory(c)
	},
}

func listInventory(c *Client) error {
	nodes, err := c.GetInventory()
	if err != nil {
		return err
	}
	if len(nodes) == 0 {
		fmt.Println("inventory is empty")
		return nil
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, header("NODE\tHOSTNAME\tCRITICALITY\tINTERNET\t#COMPONENTS"))
	for _, n := range nodes {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\n",
			n.NodeID, n.Hostname, n.AssetCriticality,
			internetBadge(n.InternetFacing), len(n.Components))
	}
	return tw.Flush()
}

func showNode(c *Client, nodeID string) error {
	n, err := c.GetNode(nodeID)
	if err != nil {
		if isNotFound(err) {
			return fmt.Errorf("no node with id %q in the inventory", nodeID)
		}
		return err
	}

	fmt.Printf("%s %s\n", colorize(bold, "Node:"), n.NodeID)
	fmt.Printf("  hostname:    %s\n", n.Hostname)
	fmt.Printf("  criticality: %s\n", n.AssetCriticality)
	fmt.Printf("  internet:    %s\n", internetBadge(n.InternetFacing))
	fmt.Printf("  components:  %d\n\n", len(n.Components))

	if len(n.Components) == 0 {
		fmt.Println("  (no firmware components)")
		return nil
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, header("COMPONENT\tVENDOR\tMODEL\tVERSION"))
	for _, comp := range n.Components {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n",
			comp.ComponentID, comp.Vendor, comp.Model, comp.Version)
	}
	return tw.Flush()
}

// header bolds a table header row.
func header(s string) string {
	return colorize(bold, s)
}

// internetBadge colors the internet-facing flag (red when exposed).
func internetBadge(b bool) string {
	if b {
		return colorize(red, "yes")
	}
	return colorize(dim, "no")
}
