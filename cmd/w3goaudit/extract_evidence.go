package main

import (
	"github.com/spf13/cobra"
	"github.com/th13vn/w3goaudit/pkg/report"
)

var extractEvidenceCmd = &cobra.Command{
	Use:   "evidence <function-id> [path]",
	Short: "Extract bounded structured workflow evidence",
	Args:  cobra.RangeArgs(1, 2),
	RunE: func(cmd *cobra.Command, args []string) error {
		outPath, _ := cmd.Flags().GetString("output")
		db, err := resolveExtractDB(cmd, args)
		if err != nil {
			return err
		}
		maxNodes, _ := cmd.Flags().GetInt("max-nodes")
		maxFlows, _ := cmd.Flags().GetInt("max-flows")
		maxDepth, _ := cmd.Flags().GetInt("depth")
		maxBytes, _ := cmd.Flags().GetInt("max-bytes")
		packet, err := report.QueryEvidence(db, report.EvidenceQuery{Target: args[0], MaxNodes: maxNodes, MaxFlows: maxFlows, MaxDepth: maxDepth, MaxBytes: maxBytes})
		if err != nil {
			return err
		}
		return writeExtract(packet, func() string { return report.RenderEvidenceMarkdown(packet) }, outPath, resolveExtractFormat(cmd))
	},
}

func init() {
	extractEvidenceCmd.Flags().String("db", "", "Path to a pre-built database JSON (optional; or pass a source path)")
	extractEvidenceCmd.Flags().StringP("output", "o", "", "Output file path (default: stdout)")
	extractEvidenceCmd.Flags().Int("max-nodes", report.DefaultEvidenceMaxNodes, "Maximum evidence steps")
	extractEvidenceCmd.Flags().Int("max-flows", report.DefaultEvidenceMaxFlows, "Maximum numbered flows")
	extractEvidenceCmd.Flags().Int("depth", report.DefaultEvidenceMaxDepth, "Maximum call depth")
	extractEvidenceCmd.Flags().Int("max-bytes", report.DefaultEvidenceMaxBytes, "Maximum encoded output bytes")
	addExtractFormatFlag(extractEvidenceCmd)
}
