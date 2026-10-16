package main

import (
	"fmt"
	"github.com/spf13/cobra"
	"github.com/th13vn/w3goaudit/pkg/report"
)

var extractEvidenceCmd = &cobra.Command{
	Use:   "evidence [target] [path]",
	Short: "Extract bounded structured workflow evidence",
	Args:  cobra.RangeArgs(0, 2),
	RunE: func(cmd *cobra.Command, args []string) error {
		outPath, _ := cmd.Flags().GetString("output")
		db, err := resolveExtractDB(cmd, args)
		if err != nil {
			return err
		}
		functionTarget, _ := cmd.Flags().GetString("function")
		contractTarget, _ := cmd.Flags().GetString("contract")
		target := ""
		targetKind := ""
		if functionTarget != "" {
			target, targetKind = functionTarget, "function"
		}
		if contractTarget != "" {
			if target != "" {
				return fmt.Errorf("--function and --contract are mutually exclusive")
			}
			target, targetKind = contractTarget, "contract"
		}
		if len(args) > 0 {
			if target != "" {
				return fmt.Errorf("target argument conflicts with --function/--contract")
			}
			target = args[0]
		}
		if target == "" {
			return fmt.Errorf("provide a target argument or --function/--contract")
		}
		maxNodes, _ := cmd.Flags().GetInt("max-nodes")
		maxFlows, _ := cmd.Flags().GetInt("max-flows")
		maxDepth, _ := cmd.Flags().GetInt("depth")
		maxBytes, _ := cmd.Flags().GetInt("max-bytes")
		packet, err := report.QueryEvidence(db, report.EvidenceQuery{Target: target, TargetKind: targetKind, MaxNodes: maxNodes, MaxFlows: maxFlows, MaxDepth: maxDepth, MaxBytes: maxBytes})
		if err != nil {
			return err
		}
		return writeExtract(packet, func() string { return report.RenderEvidenceMarkdown(packet) }, outPath, resolveExtractFormat(cmd))
	},
}

func init() {
	extractEvidenceCmd.Flags().String("db", "", "Path to a pre-built database JSON (optional; or pass a source path)")
	extractEvidenceCmd.Flags().StringP("output", "o", "", "Output file path (default: stdout)")
	extractEvidenceCmd.Flags().String("function", "", "Exact function ID target")
	extractEvidenceCmd.Flags().String("contract", "", "Exact contract ID target")
	extractEvidenceCmd.Flags().Int("max-nodes", report.DefaultEvidenceMaxNodes, "Maximum evidence steps")
	extractEvidenceCmd.Flags().Int("max-flows", report.DefaultEvidenceMaxFlows, "Maximum numbered flows")
	extractEvidenceCmd.Flags().Int("depth", report.DefaultEvidenceMaxDepth, "Maximum call depth")
	extractEvidenceCmd.Flags().Int("max-bytes", report.DefaultEvidenceMaxBytes, "Maximum encoded output bytes")
	addExtractFormatFlag(extractEvidenceCmd)
}
