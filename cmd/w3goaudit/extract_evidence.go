package main

import (
	"fmt"
	"github.com/spf13/cobra"
	"github.com/th13vn/w3goaudit/pkg/report"
	"github.com/th13vn/w3goaudit/pkg/types"
)

var extractEvidenceCmd = &cobra.Command{
	Use:   "evidence [target] [path]",
	Short: "Extract bounded structured workflow evidence",
	Args:  cobra.RangeArgs(0, 2),
	RunE: func(cmd *cobra.Command, args []string) error {
		outPath, _ := cmd.Flags().GetString("output")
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
		if len(args) > 0 && target == "" {
			target = args[0]
		} else if len(args) > 1 {
			return fmt.Errorf("too many positional arguments for flagged target")
		}
		if target == "" {
			return fmt.Errorf("provide a target argument or --function/--contract")
		}
		db, err := resolveEvidenceDB(cmd, args)
		if err != nil {
			return err
		}
		maxNodes, _ := cmd.Flags().GetInt("max-nodes")
		maxFlows, _ := cmd.Flags().GetInt("max-flows")
		maxDepth, _ := cmd.Flags().GetInt("depth")
		maxBytes, _ := cmd.Flags().GetInt("max-bytes")
		packet, err := report.QueryEvidence(db, report.EvidenceQuery{Target: target, TargetKind: targetKind, MaxNodes: maxNodes, MaxFlows: maxFlows, MaxDepth: maxDepth, MaxBytes: maxBytes})
		if err != nil {
			return err
		}
		format := resolveExtractFormat(cmd)
		if format == FormatJSON {
			data := report.RenderEvidenceJSON(packet)
			if packet.Limits.MaxBytes > 0 && len(data) > packet.Limits.MaxBytes {
				return fmt.Errorf("evidence output exceeds max-bytes after rendering")
			}
			return writeOutput(data, outPath)
		}
		return writeExtract(packet, func() string { return report.RenderEvidenceMarkdown(packet) }, outPath, format)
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

func resolveEvidenceDB(cmd *cobra.Command, args []string) (*types.Database, error) {
	dbPath, _ := cmd.Flags().GetString("db")
	functionTarget, _ := cmd.Flags().GetString("function")
	contractTarget, _ := cmd.Flags().GetString("contract")
	if functionTarget != "" || contractTarget != "" {
		if len(args) > 1 {
			return nil, fmt.Errorf("too many positional arguments for flagged evidence target")
		}
		if len(args) == 1 {
			return loadOrBuildDatabase(args[0], "", false)
		}
		if dbPath != "" {
			return loadOrBuildDatabase("", dbPath, false)
		}
		return nil, fmt.Errorf("no database: pass a source path or --db with a flagged target")
	}
	return resolveExtractDB(cmd, args)
}
