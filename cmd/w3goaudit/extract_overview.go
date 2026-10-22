package main

import (
	"github.com/spf13/cobra"
	"github.com/th13vn/w3goaudit/pkg/report"
)

var extractOverviewCmd = &cobra.Command{
	Use: "overview [path]", Short: "Show contracts, functions, state and workflow coverage", Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		dbPath, _ := cmd.Flags().GetString("db")
		path := ""
		if len(args) > 0 {
			path = args[0]
		}
		db, e := loadOrBuildDatabase(path, dbPath, false)
		if e != nil {
			return e
		}
		summary := report.NewGeneratorWithOptions(db, report.GeneratorOptions{}).GenerateSummary()
		out, _ := cmd.Flags().GetString("output")
		return writeExtract(report.BuildOverviewJSON(report.ToolMeta{Name: "w3goaudit", Version: Version}, summary, db.GetStats()), func() string {
			return report.FormatAuditMarkdown(report.ToolMeta{Name: "w3goaudit", Version: Version}, summary, nil, db)
		}, out, resolveExtractFormat(cmd))
	},
}

func init() {
	extractOverviewCmd.Flags().String("db", "", "Database JSON")
	extractOverviewCmd.Flags().StringP("output", "o", "", "Output file")
	addExtractFormatFlag(extractOverviewCmd)
}
