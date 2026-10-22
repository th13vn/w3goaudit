package main

import (
	"github.com/spf13/cobra"
	"github.com/th13vn/w3goaudit/pkg/report"
	"testing"
)

func TestExtractFormatRejectsUnknownAndLegacyAliases(t *testing.T) {
	for _, value := range []string{"yaml", "markdown", "JSON", "unknown"} {
		cmd := &cobra.Command{}
		addExtractFormatFlag(cmd)
		if err := cmd.ParseFlags([]string{"--format", value}); err == nil {
			t.Errorf("unsupported format %q accepted", value)
		}
	}
	for _, value := range []string{"json", "md"} {
		cmd := &cobra.Command{}
		addExtractFormatFlag(cmd)
		if err := cmd.ParseFlags([]string{"--format", value}); err != nil {
			t.Fatal(err)
		}
	}
	if ExtractSchemaVersion != report.SchemaVersion {
		t.Fatal("extract and report schema diverged")
	}
}
