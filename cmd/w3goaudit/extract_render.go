package main

// extract_render.go contains the canonical extract output helpers.

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/th13vn/w3goaudit/pkg/types"
)

// ExtractSchemaVersion matches the result-folder schema used by data/*.json.
const ExtractSchemaVersion = "2.0.0"

// ExtractFormat selects the output format for an extract subcommand.
type ExtractFormat string

const (
	FormatJSON ExtractFormat = "json"
	FormatMD   ExtractFormat = "md"
)

// resolveExtractFormat picks the output format from --format, then the output
// extension. With no output file, JSON is the canonical stdout format.
func resolveExtractFormat(cmd *cobra.Command) ExtractFormat {
	if fmtFlag, _ := cmd.Flags().GetString("format"); fmtFlag != "" {
		switch strings.ToLower(fmtFlag) {
		case "md", "markdown":
			return FormatMD
		case "json":
			return FormatJSON
		}
	}
	outPath, _ := cmd.Flags().GetString("output")
	if outPath != "" {
		switch strings.ToLower(filepath.Ext(outPath)) {
		case ".md", ".markdown":
			return FormatMD
		case ".json":
			return FormatJSON
		}
	}
	return FormatJSON
}

// addExtractFormatFlag registers `--format` consistently across all extract
// subcommands so the flag name and help text stay aligned.
func addExtractFormatFlag(cmd *cobra.Command) {
	cmd.Flags().String("format", "", "Output format: json (default) or md. Inferred from -o extension if unset.")
}

// writeExtract is the single sink every extract subcommand uses. It picks
// JSON or markdown based on `format`, runs the matching renderer, and
// writes through writeOutput so the overwrite-warning + EISDIR check
// behavior is shared with the scan path.
//
// `mdRender` should return ready-to-print markdown when invoked.
func writeExtract(v interface{}, mdRender func() string, outPath string, format ExtractFormat) error {
	if format == FormatMD {
		return writeOutput(mdRender(), outPath)
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding JSON: %w", err)
	}
	return writeOutput(string(data), outPath)
}

// relPathFromDB renders an absolute file path as relative to the project
// root when possible, so extract output stays portable across machines and
// short enough to grep. Falls back to basename outside the project root.
func relPathFromDB(db *types.Database, absFile string) string {
	if db == nil || db.ProjectRoot == "" || absFile == "" {
		return absFile
	}
	if rel, err := filepath.Rel(db.ProjectRoot, absFile); err == nil && !strings.HasPrefix(rel, "..") {
		return rel
	}
	return filepath.Base(absFile)
}

// ─────────────────────────────────────────────────────────────────────────────
// renderDiffMarkdown renders a database diff in a way reviewers can scan
// quickly — added/removed contracts first, per-contract function deltas
// rolled into expandable sections.
func renderDiffMarkdown(o DiffOutput) string {
	var sb strings.Builder
	sb.WriteString("# Database Diff\n\n")
	fmt.Fprintf(&sb, "**Old:** `%s`\n", o.Db1Path)
	fmt.Fprintf(&sb, "**New:** `%s`\n\n", o.Db2Path)
	fmt.Fprintf(&sb, "- **Contracts added:** %d\n", len(o.Added.Contracts))
	fmt.Fprintf(&sb, "- **Contracts removed:** %d\n", len(o.Removed.Contracts))
	fmt.Fprintf(&sb, "- **Contracts changed:** %d\n\n", len(o.Changed))

	if len(o.Added.Contracts) > 0 {
		sb.WriteString("## Added\n\n")
		for _, c := range o.Added.Contracts {
			fmt.Fprintf(&sb, "- `%s`\n", c)
		}
		sb.WriteString("\n")
	}
	if len(o.Removed.Contracts) > 0 {
		sb.WriteString("## Removed\n\n")
		for _, c := range o.Removed.Contracts {
			fmt.Fprintf(&sb, "- `%s`\n", c)
		}
		sb.WriteString("\n")
	}
	if len(o.Changed) > 0 {
		sb.WriteString("## Changed\n\n")
		for _, c := range o.Changed {
			fmt.Fprintf(&sb, "### `%s`\n\n", c.Contract)
			if len(c.AddedFuncs) > 0 {
				fmt.Fprintf(&sb, "- **Functions added:** %s\n", strings.Join(c.AddedFuncs, ", "))
			}
			if len(c.RemovedFuncs) > 0 {
				fmt.Fprintf(&sb, "- **Functions removed:** %s\n", strings.Join(c.RemovedFuncs, ", "))
			}
			if len(c.AddedStateVars) > 0 {
				fmt.Fprintf(&sb, "- **State vars added:** %s\n", strings.Join(c.AddedStateVars, ", "))
			}
			if len(c.RemovedStateVars) > 0 {
				fmt.Fprintf(&sb, "- **State vars removed:** %s\n", strings.Join(c.RemovedStateVars, ", "))
			}
			sb.WriteString("\n")
		}
	}
	return sb.String()
}

// renderSourceMarkdown wraps a single function's source in a fenced code
// block prefixed with a stable header LLMs can key on.
func renderSourceMarkdown(o SourceOutput, db *types.Database) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# `%s.%s`\n\n", o.Contract, o.Function)
	fmt.Fprintf(&sb, "**File:** `%s` (lines %d–%d)\n\n",
		relPathFromDB(db, o.File), o.StartLine, o.EndLine)
	sb.WriteString("```solidity\n")
	sb.WriteString(strings.TrimRight(o.SourceCode, "\n"))
	sb.WriteString("\n```\n")
	return sb.String()
}

// Small helpers
// ─────────────────────────────────────────────────────────────────────────────

// defaultStr returns s if non-empty, otherwise the fallback. Used for
// rendering optional metadata without leaving empty cells in markdown
// tables.
func defaultStr(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

// yesNo renders a bool as a short markdown-table-friendly string.
func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "—"
}
