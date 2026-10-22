package report

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/th13vn/w3goaudit/pkg/engine"
)

// findingsForContract returns the findings whose primary location is inside the
// given main contract (matched by contract name and defining source file).
func findingsForContract(findings []*engine.Finding, mc *ContractSummary) []*engine.Finding {
	var out []*engine.Finding
	for _, f := range findings {
		if f.Location.Contract == mc.Name && f.Location.File == mc.SourceFile {
			out = append(out, f)
		}
	}
	return out
}

// renderProjectMetrics writes the shared "Project Metrics" table.
func renderProjectMetrics(sb *strings.Builder, summary *SummaryReport) {
	s := summary.Stats
	if s == nil {
		return
	}
	sb.WriteString("## Project Metrics\n\n")
	sb.WriteString("| Metric | Value |\n")
	sb.WriteString("|--------|-------|\n")
	fmt.Fprintf(sb, "| Source Files | %d |\n", s.TotalFiles)
	fmt.Fprintf(sb, "| nSLOC | %d |\n", s.NSLOC)
	fmt.Fprintf(sb, "| Total Contracts | %d |\n", s.TotalContracts+s.TotalInterfaces+s.TotalLibraries)
	fmt.Fprintf(sb, "| - Contracts | %d |\n", s.TotalContracts)
	fmt.Fprintf(sb, "| - Interfaces | %d |\n", s.TotalInterfaces)
	fmt.Fprintf(sb, "| - Libraries | %d |\n", s.TotalLibraries)
	fmt.Fprintf(sb, "| Total Functions | %d |\n", s.TotalFunctions)
	fmt.Fprintf(sb, "| Entry Functions | %d |\n", s.TotalEntryFunctions)
	fmt.Fprintf(sb, "| Main Contracts | %d |\n", len(summary.MainContracts))
	if s.Framework != "" && s.Framework != "unknown" {
		fmt.Fprintf(sb, "| Framework | %s |\n", s.Framework)
	}
	sb.WriteString("\n")
}

// renderSeverityCounts writes a findings-by-severity table.
func renderSeverityCounts(sb *strings.Builder, findings []*engine.Finding) {
	counts := countBySeverity(findings)
	sb.WriteString("| Severity | Count |\n")
	sb.WriteString("|----------|-------|\n")
	for _, sev := range SeverityOrder {
		fmt.Fprintf(sb, "| %s | %d |\n", sevTitle(sev), counts[sev])
	}
	if counts["UNKNOWN"] > 0 {
		fmt.Fprintf(sb, "| Unknown | %d |\n", counts["UNKNOWN"])
	}
	fmt.Fprintf(sb, "| **Total** | **%d** |\n", len(findings))
	sb.WriteString("\n")
}

// renderAnalysisStatus writes the durable analysis-completeness summary and a
// link to the full structured diagnostics artifact.
func renderAnalysisStatus(sb *strings.Builder, summary *SummaryReport) {
	if summary == nil {
		return
	}
	counts := summary.DiagnosticCounts
	sb.WriteString("## Analysis Completeness\n\n")
	if summaryAnalysisComplete(summary) {
		fmt.Fprintf(sb, "**Analysis complete.** %d warning(s), %d error(s), %d informational diagnostic(s), %d unknown-severity diagnostic(s).\n\n",
			counts.Warning, counts.Error, counts.Info, counts.Unknown)
	} else {
		fmt.Fprintf(sb, "**Analysis incomplete.** %d warning(s), %d error(s), %d informational diagnostic(s), %d unknown-severity diagnostic(s) may affect coverage.\n\n",
			counts.Warning, counts.Error, counts.Info, counts.Unknown)
	}
	sb.WriteString("See [data/diagnostics.json](data/diagnostics.json) for the durable diagnostic records.\n\n")
}

// sevTitle title-cases a canonical severity label (CRITICAL -> Critical).
func sevTitle(sev string) string {
	if sev == "" {
		return sev
	}
	return strings.ToUpper(sev[:1]) + strings.ToLower(sev[1:])
}

// mdCell escapes a value for use inside a Markdown table cell. A `|` in a
// template-authored title (e.g. "A|B") would otherwise start a new column and
// break the row; newlines would break the table entirely.
func mdCell(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return s
}

// header writes the shared document header block (generated time, repo/branch).
func writeDocHeader(sb *strings.Builder, summary *SummaryReport) {
	fmt.Fprintf(sb, "**Generated:** %s  \n", summary.GeneratedAt.Format("2006-01-02 15:04:05"))
	if summary.GitInfo != nil && summary.GitInfo.RemoteURL != "" {
		fmt.Fprintf(sb, "**Repository:** [%s](%s)  \n", summary.GitInfo.RemoteURL, summary.GitInfo.RemoteURL)
		if summary.GitInfo.Branch != "" {
			fmt.Fprintf(sb, "**Branch:** `%s`  \n", summary.GitInfo.Branch)
		}
	} else if summary.ProjectRoot != "" {
		fmt.Fprintf(sb, "**Project Root:** `%s`  \n", summary.ProjectRoot)
	}
	if summary.ScanTarget != "" {
		fmt.Fprintf(sb, "**Scan target:** `%s`  \n", summary.ScanTarget)
	}
	sb.WriteString("\n")
}

// FormatFolderReadme renders README.md — the result folder's landing page.
// It orients a human: what this is, the headline finding counts, and links to
// every other artifact in the folder.
func FormatFolderReadme(tool ToolMeta, summary *SummaryReport, findings []*engine.Finding) string {
	var sb strings.Builder

	name := "Audit"
	if summary.ProjectRoot != "" {
		name = filepath.Base(summary.ProjectRoot)
	}
	fmt.Fprintf(&sb, "# %s — %s Report\n\n", name, tool.Name)
	fmt.Fprintf(&sb, "**Tool:** `%s %s`  \n", tool.Name, tool.Version)
	writeDocHeader(&sb, summary)

	c := countBySeverity(findings)
	fmt.Fprintf(&sb, "**%d issue groups across %d occurrences** – %d critical, %d high, %d medium, %d low, %d info.\n\n",
		countUniqueIssues(findings), len(findings), c["CRITICAL"], c["HIGH"], c["MEDIUM"], c["LOW"], c["INFO"])
	renderAnalysisStatus(&sb, summary)
	renderProjectMetrics(&sb, summary)

	sb.WriteString("## Priority Findings\n\n")
	groups := sortedFindingGroups(findings)
	anchors := buildFindingAnchorIndex(findings)
	limit := len(groups)
	if limit > 10 {
		limit = 10
	}
	if limit == 0 {
		sb.WriteString("_No detector produced a finding. This does not certify that the project is safe._\n\n")
	} else {
		for _, group := range groups[:limit] {
			fmt.Fprintf(&sb, "- [%s: %s](audit.md#%s) — %d occurrence(s)\n", group.Severity, group.Title, anchors[group.Key], len(group.Findings))
		}
		if remaining := len(groups) - limit; remaining > 0 {
			fmt.Fprintf(&sb, "- [%d more finding group(s)](audit.md#security-findings)\n", remaining)
		}
		sb.WriteString("\n")
	}

	sb.WriteString("## Contents\n\n")
	sb.WriteString("| File | What's inside |\n")
	sb.WriteString("|------|---------------|\n")
	sb.WriteString("| [audit.md](audit.md) | Consolidated findings, evidence, project surface, and contract index |\n")
	sb.WriteString("| [results.sarif](results.sarif) | SARIF 2.1.0 for CI / GitHub Code Scanning |\n")
	sb.WriteString("| [Contract reports](audit.md#contract-surface-index) | One architecture, state, interaction, and workflow deep dive per main contract |\n")
	sb.WriteString("| [data/diagnostics.json](data/diagnostics.json) | Analysis completeness and durable diagnostics |\n")
	sb.WriteString("| [data/manifest.json](data/manifest.json) | Stable machine-readable discovery index |\n")
	sb.WriteString("| [run.log](run.log) | Full scan log |\n")
	sb.WriteString("\nThe versioned JSON documents under `data/` are the stable machine interface; Markdown and HTML are human-readable views.\n\n")

	return sb.String()
}

// renderRulesHit writes a table of the templates that produced findings, sorted
// by severity then by occurrence count (descending).
func renderRulesHit(sb *strings.Builder, findings []*engine.Finding) {
	if len(findings) == 0 {
		sb.WriteString("_No findings._\n")
		return
	}
	type ruleRow struct {
		id, title, severity string
		count               int
	}
	byID := make(map[string]*ruleRow)
	var order []string
	for _, f := range findings {
		key := f.TemplateID
		if key == "" {
			key = "(no-id): " + f.Title
		}
		if r, ok := byID[key]; ok {
			r.count++
		} else {
			byID[key] = &ruleRow{id: f.TemplateID, title: f.Title, severity: normalizeSeverity(f.Severity), count: 1}
			order = append(order, key)
		}
	}
	rows := make([]*ruleRow, 0, len(order))
	for _, k := range order {
		rows = append(rows, byID[k])
	}
	sort.SliceStable(rows, func(i, j int) bool {
		ri, rj := SeverityRank(rows[i].severity), SeverityRank(rows[j].severity)
		if ri != rj {
			return ri < rj
		}
		if rows[i].count != rows[j].count {
			return rows[i].count > rows[j].count
		}
		return rows[i].id < rows[j].id
	})

	sb.WriteString("| Severity | Rule ID | Title | Occurrences |\n")
	sb.WriteString("|----------|---------|-------|-------------|\n")
	for _, r := range rows {
		id := r.id
		if id == "" {
			id = "—"
		}
		fmt.Fprintf(sb, "| %s | `%s` | %s | %d |\n", sevTitle(r.severity), id, mdCell(r.title), r.count)
	}
	sb.WriteString("\n")
}
