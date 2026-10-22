package report

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/th13vn/w3goaudit/pkg/engine"
	"github.com/th13vn/w3goaudit/pkg/types"
)

func renderRelatedLocationsMarkdown(projectRoot string, f *engine.Finding, db *types.Database) string {
	if f == nil || len(f.Related) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("**All matched sites**\n\n")
	for _, loc := range f.Related {
		label := loc.Label
		if label == "" {
			label = "matched site"
		}
		sb.WriteString(fmt.Sprintf("- **%s:** `%s`\n", label, formatRelatedLocation(projectRoot, loc)))
	}
	sb.WriteString("\n**Matched site context**\n\n")
	for _, loc := range f.Related {
		label := loc.Label
		if label == "" {
			label = "matched site"
		}
		sb.WriteString(fmt.Sprintf("#### %s — `%s`\n\n", label, formatRelatedLocation(projectRoot, loc)))
		code := extractFullFunctionForLocation(engine.Location{
			File:     loc.File,
			Contract: loc.Contract,
			Function: loc.Function,
			Line:     loc.Line,
		}, db)
		fence := mdFence(code)
		sb.WriteString(fence + "solidity\n")
		sb.WriteString(code)
		if !strings.HasSuffix(code, "\n") {
			sb.WriteString("\n")
		}
		sb.WriteString(fence + "\n\n")
	}
	return sb.String()
}

func formatRelatedLocation(projectRoot string, loc engine.RelatedLocation) string {
	location := relPathForReport(projectRoot, loc.File)
	if loc.Contract != "" {
		location += " :: " + loc.Contract
	}
	if loc.Function != "" {
		location += "." + loc.Function + "()"
	}
	if loc.Line > 0 {
		location += fmt.Sprintf(":%d", loc.Line)
	}
	return location
}

// normalizeSeverity uppercases a finding's severity and maps any value outside
// the known set (including empty) to "UNKNOWN", so unrecognized severities are
// rendered in the dedicated UNKNOWN bucket instead of an unrendered phantom one.
func normalizeSeverity(severity string) string {
	sev := strings.ToUpper(strings.TrimSpace(severity))
	if !IsKnownSeverity(sev) {
		return "UNKNOWN"
	}
	return sev
}

// countBySeverity returns occurrence counts per normalized severity label.
func countBySeverity(findings []*engine.Finding) map[string]int {
	out := make(map[string]int)
	for _, f := range findings {
		out[normalizeSeverity(f.Severity)]++
	}
	return out
}

// GroupedFinding represents findings grouped by issue type.
// Metadata fields (References, Fix, Recommendation) are taken from the first
// finding in the group; all findings in a group share the same TemplateID, so
// these are guaranteed identical.
type GroupedFinding struct {
	Key            string
	TemplateID     string
	Title          string
	Severity       string
	Message        string
	Recommendation string
	References     []string
	Fix            string
	Findings       []*engine.Finding
}

// groupFindings groups findings by TemplateID and severity.
//
// When TemplateID is empty (a buggy custom detector, or a finding emitted
// without going through newFinding), a synthetic key derived from the
// finding's title + severity + location is used so two unrelated empty-ID
// findings don't merge into one entry.
func groupFindings(findings []*engine.Finding) map[string][]*GroupedFinding {
	// Map: severity -> list of grouped findings
	result := make(map[string][]*GroupedFinding)

	// Map to track unique issues: groupKey -> GroupedFinding
	issueMap := make(map[string]*GroupedFinding)

	for _, f := range findings {
		sev := normalizeSeverity(f.Severity)

		key := findingGroupKey(f)
		if group, exists := issueMap[key]; exists {
			// Add to existing group
			group.Findings = append(group.Findings, f)
		} else {
			// Create new group
			title := f.Title
			if title == "" {
				title = f.TemplateID
			}

			group := &GroupedFinding{
				Key:            key,
				TemplateID:     f.TemplateID,
				Title:          title,
				Severity:       sev,
				Message:        f.Message,
				Recommendation: f.Recommendation,
				References:     f.References,
				Fix:            f.Fix,
				Findings:       []*engine.Finding{f},
			}
			issueMap[key] = group
			result[sev] = append(result[sev], group)
		}
	}

	return result
}

func findingGroupKey(f *engine.Finding) string {
	if f.TemplateID != "" {
		return f.TemplateID
	}
	return fmt.Sprintf("__synthetic__|%s|%s|%s|%s|%d",
		normalizeSeverity(f.Severity), f.Title, f.Location.File, f.Location.Function, f.Location.Line)
}

func buildFindingAnchorIndex(findings []*engine.Finding) map[string]string {
	anchors, _ := planFindingAnchors(findings, findingIdentityDigest)
	return anchors
}

func findingIdentityDigest(key string) string {
	digest := sha256.Sum256([]byte(key))
	return hex.EncodeToString(digest[:])
}

func planFindingAnchors(findings []*engine.Finding, digestFor func(string) string) (map[string]string, error) {
	type candidate struct {
		key, slug, digest string
	}
	byKey := make(map[string]candidate)
	for _, f := range findings {
		key := findingGroupKey(f)
		if _, ok := byKey[key]; ok {
			continue
		}
		slug := sanitizeName(f.TemplateID)
		if f.TemplateID == "" {
			slug = "anonymous"
		}
		digest := digestFor(key)
		if len(digest) < 16 {
			return nil, fmt.Errorf("finding anchor digest for %q has length %d, want at least 16", key, len(digest))
		}
		byKey[key] = candidate{key: key, slug: strings.ToLower(slug), digest: digest}
	}
	candidates := make([]candidate, 0, len(byKey))
	for _, item := range byKey {
		candidates = append(candidates, item)
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].key < candidates[j].key })

	groups := make(map[string][]candidate)
	for _, item := range candidates {
		short := "finding-" + item.slug + "-" + item.digest[:16]
		groups[short] = append(groups[short], item)
	}
	anchors := make(map[string]string, len(candidates))
	for short, members := range groups {
		if len(members) == 1 {
			anchors[members[0].key] = short
			continue
		}
		seenFull := make(map[string]string)
		for _, item := range members {
			full := "finding-" + item.slug + "-" + item.digest
			if previous, exists := seenFull[full]; exists {
				return nil, fmt.Errorf("finding anchor collision after full digest for %q and %q", previous, item.key)
			}
			seenFull[full] = item.key
			anchors[item.key] = full
		}
	}
	return anchors, nil
}

func renderFindingsMarkdownGroups(findings []*engine.Finding, db *types.Database, headingLevel int, anchors map[string]string) string {
	if len(findings) == 0 {
		return "_No detector produced a finding. This does not certify that the project is safe._\n\n"
	}
	var sb strings.Builder
	projectRoot := reportRootFromDB(db)
	grouped := groupFindings(findings)
	issueCounter := 1
	for _, severity := range renderSeverityOrder(grouped) {
		groups := grouped[severity]
		sortGroups(groups)
		for _, group := range groups {
			occurrences := append([]*engine.Finding(nil), group.Findings...)
			engine.SortFindings(occurrences)
			if anchor := anchors[group.Key]; anchor != "" {
				fmt.Fprintf(&sb, "<a id=\"%s\"></a>\n\n", anchor)
			}
			fmt.Fprintf(&sb, "%s %s-%d — %s\n\n", strings.Repeat("#", headingLevel), severity, issueCounter, group.Title)
			issueCounter++
			fmt.Fprintf(&sb, "- **Severity:** `%s`\n", severity)
			if group.Findings[0].Confidence != "" {
				fmt.Fprintf(&sb, "- **Confidence:** `%s`\n", group.Findings[0].Confidence)
			}
			fmt.Fprintf(&sb, "- **Template:** `%s`\n- **Locations:** %d occurrence(s)\n", group.TemplateID, len(occurrences))
			for _, f := range occurrences {
				fmt.Fprintf(&sb, "  - `%s`\n", formatLocation(projectRoot, f))
			}
			fmt.Fprintf(&sb, "\n%s Description\n\n", strings.Repeat("#", headingLevel+1))
			if group.Message == "" {
				sb.WriteString("_No description available._\n\n")
			} else {
				sb.WriteString(group.Message + "\n\n")
			}
			for _, f := range occurrences {
				fmt.Fprintf(&sb, "<details>\n<summary>%s</summary>\n\n", formatLocation(projectRoot, f))
				sb.WriteString(renderFindingTraceMarkdown(projectRoot, f))
				sb.WriteString(renderRelatedLocationsMarkdown(projectRoot, f, db))
				if len(f.Related) == 0 {
					code := extractCodeForFinding(f, 3, db)
					fence := mdFence(code)
					sb.WriteString(fence + "solidity\n" + code)
					if !strings.HasSuffix(code, "\n") {
						sb.WriteString("\n")
					}
					sb.WriteString(fence + "\n\n")
				}
				sb.WriteString("</details>\n\n")
			}
			fmt.Fprintf(&sb, "%s Recommendation\n\n", strings.Repeat("#", headingLevel+1))
			if group.Recommendation == "" {
				sb.WriteString("Review the code at the specified locations and apply appropriate security measures.\n\n")
			} else {
				sb.WriteString(group.Recommendation + "\n\n")
			}
			if group.Fix != "" {
				fmt.Fprintf(&sb, "%s Suggested Fix\n\n%s\n\n", strings.Repeat("#", headingLevel+1), group.Fix)
			}
			if len(group.References) > 0 {
				fmt.Fprintf(&sb, "%s References\n\n", strings.Repeat("#", headingLevel+1))
				for _, ref := range group.References {
					fmt.Fprintf(&sb, "- %s\n", ref)
				}
				sb.WriteString("\n")
			}
			sb.WriteString("---\n\n")
		}
	}
	return sb.String()
}

// formatLocation formats a finding location as a string
// formatLocation renders a finding's location for human-readable reports.
// Uses the relative path under the explicit project root when available so reviewers
// can disambiguate duplicate filenames (e.g. /src/Token.sol vs
// /test/mocks/Token.sol); falls back to basename if the location is outside
// the project root or the project root is unknown.
func formatLocation(projectRoot string, f *engine.Finding) string {
	location := relPathForReport(projectRoot, f.Location.File)
	if f.Location.Contract != "" {
		location += " :: " + f.Location.Contract
	}
	if f.Location.Function != "" {
		location += "." + f.Location.Function + "()"
	}
	if f.Location.Line > 0 {
		location += fmt.Sprintf(":%d", f.Location.Line)
	}
	return location
}

// relPathForReport returns the path relative to the explicit project root when
// possible.
func relPathForReport(projectRoot, absFile string) string {
	if projectRoot != "" && absFile != "" {
		if rel, err := filepath.Rel(projectRoot, absFile); err == nil && rel != ".." && !filepath.IsAbs(rel) && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return rel
		}
	}
	return filepath.Base(absFile)
}

func reportRootFromDB(db *types.Database) string {
	if db == nil {
		return ""
	}
	return db.ProjectRoot
}

// countUniqueIssues counts distinct issue groups, matching exactly how
// groupFindings buckets findings (so the header total equals the number of
// rendered headings — empty-TemplateID findings get distinct synthetic keys
// rather than collapsing to one).
func countUniqueIssues(findings []*engine.Finding) int {
	grouped := groupFindings(findings)
	n := 0
	for _, groups := range grouped {
		n += len(groups)
	}
	return n
}

func renderFindingTraceMarkdown(projectRoot string, f *engine.Finding) string {
	if f == nil {
		return ""
	}
	var sb strings.Builder
	if f.Location.File != "" {
		// Project-relative, like formatLocation — avoid leaking the auditor's
		// absolute filesystem layout into a shareable report.
		sb.WriteString(fmt.Sprintf("**File:** `%s`\n\n", relPathForReport(projectRoot, f.Location.File)))
	}
	if f.EntryPoint != nil && f.EntryPoint.Function != "" {
		fqn := f.EntryPoint.Function
		if f.EntryPoint.Contract != "" {
			fqn = f.EntryPoint.Contract + "." + f.EntryPoint.Function
		}
		note := "fix-here"
		if f.EntryPoint.AuthVerdict != "" {
			note = fmt.Sprintf("fix-here, auth: %s", f.EntryPoint.AuthVerdict)
		}
		sb.WriteString(fmt.Sprintf("**Entry point (%s):** `%s`\n\n", note, fqn))
	}
	if f.Reachability != nil && len(f.Reachability.Steps) > 0 {
		sb.WriteString("**Reachability path** (entry → … → host of dangerous statement):\n\n")
		for i, s := range f.Reachability.Steps {
			dots := strings.Repeat(".", i+1)
			fqn := s.Function
			if s.Contract != "" && s.Function != "" {
				fqn = s.Contract + "." + s.Function
			}
			label := fmt.Sprintf("`%s()`", fqn)
			// Bold the last hop — that's the host of the dangerous statement.
			if i == len(f.Reachability.Steps)-1 {
				label = fmt.Sprintf("**`%s()`**", fqn)
			}
			meta := []string{}
			if s.Visibility != "" {
				meta = append(meta, s.Visibility)
			}
			if s.Line > 0 {
				meta = append(meta, fmt.Sprintf("L%d", s.Line))
			}
			tail := ""
			if i == len(f.Reachability.Steps)-1 {
				tail = " ← dangerous statement"
			} else if i == 0 {
				tail = " ← entry"
			}
			metaStr := ""
			if len(meta) > 0 {
				metaStr = fmt.Sprintf(" *(%s)*", strings.Join(meta, ", "))
			}
			sb.WriteString(fmt.Sprintf("- `%s` %s%s%s\n", dots, label, metaStr, tail))
		}
		sb.WriteString("\n")
	}
	if f.PrimaryAST != nil && (f.PrimaryAST.Kind != "" || f.PrimaryAST.Name != "") {
		sb.WriteString(fmt.Sprintf("**Matched node:** `%s`", f.PrimaryAST.Kind))
		if f.PrimaryAST.Name != "" {
			sb.WriteString(fmt.Sprintf(" (`%s`)", f.PrimaryAST.Name))
		}
		sb.WriteString("\n\n")
	}
	return sb.String()
}

// renderFindingTraceHTML is the HTML counterpart of renderFindingTraceMarkdown.
// It produces a small, semantic block — a definition list for the headers and
// a nested-margin <ol> for the call chain. CSS classes are namespaced so a
// theme can style them without conflicting with the host page.
func renderFindingTraceHTML(projectRoot string, f *engine.Finding) string {
	if f == nil {
		return ""
	}
	var sb strings.Builder
	sb.WriteString(`<div class="w3a-trace">`)
	if f.Location.File != "" {
		sb.WriteString(fmt.Sprintf(`<div class="w3a-trace-file"><span class="w3a-trace-label">File:</span> <code>%s</code></div>`, htmlEscape(relPathForReport(projectRoot, f.Location.File))))
	}
	if f.EntryPoint != nil && f.EntryPoint.Function != "" {
		fqn := f.EntryPoint.Function
		if f.EntryPoint.Contract != "" {
			fqn = f.EntryPoint.Contract + "." + f.EntryPoint.Function
		}
		note := "fix-here"
		if f.EntryPoint.AuthVerdict != "" {
			note = fmt.Sprintf("fix-here, auth: %s", f.EntryPoint.AuthVerdict)
		}
		sb.WriteString(fmt.Sprintf(`<div class="w3a-trace-entry"><span class="w3a-trace-label">Entry point (%s):</span> <code>%s</code></div>`,
			htmlEscape(note), htmlEscape(fqn)))
	}
	if f.Reachability != nil && len(f.Reachability.Steps) > 0 {
		sb.WriteString(`<div class="w3a-trace-path-label">Reachability path (entry → … → host of dangerous statement):</div>`)
		sb.WriteString(`<ol class="w3a-trace-path">`)
		last := len(f.Reachability.Steps) - 1
		for i, s := range f.Reachability.Steps {
			fqn := s.Function
			if s.Contract != "" && s.Function != "" {
				fqn = s.Contract + "." + s.Function
			}
			tail := ""
			if i == last {
				tail = ` <span class="w3a-trace-host">← dangerous statement</span>`
			} else if i == 0 {
				tail = ` <span class="w3a-trace-entry-arrow">← entry</span>`
			}
			meta := []string{}
			if s.Visibility != "" {
				meta = append(meta, htmlEscape(s.Visibility))
			}
			if s.Line > 0 {
				meta = append(meta, fmt.Sprintf("L%d", s.Line))
			}
			metaStr := ""
			if len(meta) > 0 {
				metaStr = fmt.Sprintf(` <span class="w3a-trace-meta">(%s)</span>`, strings.Join(meta, ", "))
			}
			// Inline margin-left scales with depth so the user gets the same
			// "dotted level" feel as the Markdown variant.
			indent := i * 16
			boldOpen, boldClose := "", ""
			if i == last {
				boldOpen, boldClose = "<strong>", "</strong>"
			}
			sb.WriteString(fmt.Sprintf(
				`<li class="w3a-trace-step" style="margin-left:%dpx"><span class="w3a-trace-dots">%s</span> %s<code>%s()</code>%s%s%s</li>`,
				indent, strings.Repeat(".", i+1), boldOpen, htmlEscape(fqn), boldClose, metaStr, tail,
			))
		}
		sb.WriteString(`</ol>`)
	}
	if f.PrimaryAST != nil && (f.PrimaryAST.Kind != "" || f.PrimaryAST.Name != "") {
		extra := ""
		if f.PrimaryAST.Name != "" {
			extra = fmt.Sprintf(" (<code>%s</code>)", htmlEscape(f.PrimaryAST.Name))
		}
		sb.WriteString(fmt.Sprintf(`<div class="w3a-trace-node"><span class="w3a-trace-label">Matched node:</span> <code>%s</code>%s</div>`,
			htmlEscape(f.PrimaryAST.Kind), extra))
	}
	sb.WriteString(`</div>`)
	return sb.String()
}

// htmlEscape escapes text for safe interpolation into HTML element content AND
// attribute values. Findings embed attacker-controlled material — the scanned
// contract's own source code appears in the code excerpt, and third-party
// template packs supply titles/messages — so every interpolation must be
// escaped to prevent stored XSS when the report is opened in a browser.
func htmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		"\"", "&quot;",
		"'", "&#39;",
	)
	return r.Replace(s)
}

// safeHref returns url if it is an http(s) link, escaped for an attribute
// context; otherwise "" (so non-web schemes like javascript: are dropped).
func safeHref(url string) string {
	if strings.HasPrefix(url, "http://") || strings.HasPrefix(url, "https://") {
		return htmlEscape(url)
	}
	return ""
}

// mdFence returns a backtick fence at least three long and longer than any
// backtick run inside content, so an excerpt containing ``` cannot break out of
// its code block and inject Markdown/HTML into the rendered report.
func mdFence(content string) string {
	longest := 0
	run := 0
	for _, r := range content {
		if r == '`' {
			run++
			if run > longest {
				longest = run
			}
		} else {
			run = 0
		}
	}
	n := 3
	if longest >= n {
		n = longest + 1
	}
	return strings.Repeat("`", n)
}

// sortGroups orders grouped findings deterministically (by TemplateID then
// Title) so reports diff cleanly across runs regardless of finding order.
func sortGroups(groups []*GroupedFinding) {
	sort.SliceStable(groups, func(i, j int) bool {
		if groups[i].TemplateID != groups[j].TemplateID {
			return groups[i].TemplateID < groups[j].TemplateID
		}
		if groups[i].Title != groups[j].Title {
			return groups[i].Title < groups[j].Title
		}
		return groups[i].Key < groups[j].Key
	})
}
