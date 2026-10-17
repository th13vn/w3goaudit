package report

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"

	"github.com/th13vn/w3goaudit/pkg/engine"
)

type FindingBaseline struct {
	Findings []BaselineFinding `json:"findings"`
}
type BaselineFinding struct {
	FindingID    string `json:"findingId"`
	OccurrenceID string `json:"occurrenceId"`
}
type BaselineDocument struct {
	Provenance *ScanProvenance   `json:"provenance"`
	Findings   []*engine.Finding `json:"findings"`
}
type BaselineComparison struct {
	Comparable bool     `json:"comparable"`
	Reasons    []string `json:"reasons"`
	New        []string `json:"new"`
	Unchanged  []string `json:"unchanged"`
	Resolved   []string `json:"resolved"`
	Unverified []string `json:"unverified"`
}

func LoadBaselineDocument(path string) (*BaselineDocument, error) {
	raw, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	var doc BaselineDocument
	if e = json.Unmarshal(raw, &doc); e != nil {
		return nil, e
	}
	if doc.Findings == nil {
		return nil, fmt.Errorf("baseline must contain a findings array")
	}
	return &doc, nil
}
func CompareFindingBaseline(current []*engine.Finding, p *ScanProvenance, old *BaselineDocument) *BaselineComparison {
	result := &BaselineComparison{Comparable: true, Reasons: []string{}, New: []string{}, Unchanged: []string{}, Resolved: []string{}, Unverified: []string{}}
	if old == nil || old.Provenance == nil || p == nil || p.IdentityVersion == "" {
		result.Reasons = append(result.Reasons, "provenance unavailable")
	} else {
		previous := old.Provenance
		if previous.IdentityVersion != p.IdentityVersion {
			result.Reasons = append(result.Reasons, "identity version changed")
		}
		if previous.CoreVersion != p.CoreVersion || previous.ParserVersion != p.ParserVersion {
			result.Reasons = append(result.Reasons, "core/parser version changed")
		}
		if previous.RulesDigest != p.RulesDigest || previous.FilterDigest != p.FilterDigest {
			result.Reasons = append(result.Reasons, "rules/filters changed")
		}
		if previous.ScopeDigest != p.ScopeDigest {
			result.Reasons = append(result.Reasons, "source scope changed")
		}
		if p.DiagnosticLoss > previous.DiagnosticLoss || p.WorkflowLoss > previous.WorkflowLoss {
			result.Reasons = append(result.Reasons, "coverage regressed")
		}
		if p.DiagnosticLoss > 0 || previous.DiagnosticLoss > 0 {
			result.Reasons = append(result.Reasons, "source analysis is incomplete")
		}
	}
	result.Comparable = len(result.Reasons) == 0
	before, after := map[string]bool{}, map[string]bool{}
	if old != nil {
		for _, f := range old.Findings {
			if f != nil {
				before[f.OccurrenceID] = true
			}
		}
	}
	for _, f := range current {
		if f == nil {
			continue
		}
		after[f.OccurrenceID] = true
		if before[f.OccurrenceID] {
			result.Unchanged = append(result.Unchanged, f.OccurrenceID)
		} else {
			result.New = append(result.New, f.OccurrenceID)
		}
	}
	for id := range before {
		if !after[id] {
			if result.Comparable {
				result.Resolved = append(result.Resolved, id)
			} else {
				result.Unverified = append(result.Unverified, id)
			}
		}
	}
	sort.Strings(result.New)
	sort.Strings(result.Unchanged)
	sort.Strings(result.Resolved)
	sort.Strings(result.Unverified)
	return result
}

func LoadFindingBaseline(path string) (map[string]bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read baseline: %w", err)
	}
	var doc struct {
		Findings []*engine.Finding `json:"findings"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("decode baseline: %w", err)
	}
	seen := map[string]bool{}
	for _, f := range doc.Findings {
		if f == nil {
			continue
		}
		if f.OccurrenceID != "" {
			seen[f.OccurrenceID] = true
		} else if f.FindingID != "" {
			seen[f.FindingID] = true
		}
	}
	return seen, nil
}

func CountNewFindings(findings []*engine.Finding, baseline map[string]bool) int {
	n := 0
	for _, f := range findings {
		if f == nil {
			continue
		}
		id := f.OccurrenceID
		if id == "" {
			id = f.FindingID
		}
		if id == "" || !baseline[id] {
			n++
		}
	}
	return n
}
