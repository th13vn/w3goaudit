package report

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/th13vn/w3goaudit/pkg/engine"
)

type FindingBaseline struct {
	Findings []BaselineFinding `json:"findings"`
}
type BaselineFinding struct {
	FindingID    string `json:"findingId"`
	OccurrenceID string `json:"occurrenceId"`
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
