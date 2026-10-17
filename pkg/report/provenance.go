package report

import (
	"encoding/json"
	"github.com/th13vn/w3goaudit/pkg/engine"
	"github.com/th13vn/w3goaudit/pkg/types"
	"path/filepath"
	"sort"
	"strings"
)

type ScanProvenance struct {
	IdentityVersion string `json:"identityVersion"`
	CoreVersion     string `json:"coreVersion"`
	ParserVersion   string `json:"parserVersion"`
	RulesDigest     string `json:"rulesDigest"`
	FilterDigest    string `json:"filterDigest"`
	ScopeDigest     string `json:"scopeDigest"`
	SourceDigest    string `json:"sourceDigest"`
	DiagnosticLoss  int    `json:"diagnosticLoss"`
	WorkflowLoss    int    `json:"workflowLoss"`
}

func BuildScanProvenance(db *types.Database, tool ToolMeta, rules, filters string) *ScanProvenance {
	p := &ScanProvenance{IdentityVersion: "2", CoreVersion: tool.Version, ParserVersion: "solast-go/v0.1.14", RulesDigest: rules, FilterDigest: fingerprintDigest(filters)}
	files, sources := []string{}, []string{}
	for path, sf := range db.SourceFiles {
		rel := path
		if r, e := filepath.Rel(db.ProjectRoot, path); e == nil && !strings.HasPrefix(r, "..") {
			rel = filepath.ToSlash(r)
		}
		files = append(files, rel)
		if sf != nil {
			sources = append(sources, rel+"="+fingerprintDigest(sf.Content))
		}
	}
	sort.Strings(files)
	sort.Strings(sources)
	p.ScopeDigest = fingerprintDigest(strings.Join(files, "\n"))
	p.SourceDigest = fingerprintDigest(strings.Join(sources, "\n"))
	for _, d := range db.Diagnostics {
		if d.Incomplete {
			p.DiagnosticLoss++
		}
	}
	if db.Workflows == nil {
		p.WorkflowLoss = 1
	} else {
		for _, g := range db.Workflows.Graphs {
			p.WorkflowLoss += len(g.Omissions)
		}
		for _, root := range db.Workflows.Roots {
			p.WorkflowLoss += len(root.Omissions)
			if root.Count.Kind == "bounded" || root.Count.Kind == "unknown" {
				p.WorkflowLoss++
			}
			for _, flow := range root.Flows {
				p.WorkflowLoss += len(flow.Omissions)
				if flow.Result == "unknown" || flow.Result == "truncated" {
					p.WorkflowLoss++
				}
			}
		}
	}
	return p
}
func RuleSetDigest(templates []*engine.Template) string {
	items := []string{}
	for _, t := range templates {
		raw, e := json.Marshal(t)
		if e == nil {
			items = append(items, string(raw))
		}
	}
	sort.Strings(items)
	return fingerprintDigest(strings.Join(items, "\n"))
}
