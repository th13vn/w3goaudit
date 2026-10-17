package report

import (
	"strings"

	"github.com/th13vn/w3goaudit/pkg/engine"
	"github.com/th13vn/w3goaudit/pkg/types"
)

// WorkflowsJSON is structured audit evidence. Mermaid, image and layout data
// belong to human Markdown/HTML, never to the AI/extension record contract.
type WorkflowsJSON struct {
	SchemaVersion    string                `json:"schemaVersion"`
	FactsVersion     string                `json:"factsVersion"`
	Available        bool                  `json:"available"`
	AnalysisComplete bool                  `json:"analysisComplete"`
	Limitations      []string              `json:"limitations"`
	Roots            []WorkflowRootJSON    `json:"roots"`
	Graphs           []types.WorkflowGraph `json:"graphs"`
}

type WorkflowRootJSON struct {
	types.WorkflowRoot
	FindingIndexes []int            `json:"findingIndexes"`
	FlowFindings   map[string][]int `json:"flowFindings"`
}

func BuildWorkflowsJSON(db *types.Database, findings []*engine.Finding) *WorkflowsJSON {
	doc := &WorkflowsJSON{SchemaVersion: SchemaVersion, FactsVersion: types.WorkflowFactsVersion, Limitations: []string{}, Roots: []WorkflowRootJSON{}, Graphs: []types.WorkflowGraph{}}
	w, err := db.WorkflowSnapshot()
	if err != nil {
		doc.Limitations = append(doc.Limitations, err.Error())
		return doc
	}
	doc.Available = true
	doc.AnalysisComplete = db.AnalysisComplete() && workflowComplete(w)
	doc.Graphs = w.Graphs
	nodes := map[string]types.WorkflowNode{}
	for _, g := range w.Graphs {
		for _, n := range g.Nodes {
			nodes[n.ID] = n
		}
	}
	for _, root := range w.Roots {
		r := WorkflowRootJSON{WorkflowRoot: root, FindingIndexes: []int{}, FlowFindings: map[string][]int{}}
		file, contract, selector := types.ParseFunctionID(root.FunctionID)
		for i, f := range findings {
			if f != nil && f.Location.File == file && f.Location.Contract == contract && findingFunctionMatches(selector, f.Location.Function) {
				r.FindingIndexes = append(r.FindingIndexes, i)
			}
			if f != nil {
				for _, flow := range root.Flows {
					for _, id := range flow.Steps {
						n := nodes[id]
						if n.Kind != "entry" && n.Kind != "exit" && findingNodeRangeMatches(f.Location, n.Range) {
							r.FlowFindings[flow.ID] = append(r.FlowFindings[flow.ID], i)
							break
						}
					}
				}
			}
		}
		doc.Roots = append(doc.Roots, r)
	}
	if !doc.AnalysisComplete {
		doc.Limitations = append(doc.Limitations, "one or more workflow graphs or flow pages are limited; inspect each flow omission before treating its result as complete")
	}
	return doc
}

func workflowComplete(w *types.WorkflowInventory) bool {
	if w == nil || len(w.Omissions) > 0 {
		return false
	}
	for _, graph := range w.Graphs {
		if graph.Status != "complete" || len(graph.Omissions) > 0 {
			return false
		}
	}
	for _, root := range w.Roots {
		if root.Status != "complete" || root.Count.Kind != "exact" || len(root.Omissions) > 0 {
			return false
		}
		for _, flow := range root.Flows {
			if flow.Status != "complete" || flow.Result == "unknown" || flow.Result == "truncated" || len(flow.Omissions) > 0 {
				return false
			}
		}
	}
	return true
}

func findingFunctionMatches(selector, function string) bool {
	if selector == function || selector == function+"()" {
		return true
	}
	return strings.HasPrefix(selector, function+"(")
}
