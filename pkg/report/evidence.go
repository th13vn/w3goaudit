package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/th13vn/w3goaudit/pkg/engine"
	"github.com/th13vn/w3goaudit/pkg/types"
)

const (
	DefaultEvidenceMaxNodes = 1000
	DefaultEvidenceMaxFlows = 16
	DefaultEvidenceMaxDepth = 12
	DefaultEvidenceMaxBytes = 256 << 10
	HardEvidenceMaxNodes    = 10000
	HardEvidenceMaxFlows    = 128
	HardEvidenceMaxDepth    = 64
	HardEvidenceMaxBytes    = 2 << 20
)

type EvidenceQuery struct {
	Target     string
	TargetKind string
	FlowID     string
	MaxNodes   int
	MaxFlows   int
	MaxDepth   int
	MaxBytes   int
	Findings   []*engine.Finding
	Cursor     string
}

type EvidencePacket struct {
	SchemaVersion    string             `json:"schemaVersion"`
	FactsVersion     string             `json:"factsVersion"`
	Available        bool               `json:"available"`
	AnalysisComplete bool               `json:"analysisComplete"`
	Target           string             `json:"target"`
	Roots            []EvidenceRoot     `json:"roots"`
	Citations        []EvidenceCitation `json:"citations"`
	Limitations      []string           `json:"limitations"`
	Limits           EvidenceLimits     `json:"limits"`
	NextCursor       string             `json:"nextCursor,omitempty"`
	Findings         []*engine.Finding  `json:"findings,omitempty"`
	cursorForOffset  func(int) string
	pageOffset       int
}

type EvidenceLimits struct {
	MaxNodes  int  `json:"maxNodes"`
	MaxFlows  int  `json:"maxFlows"`
	MaxDepth  int  `json:"maxDepth"`
	MaxBytes  int  `json:"maxBytes"`
	Truncated bool `json:"truncated"`
}
type EvidenceCitation struct {
	ID    string                    `json:"id"`
	Range types.SemanticSourceRange `json:"range"`
	Text  string                    `json:"text,omitempty"`
}
type EvidenceRoot struct {
	ID         string                   `json:"id"`
	FunctionID string                   `json:"functionId"`
	Category   string                   `json:"category"`
	Count      types.WorkflowCount      `json:"count"`
	Flows      []EvidenceFlow           `json:"flows"`
	Omissions  []types.WorkflowOmission `json:"omissions"`
}
type EvidenceFlow struct {
	ID          string                   `json:"id"`
	Number      int                      `json:"number"`
	Result      string                   `json:"result"`
	Status      string                   `json:"status"`
	Conditions  []EvidenceCondition      `json:"conditions"`
	Steps       []EvidenceStep           `json:"steps"`
	StateReads  []string                 `json:"stateReads,omitempty"`
	StateWrites []string                 `json:"stateWrites,omitempty"`
	Omissions   []types.WorkflowOmission `json:"omissions"`
}
type EvidenceCondition struct {
	ID         string                    `json:"id"`
	Expression string                    `json:"expression"`
	Outcome    string                    `json:"outcome"`
	Range      types.SemanticSourceRange `json:"range"`
}
type EvidenceStep struct {
	ID         string                    `json:"id"`
	Kind       string                    `json:"kind"`
	CitationID string                    `json:"citationId,omitempty"`
	Range      types.SemanticSourceRange `json:"range"`
	TargetID   string                    `json:"targetId,omitempty"`
	BoundaryID string                    `json:"boundaryId,omitempty"`
	Sources    []types.BoundaryValue     `json:"sources,omitempty"`
	SinkKind   string                    `json:"sinkKind,omitempty"`
}

func QueryEvidence(db *types.Database, q EvidenceQuery) (*EvidencePacket, error) {
	if db == nil {
		return nil, fmt.Errorf("evidence target %q not found: database is nil", q.Target)
	}
	l := EvidenceLimits{MaxNodes: q.MaxNodes, MaxFlows: q.MaxFlows, MaxDepth: q.MaxDepth, MaxBytes: q.MaxBytes}
	if l.MaxNodes <= 0 {
		l.MaxNodes = DefaultEvidenceMaxNodes
	}
	if l.MaxFlows <= 0 {
		l.MaxFlows = DefaultEvidenceMaxFlows
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = DefaultEvidenceMaxDepth
	}
	if l.MaxBytes <= 0 {
		l.MaxBytes = DefaultEvidenceMaxBytes
	}
	if l.MaxBytes < 256 {
		return nil, fmt.Errorf("max-bytes must be at least 256")
	}
	if l.MaxNodes > HardEvidenceMaxNodes || l.MaxFlows > HardEvidenceMaxFlows || l.MaxDepth > HardEvidenceMaxDepth || l.MaxBytes > HardEvidenceMaxBytes {
		return nil, fmt.Errorf("evidence limits exceed hard ceiling")
	}
	target, err := normalizeEvidenceTarget(db, q)
	if err != nil {
		return nil, err
	}
	q.Target = target
	if err := resolveTypedEvidenceTarget(db, &q); err != nil {
		return nil, err
	}
	p := &EvidencePacket{SchemaVersion: SchemaVersion, FactsVersion: types.WorkflowFactsVersion, Target: target, Roots: []EvidenceRoot{}, Citations: []EvidenceCitation{}, Limitations: []string{}, Limits: l}
	p.Findings = selectedEvidenceFindings(q)
	w, err := db.WorkflowSnapshot()
	if err != nil {
		p.Limitations = append(p.Limitations, err.Error())
		return p, nil
	}
	p.Available = true
	p.AnalysisComplete = workflowComplete(w)
	nodes := map[string]types.WorkflowNode{}
	owners := map[string]string{}
	conds := map[string]types.WorkflowCondition{}
	for _, g := range w.Graphs {
		for _, n := range g.Nodes {
			nodes[n.ID] = n
			owners[n.ID] = g.ID
		}
		for _, c := range g.Conditions {
			conds[c.ID] = c
		}
	}
	byKey := map[string]string{}
	count := 0
	flowCount := 0
	offset, err := evidenceCursorOffset(db, q)
	if err != nil {
		return nil, err
	}
	p.pageOffset = offset
	p.cursorForOffset = func(n int) string { return makeEvidenceCursor(db, q, n) }
	seen := 0
	matched := 0
	for _, r := range w.Roots {
		if !evidenceRootMatches(q, r) {
			continue
		}
		er := EvidenceRoot{ID: r.ID, FunctionID: r.FunctionID, Category: r.Category, Count: r.Count, Flows: []EvidenceFlow{}, Omissions: append([]types.WorkflowOmission(nil), r.Omissions...)}
		for _, f := range r.Flows {
			if !evidenceFlowMatchesQuery(q, f, nodes) {
				continue
			}
			matched++
			if seen < offset {
				seen++
				continue
			}
			if flowCount >= l.MaxFlows {
				p.Limits.Truncated = true
				p.NextCursor = makeEvidenceCursor(db, q, seen)
				break
			}
			if f.CallDepth > l.MaxDepth {
				p.Limits.Truncated = true
				p.Limitations = append(p.Limitations, "workflow.depth_limit")
				continue
			}
			ef := evidenceFlow(f, db, nodes, conds, byKey, p)
			count += len(ef.Steps)
			if count > l.MaxNodes {
				if flowCount == 0 {
					return nil, fmt.Errorf("max-nodes cannot fit the next complete flow; increase the node budget")
				}
				p.Limits.Truncated = true
				p.NextCursor = makeEvidenceCursor(db, q, seen)
				p.Limitations = append(p.Limitations, "workflow.node_limit")
				break
			}
			er.Flows = append(er.Flows, ef)
			flowCount++
			seen++
		}
		if len(er.Flows) > 0 || seen == 0 {
			p.Roots = append(p.Roots, er)
		}
	}
	pruneEvidenceCitations(p)
	if matched == 0 {
		return nil, fmt.Errorf("evidence target %q has no matching flow", q.Target)
	}
	if len(p.Roots) == 0 {
		return nil, fmt.Errorf("evidence target %q not found", q.Target)
	}
	if p.Limits.Truncated {
		p.AnalysisComplete = false
		p.Limitations = append(p.Limitations, "workflow.evidence_limit")
	}
	if raw, e := json.Marshal(p); e == nil && len(raw) > l.MaxBytes {
		p.Limits.Truncated = true
		p.Limitations = append(p.Limitations, "workflow.byte_limit")
		trimEvidence(p, l.MaxBytes)
	}
	if raw, _ := json.Marshal(p); len(raw) > l.MaxBytes {
		return nil, fmt.Errorf("max-bytes cannot fit evidence metadata; increase the byte budget")
	}
	return p, nil
}

func normalizeEvidenceTarget(db *types.Database, q EvidenceQuery) (string, error) {
	if q.TargetKind == "finding" || q.TargetKind == "occurrence" || q.TargetKind == "state" {
		return q.Target, nil
	}
	if q.TargetKind == "contract" {
		if c := db.GetContractByID(q.Target); c != nil {
			return c.ID, nil
		}
		var ids []string
		for _, c := range db.Contracts {
			if c != nil && c.Name == q.Target {
				ids = append(ids, c.ID)
			}
		}
		sort.Strings(ids)
		if len(ids) > 1 {
			return "", fmt.Errorf("ambiguous evidence contract %q: %s", q.Target, strings.Join(ids, ", "))
		}
		if len(ids) == 1 {
			return ids[0], nil
		}
		return q.Target, nil
	}
	if q.Target == "" || strings.Contains(q.Target, "#") {
		return q.Target, nil
	}
	ids := []string{}
	for _, c := range db.Contracts {
		if c == nil {
			continue
		}
		for _, f := range c.Functions {
			if f != nil && (f.Name == q.Target || f.Selector == q.Target) {
				ids = append(ids, types.MakeFunctionID(c.SourceFile, c.Name, f.Selector))
			}
		}
	}
	for _, f := range db.FreeFunctions {
		if f != nil && (f.Name == q.Target || f.Selector == q.Target) {
			ids = append(ids, types.MakeFunctionID(f.SourceFile, "$file", f.Selector))
		}
	}
	if len(ids) == 1 {
		return ids[0], nil
	}
	if len(ids) > 1 {
		sort.Strings(ids)
		return "", fmt.Errorf("ambiguous evidence target %q: %s", q.Target, strings.Join(ids, ", "))
	}
	return q.Target, nil
}
func evidenceRootMatches(q EvidenceQuery, r types.WorkflowRoot) bool {
	if q.TargetKind == "state" {
		return true
	}
	if q.TargetKind == "flow" {
		for _, f := range r.Flows {
			if f.ID == q.Target {
				return true
			}
		}
		return false
	}
	if q.TargetKind == "finding" || q.TargetKind == "occurrence" {
		return findingRootMatches(q, r)
	}
	if q.TargetKind == "contract" {
		return r.RuntimeContractID == q.Target
	}
	return q.Target == r.ID || q.Target == r.FunctionID || q.Target == shortEvidenceFunctionID(r.FunctionID)
}
func shortEvidenceFunctionID(id string) string {
	if i := strings.LastIndex(id, "#"); i >= 0 {
		return id[i+1:]
	}
	return id
}
func evidenceFlow(f types.WorkflowFlow, db *types.Database, nodes map[string]types.WorkflowNode, conds map[string]types.WorkflowCondition, byKey map[string]string, p *EvidencePacket) EvidenceFlow {
	ef := EvidenceFlow{ID: f.ID, Number: f.Number, Result: f.Result, Status: f.Status, StateReads: append([]string(nil), f.StateReads...), StateWrites: append([]string(nil), f.StateWrites...), Omissions: append([]types.WorkflowOmission(nil), f.Omissions...)}
	for _, d := range f.Conditions {
		c := conds[d.ConditionID]
		expression := d.Expression
		if expression == "" {
			expression = c.Expression
		}
		ef.Conditions = append(ef.Conditions, EvidenceCondition{ID: c.ID, Expression: expression, Outcome: d.Outcome, Range: c.Range})
	}
	for _, id := range f.Steps {
		n := nodes[id]
		key := fmt.Sprintf("%s:%d:%d:%d:%d", n.Range.File, n.Range.StartByte, n.Range.EndByte, n.Range.StartLine, n.Range.StartCol)
		cid := byKey[key]
		if cid == "" {
			cid = fmt.Sprintf("citation:%d", len(p.Citations)+1)
			byKey[key] = cid
			p.Citations = append(p.Citations, EvidenceCitation{ID: cid, Range: n.Range, Text: workflowSourceText(db, n.Range)})
		}
		step := EvidenceStep{ID: id, Kind: n.Kind, CitationID: cid, Range: n.Range, TargetID: n.TargetID}
		joinEvidenceBoundary(db, n, &step)
		ef.Steps = append(ef.Steps, step)
	}
	return ef
}
func trimEvidence(p *EvidencePacket, max int) {
	for len(p.Roots) > 0 {
		pruneEvidenceCitations(p)
		raw, _ := json.Marshal(p)
		if len(raw) <= max {
			return
		}
		r := &p.Roots[len(p.Roots)-1]
		if len(r.Flows) > 0 {
			r.Flows = r.Flows[:len(r.Flows)-1]
			p.AnalysisComplete = false
			p.Limits.Truncated = true
			if p.cursorForOffset != nil {
				count := 0
				for _, root := range p.Roots {
					count += len(root.Flows)
				}
				p.NextCursor = p.cursorForOffset(p.pageOffset + count)
			}
		} else {
			if len(p.Roots) == 1 {
				return
			}
			p.Roots = p.Roots[:len(p.Roots)-1]
		}
	}
	pruneEvidenceCitations(p)
}
func pruneEvidenceCitations(p *EvidencePacket) {
	used := map[string]bool{}
	for _, r := range p.Roots {
		for _, f := range r.Flows {
			for _, s := range f.Steps {
				used[s.CitationID] = true
			}
		}
	}
	citations := []EvidenceCitation{}
	for _, c := range p.Citations {
		if used[c.ID] {
			citations = append(citations, c)
		}
	}
	p.Citations = citations
}
func RenderEvidenceJSON(p *EvidencePacket) string {
	raw, _ := json.Marshal(p)
	if p.Limits.MaxBytes > 0 && len(raw) > p.Limits.MaxBytes {
		trimEvidence(p, p.Limits.MaxBytes)
		raw, _ = json.Marshal(p)
		if len(raw) > p.Limits.MaxBytes {
			return "{\"schemaVersion\":\"2.0.0\",\"available\":false,\"limits\":{\"truncated\":true},\"limitations\":[\"byte budget too small for metadata\"]}"
		}
	}
	return string(raw)
}
func RenderEvidenceMarkdown(p *EvidencePacket) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Evidence %s\n\n", p.Target)
	for _, f := range p.Findings {
		fmt.Fprintf(&b, "## Finding %s\n\n%s\n\n%s\n\n", f.TemplateID, f.Message, f.Recommendation)
	}
	for _, r := range p.Roots {
		fmt.Fprintf(&b, "## %s\n\n", shortEvidenceFunctionID(r.FunctionID))
		for _, f := range r.Flows {
			fmt.Fprintf(&b, "### Flow %d: %s\n\n", f.Number, f.Result)
			for _, d := range f.Conditions {
				fmt.Fprintf(&b, "- %s = %s\n", d.Expression, d.Outcome)
			}
			for _, s := range f.Steps {
				fmt.Fprintf(&b, "- citation %s (line %d)\n", s.CitationID, s.Range.StartLine)
			}
			fmt.Fprintf(&b, "State reads: %v\nState writes: %v\n\n", f.StateReads, f.StateWrites)
		}
	}
	for _, c := range p.Citations {
		fmt.Fprintf(&b, "\n%s %s:%d\n```solidity\n%s\n```\n", c.ID, c.Range.File, c.Range.StartLine, c.Text)
	}
	for _, l := range p.Limitations {
		fmt.Fprintf(&b, "Limit: %s\n", l)
	}
	if p.NextCursor != "" {
		fmt.Fprintf(&b, "Next cursor: %s\n", p.NextCursor)
	}
	if p.Limits.MaxBytes > 0 && b.Len() > p.Limits.MaxBytes {
		trimEvidence(p, p.Limits.MaxBytes/2)
		metadata := fmt.Sprintf("# Evidence %s\n\nTruncated at byte budget %d. Request fewer flows or use JSON.\nNext cursor: %s\n", p.Target, p.Limits.MaxBytes, p.NextCursor)
		if len(metadata) <= p.Limits.MaxBytes {
			return metadata
		}
		return RenderEvidenceJSON(p)
	}
	return b.String()
}
