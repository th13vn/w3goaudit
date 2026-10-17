package report

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/th13vn/w3goaudit/pkg/types"
	"sort"
	"strings"
)

func resolveTypedEvidenceTarget(db *types.Database, q *EvidenceQuery) error {
	switch q.TargetKind {
	case "", "function", "contract", "state":
		return nil
	case "flow":
		q.FlowID = q.Target
		return nil
	case "finding", "occurrence":
		for _, f := range q.Findings {
			if f != nil && (q.TargetKind == "finding" && f.FindingID == q.Target || q.TargetKind == "occurrence" && f.OccurrenceID == q.Target) {
				return nil
			}
		}
		return fmt.Errorf("%s %q not found; supply the matching result bundle findings", q.TargetKind, q.Target)
	default:
		return fmt.Errorf("unsupported evidence target kind %q", q.TargetKind)
	}
}
func findingRootMatches(q EvidenceQuery, r types.WorkflowRoot) bool {
	for _, f := range q.Findings {
		if f == nil || !(q.TargetKind == "finding" && f.FindingID == q.Target || q.TargetKind == "occurrence" && f.OccurrenceID == q.Target) {
			continue
		}
		file, contract, selector := types.ParseFunctionID(r.FunctionID)
		if f.EntryPoint != nil && f.EntryPoint.Function == r.FunctionID {
			return true
		}
		if file == f.Location.File && contract == f.Location.Contract && findingFunctionMatches(selector, f.Location.Function) {
			return true
		}
	}
	return false
}
func evidenceFlowHasState(f types.WorkflowFlow, id string) bool {
	for _, ref := range append(append([]string{}, f.StateReads...), f.StateWrites...) {
		if ref == id {
			return true
		}
	}
	return false
}
func joinEvidenceBoundary(db *types.Database, n types.WorkflowNode, step *EvidenceStep) {
	if db.Semantics == nil {
		return
	}
	for _, boundary := range db.Semantics.ExternalBoundaries {
		if boundary == nil || boundary.Range.File != n.Range.File || n.Range.EndByte <= n.Range.StartByte || boundary.Range.StartByte != n.Range.StartByte || boundary.Range.EndByte != n.Range.EndByte {
			continue
		}
		step.BoundaryID = boundary.ID
		step.SinkKind = boundary.Kind
		for _, v := range []*types.BoundaryValue{boundary.Receiver, boundary.Value, boundary.Gas} {
			if v != nil {
				step.Sources = append(step.Sources, *v)
			}
		}
		step.Sources = append(step.Sources, boundary.Arguments...)
		return
	}
}

type evidenceCursor struct {
	Digest string
	Offset int
}

func evidenceQueryDigest(db *types.Database, q EvidenceQuery) string {
	files := []string{}
	for path, sf := range db.SourceFiles {
		if sf != nil {
			files = append(files, path+"="+sf.Content)
		}
	}
	sort.Strings(files)
	raw, _ := json.Marshal(struct {
		Target, Kind, Flow string
		Files              []string
	}{q.Target, q.TargetKind, q.FlowID, files})
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}
func makeEvidenceCursor(db *types.Database, q EvidenceQuery, offset int) string {
	raw, _ := json.Marshal(evidenceCursor{evidenceQueryDigest(db, q), offset})
	return base64.RawURLEncoding.EncodeToString(raw)
}
func evidenceCursorOffset(db *types.Database, q EvidenceQuery) (int, error) {
	if q.Cursor == "" {
		return 0, nil
	}
	raw, e := base64.RawURLEncoding.DecodeString(q.Cursor)
	if e != nil {
		return 0, fmt.Errorf("invalid evidence cursor")
	}
	var c evidenceCursor
	if json.Unmarshal(raw, &c) != nil || c.Offset < 0 || !strings.EqualFold(c.Digest, evidenceQueryDigest(db, q)) {
		return 0, fmt.Errorf("evidence cursor does not match query/source snapshot")
	}
	return c.Offset, nil
}
