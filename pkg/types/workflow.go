package types

import (
	"errors"
	"slices"
	"strings"
)

const WorkflowFactsVersion = "1.0.0"

var ErrWorkflowFactsUnavailable = errors.New("workflow facts unavailable; rebuild the database from source")

// WorkflowInventory stores shared bodies and a numbered flow page per runtime
// root. Source text and rendered human diagrams do not belong in this model.
type WorkflowInventory struct {
	Version   string             `json:"version"`
	Graphs    []WorkflowGraph    `json:"graphs"`
	Roots     []WorkflowRoot     `json:"roots"`
	Omissions []WorkflowOmission `json:"omissions"`
}

type WorkflowGraph struct {
	ID         string              `json:"id"`
	EntryID    string              `json:"entryId"`
	Range      SemanticSourceRange `json:"range"`
	Status     string              `json:"status"`
	Nodes      []WorkflowNode      `json:"nodes"`
	Edges      []WorkflowEdge      `json:"edges"`
	Conditions []WorkflowCondition `json:"conditions"`
	Accesses   []WorkflowAccess    `json:"accesses"`
	Omissions  []WorkflowOmission  `json:"omissions"`
}

type WorkflowNode struct {
	ID       string              `json:"id"`
	Kind     string              `json:"kind"`
	ASTKind  string              `json:"astKind,omitempty"`
	Range    SemanticSourceRange `json:"range"`
	TargetID string              `json:"targetId,omitempty"`
	CallType CallType            `json:"callType,omitempty"`
}

type WorkflowEdge struct {
	ID          string `json:"id"`
	From        string `json:"from"`
	To          string `json:"to"`
	Kind        string `json:"kind"`
	ConditionID string `json:"conditionId,omitempty"`
	Outcome     string `json:"outcome,omitempty"`
}

type WorkflowCondition struct {
	ID         string              `json:"id"`
	NodeID     string              `json:"nodeId"`
	Range      SemanticSourceRange `json:"range"`
	Expression string              `json:"expression,omitempty"`
}

// WorkflowAccess is an observed access, not a committed transaction effect.
type WorkflowAccess struct {
	NodeID string              `json:"nodeId"`
	RefID  string              `json:"refId"`
	Kind   string              `json:"kind"`
	Range  SemanticSourceRange `json:"range"`
}

type WorkflowOmission struct {
	Code    string              `json:"code"`
	NodeID  string              `json:"nodeId,omitempty"`
	Message string              `json:"message,omitempty"`
	Range   SemanticSourceRange `json:"range"`
}

type WorkflowRoot struct {
	ID                string              `json:"id"`
	RuntimeContractID string              `json:"runtimeContractId"`
	FunctionID        string              `json:"functionId"`
	GraphID           string              `json:"graphId"`
	Category          string              `json:"category"`
	Range             SemanticSourceRange `json:"range"`
	Status            string              `json:"status"`
	Count             WorkflowCount       `json:"count"`
	Flows             []WorkflowFlow      `json:"flows"`
	Omissions         []WorkflowOmission  `json:"omissions"`
}

// Kind is exact, bounded, unknown or summary. Value counts listed model flows,
// never an unproven total of feasible EVM executions.
type WorkflowCount struct {
	Kind  string `json:"kind"`
	Value int    `json:"value"`
}

type WorkflowFlow struct {
	ID          string             `json:"id"`
	Number      int                `json:"number"`
	Result      string             `json:"result"`
	Status      string             `json:"status"`
	CallDepth   int                `json:"callDepth,omitempty"`
	Steps       []string           `json:"steps"`
	Conditions  []WorkflowDecision `json:"conditions"`
	StateReads  []string           `json:"stateReads,omitempty"`
	StateWrites []string           `json:"stateWrites,omitempty"`
	Omissions   []WorkflowOmission `json:"omissions"`
	// Bindings is transient traversal state. Serialized decisions carry the bound text.
	Bindings    map[string]string `json:"-"`
	ReturnValue string            `json:"-"`
	Layers      []string          `json:"-"`
}

// Decisions stay in execution order, including previously passed guards.
type WorkflowDecision struct {
	ConditionID string `json:"conditionId"`
	Outcome     string `json:"outcome"`
	Expression  string `json:"expression,omitempty"`
}

func (db *Database) WorkflowSnapshot() (*WorkflowInventory, error) {
	if db == nil || db.Workflows == nil || db.Workflows.Version != WorkflowFactsVersion {
		return nil, ErrWorkflowFactsUnavailable
	}
	if err := ValidateWorkflowInventory(db.Workflows); err != nil {
		return nil, err
	}
	return NormalizeWorkflowInventory(db.Workflows), nil
}

// NormalizeWorkflowInventory copies all slices. Lookup tables are sorted, but
// path steps and decisions preserve their execution order.
func NormalizeWorkflowInventory(src *WorkflowInventory) *WorkflowInventory {
	if src == nil {
		return nil
	}
	out := *src
	out.Graphs = append([]WorkflowGraph{}, src.Graphs...)
	for i := range out.Graphs {
		g := &out.Graphs[i]
		g.Nodes = append([]WorkflowNode{}, g.Nodes...)
		g.Edges = append([]WorkflowEdge{}, g.Edges...)
		g.Conditions = append([]WorkflowCondition{}, g.Conditions...)
		g.Accesses = append([]WorkflowAccess{}, g.Accesses...)
		g.Omissions = append([]WorkflowOmission{}, g.Omissions...)
		slices.SortFunc(g.Nodes, func(a, b WorkflowNode) int { return strings.Compare(a.ID, b.ID) })
		slices.SortFunc(g.Edges, func(a, b WorkflowEdge) int { return strings.Compare(a.ID, b.ID) })
		slices.SortFunc(g.Conditions, func(a, b WorkflowCondition) int { return strings.Compare(a.ID, b.ID) })
		slices.SortFunc(g.Accesses, func(a, b WorkflowAccess) int {
			if a.NodeID != b.NodeID {
				return strings.Compare(a.NodeID, b.NodeID)
			}
			return strings.Compare(a.Kind, b.Kind)
		})
		slices.SortFunc(g.Omissions, func(a, b WorkflowOmission) int {
			if a.Code != b.Code {
				return strings.Compare(a.Code, b.Code)
			}
			return strings.Compare(a.NodeID, b.NodeID)
		})
	}
	out.Roots = append([]WorkflowRoot{}, src.Roots...)
	for i := range out.Roots {
		r := &out.Roots[i]
		r.Omissions = append([]WorkflowOmission{}, r.Omissions...)
		r.Flows = append([]WorkflowFlow{}, r.Flows...)
		for j := range r.Flows {
			f := &r.Flows[j]
			f.Steps = append([]string{}, f.Steps...)
			f.Conditions = append([]WorkflowDecision{}, f.Conditions...)
			f.StateReads = append([]string{}, f.StateReads...)
			f.StateWrites = append([]string{}, f.StateWrites...)
			f.Omissions = append([]WorkflowOmission{}, f.Omissions...)
		}
		slices.SortFunc(r.Omissions, func(a, b WorkflowOmission) int {
			if a.Code != b.Code {
				return strings.Compare(a.Code, b.Code)
			}
			return strings.Compare(a.NodeID, b.NodeID)
		})
	}
	out.Omissions = append([]WorkflowOmission{}, src.Omissions...)
	slices.SortFunc(out.Omissions, func(a, b WorkflowOmission) int {
		if a.Code != b.Code {
			return strings.Compare(a.Code, b.Code)
		}
		return strings.Compare(a.NodeID, b.NodeID)
	})
	slices.SortFunc(out.Graphs, func(a, b WorkflowGraph) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(out.Roots, func(a, b WorkflowRoot) int { return strings.Compare(a.ID, b.ID) })
	return &out
}
