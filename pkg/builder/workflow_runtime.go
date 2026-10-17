package builder

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"

	"github.com/th13vn/w3goaudit/pkg/types"
)

const maxWorkflowFlows = 16

type workflowFrame struct {
	node      string
	layer     int
	depth     int
	bindings  map[string]string
	returnKey string
	layers    []string
}

type workflowWalk struct {
	db        *types.Database
	graphs    map[string]types.WorkflowGraph
	nodes     map[string]types.WorkflowNode
	edges     map[string][]types.WorkflowEdge
	owner     map[string]string
	root      types.WorkflowRoot
	layers    []string
	flows     []types.WorkflowFlow
	truncated bool
	work      int
	asts      map[string]*types.ASTNode
}

func (b *Builder) composeWorkflowRoots(asts map[string]*types.ASTNode) {
	w := b.db.Workflows
	index := newWorkflowWalk(b.db, types.WorkflowRoot{})
	index.asts = asts
	ids := make([]string, 0, len(b.db.MainContracts))
	for id := range b.db.MainContracts {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		c := b.db.Contracts[id]
		seen := map[string]bool{}
		for _, base := range b.db.LinearizedContracts(c) {
			for _, fn := range base.Functions {
				if fn == nil || fn.IsConstructor && base.ID != c.ID {
					continue
				}
				selector := fn.Selector
				if fn.IsConstructor {
					selector = "constructor"
				}
				if seen[selector] {
					continue
				}
				seen[selector] = true
				if !fn.IsConstructor && fn.Visibility != types.VisibilityPublic && fn.Visibility != types.VisibilityExternal {
					continue
				}
				fid := types.MakeFunctionID(base.SourceFile, base.Name, selector)
				category := "write"
				switch {
				case fn.IsConstructor:
					category = "constructor"
				case fn.IsReceive:
					category = "receive"
				case fn.IsFallback:
					category = "fallback"
				case fn.StateMutability == types.StateMutabilityView:
					category = "view"
				case fn.StateMutability == types.StateMutabilityPure:
					category = "pure"
				}
				root := types.WorkflowRoot{ID: id + "@root:" + fid, RuntimeContractID: id, FunctionID: fid, GraphID: fid, Category: category, Status: "limited"}
				copy := *index
				walk := &copy
				walk.root = root
				if g, ok := walk.graphs[fid]; ok {
					walk.root.Range = g.Range
				} else {
					continue
				}
				for _, name := range fn.Modifiers {
					name = strings.SplitN(name, "(", 2)[0]
					if fn.IsConstructor {
						if baseConstructor := b.db.ResolveContractName(name, c.SourceFile); baseConstructor != nil {
							continue
						}
					}
					found := false
					for _, owner := range b.db.LinearizedContracts(c) {
						gid := owner.ID + "." + name
						if _, ok := walk.graphs[gid]; ok {
							walk.layers = append(walk.layers, gid)
							found = true
							break
						}
					}
					if !found {
						walk.root.Omissions = append(walk.root.Omissions, types.WorkflowOmission{Code: "workflow.modifier_unresolved", Message: "modifier context unavailable: " + name})
					}
				}
				walk.layers = append(walk.layers, fid)
				if len(walk.root.Omissions) > 0 {
					walk.finish(types.WorkflowFlow{Steps: []string{walk.graphs[fid].EntryID}, Omissions: append([]types.WorkflowOmission(nil), walk.root.Omissions...)}, "unknown")
				} else {
					initial := types.WorkflowFlow{Bindings: map[string]string{}}
					walk.helperLayers(fid, &initial)
					if fn.IsConstructor {
						walk.visitDeployment(c, fn, initial)
					} else {
						walk.visit(walk.graphs[walk.layers[0]].EntryID, 0, nil, initial, map[string]int{}, 0)
					}
				}
				walk.root.Flows = walk.flows
				kind := "exact"
				if walk.truncated {
					kind = "bounded"
					walk.root.Omissions = append(walk.root.Omissions, types.WorkflowOmission{Code: "workflow.flow_limit", Message: "additional routes were not enumerated"})
				}
				for _, f := range walk.flows {
					if f.Result == "unknown" && kind != "bounded" {
						kind = "unknown"
					}
				}
				walk.root.Count = types.WorkflowCount{Kind: kind, Value: len(walk.flows)}
				w.Roots = append(w.Roots, walk.root)
			}
		}
	}
}

func newWorkflowWalk(db *types.Database, root types.WorkflowRoot) *workflowWalk {
	w := &workflowWalk{db: db, root: root, graphs: map[string]types.WorkflowGraph{}, nodes: map[string]types.WorkflowNode{}, edges: map[string][]types.WorkflowEdge{}, owner: map[string]string{}}
	for _, g := range db.Workflows.Graphs {
		w.graphs[g.ID] = g
		for _, n := range g.Nodes {
			w.nodes[n.ID] = n
			w.owner[n.ID] = g.ID
		}
		for _, e := range g.Edges {
			w.edges[e.From] = append(w.edges[e.From], e)
		}
	}
	return w
}

func cloneWorkflowFlow(f types.WorkflowFlow) types.WorkflowFlow {
	f.Bindings = cloneWorkflowBindings(f.Bindings)
	f.Steps = append([]string(nil), f.Steps...)
	f.Conditions = append([]types.WorkflowDecision(nil), f.Conditions...)
	f.StateReads = append([]string(nil), f.StateReads...)
	f.StateWrites = append([]string(nil), f.StateWrites...)
	f.Omissions = append([]types.WorkflowOmission(nil), f.Omissions...)
	return f
}

func (w *workflowWalk) finish(f types.WorkflowFlow, result string) {
	if len(w.flows) >= maxWorkflowFlows {
		w.truncated = true
		return
	}
	f.Result = result
	if result == "success" || result == "return" {
		for _, omission := range f.Omissions {
			if omission.Code == "workflow.external_effects_unknown" {
				f.Result = "unknown"
				break
			}
		}
	}
	f.Status = "limited"
	f.Bindings = nil
	f.ReturnValue = ""
	f.Layers = nil
	f.StateReads, f.StateWrites = w.flowState(f.Steps)
	f.Number = len(w.flows) + 1
	f.ID = fmt.Sprintf("%s@flow:%x", w.root.ID, sha256.Sum256([]byte(strings.Join(f.Steps, "\x00")+fmt.Sprint(f.Conditions))))
	w.flows = append(w.flows, f)
}

func (w *workflowWalk) flowState(steps []string) ([]string, []string) {
	reads := map[string]bool{}
	writes := map[string]bool{}
	for _, step := range steps {
		owner := w.owner[step]
		graph, ok := w.graphs[owner]
		if !ok {
			continue
		}
		for _, access := range graph.Accesses {
			if access.NodeID != step || access.RefID == "" {
				continue
			}
			switch access.Kind {
			case "write":
				writes[access.RefID] = true
			case "read":
				reads[access.RefID] = true
			}
		}
	}
	readIDs := make([]string, 0, len(reads))
	writeIDs := make([]string, 0, len(writes))
	for id := range reads {
		readIDs = append(readIDs, id)
	}
	for id := range writes {
		writeIDs = append(writeIDs, id)
	}
	sort.Strings(readIDs)
	sort.Strings(writeIDs)
	return readIDs, writeIDs
}

func (w *workflowWalk) resume(stack []workflowFrame, f types.WorkflowFlow, visiting map[string]int, depth int) {
	if len(stack) == 0 {
		w.finish(f, "success")
		return
	}
	frame := stack[len(stack)-1]
	if frame.layers != nil {
		f.Layers = frame.layers
	}
	if frame.bindings != nil {
		f.Bindings = cloneWorkflowBindings(frame.bindings)
		if frame.returnKey != "" && f.ReturnValue != "" {
			f.Bindings[frame.returnKey] = f.ReturnValue
		}
		f.ReturnValue = ""
	}
	nextVisits := map[string]int{}
	for id, count := range visiting {
		if w.owner[id] != w.owner[f.Steps[len(f.Steps)-1]] {
			nextVisits[id] = count
		}
	}
	w.visit(frame.node, frame.layer, stack[:len(stack)-1], f, nextVisits, frame.depth)
}

func (w *workflowWalk) visit(id string, layer int, stack []workflowFrame, f types.WorkflowFlow, visiting map[string]int, depth int) {
	w.work++
	if len(w.flows) >= maxWorkflowFlows || w.work > 10000 {
		w.truncated = true
		return
	}
	n, ok := w.nodes[id]
	if !ok {
		f.Omissions = append(f.Omissions, types.WorkflowOmission{Code: "workflow.node_unavailable", Message: "flow continuation unavailable"})
		w.finish(f, "unknown")
		return
	}
	f = cloneWorkflowFlow(f)
	f.Steps = append(f.Steps, id)
	if depth > f.CallDepth {
		f.CallDepth = depth
	}
	if depth > 12 || visiting[id] > 0 || len(f.Steps) > 1000 {
		f.Omissions = append(f.Omissions, types.WorkflowOmission{Code: "workflow.expansion_limit", NodeID: id, Range: n.Range})
		w.finish(f, "unknown")
		return
	}
	visiting[id]++
	defer func() { visiting[id]-- }()
	w.attachOmissions(&f, id)
	switch n.Kind {
	case "halt":
		w.finish(f, "halt")
		return
	case "revert":
		w.finish(f, "revert")
		return
	case "return":
		if n.ASTKind == types.KindAsmReturn {
			w.finish(f, "return")
			return
		}
		w.bindReturn(&f, id)
		if len(stack) == 0 {
			w.finish(f, "return")
		} else {
			w.resume(stack, f, visiting, depth)
		}
		return
	case "exit":
		w.bindNamedReturn(&f, w.owner[id])
		w.resume(stack, f, visiting, depth)
		return
	case "unknown":
		w.finish(f, "unknown")
		return
	}
	edges := w.edges[id]
	layers := f.Layers
	if layers == nil {
		layers = w.layers
	}
	if n.Kind == "continuation" && layer >= 0 && layer+1 < len(layers) {
		for _, e := range edges {
			frames := append(append([]workflowFrame(nil), stack...), workflowFrame{node: e.To, layer: layer, depth: depth})
			w.visit(w.graphs[layers[layer+1]].EntryID, layer+1, frames, f, visiting, depth+1)
		}
		return
	}
	if n.Kind == "call" && n.TargetID != "" && !types.IsOutgoingCall(n.ASTKind) {
		targetID := w.runtimeCallTarget(n.TargetID, w.asts[id])
		if callee, ok := w.graphs[targetID]; ok {
			for _, e := range edges {
				child := cloneWorkflowFlow(f)
				key := workflowCallValueKey(w.asts[id], w.owner[id])
				frames := append(append([]workflowFrame(nil), stack...), workflowFrame{node: e.To, layer: layer, depth: depth, bindings: cloneWorkflowBindings(f.Bindings), returnKey: key, layers: append([]string{}, layers...)})
				callNode := n
				callNode.TargetID = targetID
				w.bindCall(&child, callNode, w.asts[id])
				child.Layers = w.helperLayers(targetID, &child)
				entry := callee.EntryID
				if len(child.Layers) > 0 {
					entry = w.graphs[child.Layers[0]].EntryID
				}
				w.visit(entry, 0, frames, child, visiting, depth+1)
			}
			return
		}
	}
	w.bindAssignment(&f, w.asts[id], w.owner[id])
	if len(edges) == 0 {
		w.finish(f, "unknown")
		return
	}
	for _, e := range edges {
		child := cloneWorkflowFlow(f)
		if e.ConditionID != "" {
			expression := w.decisionExpression(e.ConditionID, id, child.Bindings)
			if expression == "true" && e.Outcome == "false" || expression == "false" && e.Outcome == "true" {
				continue
			}
			child.Conditions = append(child.Conditions, types.WorkflowDecision{ConditionID: e.ConditionID, Outcome: e.Outcome, Expression: expression})
		}
		w.visit(e.To, layer, stack, child, visiting, depth)
	}
}

func (w *workflowWalk) attachOmissions(f *types.WorkflowFlow, id string) {
	for _, o := range w.graphs[w.owner[id]].Omissions {
		if o.NodeID != id && o.NodeID != "" {
			continue
		}
		found := false
		for _, existing := range f.Omissions {
			if existing == o {
				found = true
				break
			}
		}
		if !found {
			f.Omissions = append(f.Omissions, o)
		}
	}
}
func (w *workflowWalk) decisionExpression(conditionID, id string, env map[string]string) string {
	for _, g := range w.graphs {
		for _, c := range g.Conditions {
			if c.ID == conditionID {
				if ast := w.asts[c.NodeID]; ast != nil {
					return boundWorkflowExpression(ast, w.owner[id], env)
				}
				return c.Expression
			}
		}
	}
	return ""
}
