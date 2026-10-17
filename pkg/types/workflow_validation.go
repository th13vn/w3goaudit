package types

import (
	"fmt"
	"slices"
)

func ValidateWorkflowInventory(w *WorkflowInventory) error {
	if w == nil || w.Version != WorkflowFactsVersion {
		return ErrWorkflowFactsUnavailable
	}
	graphs, nodes, conditions := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, g := range w.Graphs {
		if err := workflowID(graphs, g.ID, "graph"); err != nil {
			return err
		}
		if err := validateWorkflowGraph(g); err != nil {
			return err
		}
		for _, n := range g.Nodes {
			if err := workflowID(nodes, n.ID, "node"); err != nil {
				return err
			}
		}
		for _, c := range g.Conditions {
			if err := workflowID(conditions, c.ID, "condition"); err != nil {
				return err
			}
		}
	}
	roots := map[string]bool{}
	flowIDs := map[string]bool{}
	for _, r := range w.Roots {
		if err := workflowID(roots, r.ID, "root"); err != nil {
			return err
		}
		if !graphs[r.GraphID] {
			return fmt.Errorf("workflow root %q has missing graph %q", r.ID, r.GraphID)
		}
		if !workflowStatus(r.Status) || !slices.Contains([]string{"exact", "bounded", "unknown", "summary"}, r.Count.Kind) || r.Count.Value != len(r.Flows) {
			return fmt.Errorf("workflow root %q has invalid status or count", r.ID)
		}
		if err := validateWorkflowFlows(r.Flows, nodes, conditions); err != nil {
			return err
		}
		for _, flow := range r.Flows {
			if err := workflowID(flowIDs, flow.ID, "flow"); err != nil {
				return err
			}
		}
		if err := validateWorkflowOmissions(r.Omissions, nodes); err != nil {
			return err
		}
	}
	return validateWorkflowOmissions(w.Omissions, nodes)
}

func validateWorkflowGraph(g WorkflowGraph) error {
	nodes, conditions, edges := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, n := range g.Nodes {
		if err := workflowID(nodes, n.ID, "node"); err != nil {
			return err
		}
	}
	if !nodes[g.EntryID] || !workflowStatus(g.Status) {
		return fmt.Errorf("workflow graph %q has invalid entry or status", g.ID)
	}
	for _, c := range g.Conditions {
		if err := workflowID(conditions, c.ID, "condition"); err != nil {
			return err
		}
		if !nodes[c.NodeID] {
			return fmt.Errorf("workflow condition %q has missing node %q", c.ID, c.NodeID)
		}
	}
	for _, e := range g.Edges {
		if err := workflowID(edges, e.ID, "edge"); err != nil {
			return err
		}
		if !nodes[e.From] || !nodes[e.To] {
			return fmt.Errorf("workflow edge %q has missing endpoint", e.ID)
		}
		if e.ConditionID != "" && !conditions[e.ConditionID] {
			return fmt.Errorf("workflow edge %q has missing condition %q", e.ID, e.ConditionID)
		}
	}
	for _, a := range g.Accesses {
		if !nodes[a.NodeID] {
			return fmt.Errorf("workflow access has missing node %q", a.NodeID)
		}
	}
	return validateWorkflowOmissions(g.Omissions, nodes)
}

func validateWorkflowFlows(flows []WorkflowFlow, nodes, conditions map[string]bool) error {
	ids := map[string]bool{}
	for i, f := range flows {
		if err := workflowID(ids, f.ID, "flow"); err != nil {
			return err
		}
		if f.Number != i+1 || !workflowStatus(f.Status) || !slices.Contains([]string{"success", "return", "revert", "halt", "unknown", "truncated"}, f.Result) {
			return fmt.Errorf("workflow flow %q has invalid number, status or result", f.ID)
		}
		for _, id := range f.Steps {
			if !nodes[id] {
				return fmt.Errorf("workflow flow %q has missing step %q", f.ID, id)
			}
		}
		for _, d := range f.Conditions {
			if !conditions[d.ConditionID] {
				return fmt.Errorf("workflow flow %q has missing condition %q", f.ID, d.ConditionID)
			}
		}
		if err := validateWorkflowOmissions(f.Omissions, nodes); err != nil {
			return err
		}
	}
	return nil
}

func validateWorkflowOmissions(omissions []WorkflowOmission, nodes map[string]bool) error {
	for _, o := range omissions {
		if o.Code == "" || o.NodeID != "" && !nodes[o.NodeID] {
			return fmt.Errorf("workflow omission %q has invalid code or node %q", o.Code, o.NodeID)
		}
	}
	return nil
}

func workflowStatus(value string) bool {
	return slices.Contains([]string{"complete", "limited", "unknown", "unavailable"}, value)
}

func workflowID(ids map[string]bool, id, kind string) error {
	if id == "" || ids[id] {
		return fmt.Errorf("workflow %s ID %q is empty or duplicated", kind, id)
	}
	ids[id] = true
	return nil
}
