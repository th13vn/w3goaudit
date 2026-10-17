package report

import (
	"fmt"
	"strings"

	"github.com/th13vn/w3goaudit/pkg/types"
)

func renderWorkflowAuditSummary(sb *strings.Builder, contract *ContractSummary, inventory *types.WorkflowInventory, db *types.Database) {
	if contract == nil || inventory == nil {
		return
	}
	byFunction := map[string][]types.WorkflowRoot{}
	runtime := types.MakeContractID(contract.SourceFile, contract.Name)
	for _, root := range inventory.Roots {
		if root.RuntimeContractID == runtime {
			byFunction[root.FunctionID] = append(byFunction[root.FunctionID], root)
		}
	}
	if len(byFunction) == 0 {
		sb.WriteString("## Workflow audit\n\n_Workflow audit is unavailable for this contract._\n\n")
		return
	}
	sb.WriteString("## Workflow audit\n\n")
	for _, root := range inventory.Roots {
		if root.RuntimeContractID != runtime {
			continue
		}
		_, _, selector := types.ParseFunctionID(root.FunctionID)
		renderWorkflowFlowRows(sb, selector, root, inventory, db)
	}
}

func renderWorkflowFlowRows(sb *strings.Builder, function string, root types.WorkflowRoot, inventory *types.WorkflowInventory, db *types.Database) {
	fmt.Fprintf(sb, "### `%s`, %d flows (%s)\n\n", function, len(root.Flows), root.Count.Kind)
	conditionsByID := map[string]types.WorkflowCondition{}
	nodes := map[string]types.WorkflowNode{}
	for _, graph := range inventory.Graphs {
		for _, condition := range graph.Conditions {
			conditionsByID[condition.ID] = condition
		}
		for _, node := range graph.Nodes {
			nodes[node.ID] = node
		}
	}
	for _, flow := range root.Flows {
		conditions := make([]string, 0, len(flow.Conditions))
		for _, d := range flow.Conditions {
			condition := conditionsByID[d.ConditionID]
			expression := d.Expression
			if expression == "" {
				expression = condition.Expression
			}
			if expression == "" {
				expression = workflowSourceText(db, condition.Range)
			}
			conditions = append(conditions, expression+" = "+d.Outcome)
		}
		if len(conditions) == 0 {
			conditions = append(conditions, "no explicit control condition on this route")
		}
		fmt.Fprintf(sb, "#### Flow %d\n\n**Conditions:** %s\n\n**Steps:**\n\n", flow.Number, mdCell(strings.Join(conditions, "; ")))
		for _, step := range flow.Steps {
			node := nodes[step]
			if node.Kind == "entry" || node.Kind == "exit" {
				continue
			}
			fmt.Fprintf(sb, "- `%s` (%s:%d)\n", mdCell(workflowSourceText(db, node.Range)), mdCell(node.Range.File), node.Range.StartLine)
		}
		fmt.Fprintf(sb, "\n**Result:** %s. **State reads:** %s. **State writes:** %s.\n\n", flow.Result, workflowStateList(flow.StateReads), workflowStateList(flow.StateWrites))
		if len(flow.Omissions) > 0 {
			sb.WriteString("**Limits:** ")
			seen := map[string]bool{}
			count := 0
			for _, o := range flow.Omissions {
				text := o.Message
				if text == "" {
					text = o.Code
				}
				if seen[text] {
					continue
				}
				seen[text] = true
				if count > 0 {
					sb.WriteString("; ")
				}
				sb.WriteString(mdCell(text))
				count++
			}
			sb.WriteString("\n\n")
		}
	}
	if len(root.Omissions) > 0 {
		fmt.Fprintf(sb, "\n_Workflow omissions: %d. See data/workflows.json._\n", len(root.Omissions))
	}
	sb.WriteString("\n")
}

func workflowSourceText(db *types.Database, r types.SemanticSourceRange) string {
	if db != nil {
		if source := db.SourceFiles[r.File]; source != nil && r.StartLine > 0 && r.EndByte > r.StartByte && r.StartByte >= 0 && r.EndByte <= len(source.Content) {
			return source.Content[r.StartByte:r.EndByte]
		}
	}
	return "source location unavailable"
}

func workflowStateList(refs []string) string {
	if len(refs) == 0 {
		return "none"
	}
	labels := make([]string, 0, len(refs))
	for _, ref := range refs {
		label := ref
		if i := strings.LastIndex(label, "#"); i >= 0 {
			label = label[i+1:]
		}
		if i := strings.LastIndex(label, "."); i >= 0 {
			label = label[i+1:]
		}
		labels = append(labels, mdCell(label))
	}
	return strings.Join(labels, ", ")
}
