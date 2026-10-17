package builder

import "github.com/th13vn/w3goaudit/pkg/types"

func workflowBindYulAST(n *types.ASTNode, bindings map[string]*types.ASTNode) *types.ASTNode {
	if n == nil {
		return nil
	}
	if n.Kind == types.KindExprIdentifier {
		if value := bindings[n.Name]; value != nil && n.RefKind != "local_var" {
			return value
		}
	}
	copy := *n
	copy.Children = make([]*types.ASTNode, len(n.Children))
	for i, c := range n.Children {
		copy.Children[i] = workflowBindYulAST(c, bindings)
	}
	return &copy
}

func (b *workflowBuilder) assemblyBranch(n *types.ASTNode, next string) string {
	if len(n.Children) == 0 {
		return next
	}
	condition := n.Children[0]
	if !n.GetAttributeBool("switch") {
		return b.predicate(condition, b.statements(n.Children[1:], next), next)
	}
	id := b.addNode("condition", condition)
	cid := id + ":condition"
	b.graph.Conditions = append(b.graph.Conditions, types.WorkflowCondition{ID: cid, NodeID: id, Range: b.span(condition), Expression: workflowExpression(condition)})
	groups := [][]*types.ASTNode{}
	values := []string{}
	for _, c := range n.Children[1:] {
		key := c.GetAttributeString("workflow_case")
		if len(groups) == 0 || groups[len(groups)-1][0].GetAttributeString("workflow_case") != key {
			groups = append(groups, nil)
			values = append(values, c.GetAttributeString("workflow_case_value"))
		}
		groups[len(groups)-1] = append(groups[len(groups)-1], c)
	}
	hasDefault := false
	for i, g := range groups {
		hasDefault = hasDefault || values[i] == "default"
		b.edge(id, b.statements(g, next), "case", cid, values[i])
	}
	if !hasDefault {
		b.edge(id, next, "case", cid, "no-match")
	}
	return b.inputs(condition.Children, id)
}
