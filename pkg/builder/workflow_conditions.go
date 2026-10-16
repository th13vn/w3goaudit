package builder

import "github.com/th13vn/w3goaudit/pkg/types"

func workflowExpression(n *types.ASTNode) string {
	if n == nil {
		return ""
	}
	if n.Name != "" {
		return n.Name
	}
	if op := n.GetAttributeString("operator"); op != "" && len(n.Children) >= 2 {
		return workflowExpression(n.Children[0]) + " " + op + " " + workflowExpression(n.Children[1])
	}
	if n.Value != "" {
		return n.Value
	}
	return ""
}

func (b *workflowBuilder) tryCatch(n *types.ASTNode, next string) string {
	id := b.addNode("condition", n)
	cid := id + ":condition"
	b.graph.Conditions = append(b.graph.Conditions, types.WorkflowCondition{ID: cid, NodeID: id, Range: b.span(n), Expression: workflowExpression(n)})
	var expr *types.ASTNode
	for _, c := range n.Children {
		part := c.GetAttributeString("try_part")
		if part == "expr" {
			expr = c
			continue
		}
		outcome := part
		if part == "body" {
			outcome = "success"
		}
		start := b.statement(c, next)
		b.edge(id, start, "catch", cid, outcome)
	}
	b.omit("workflow.external_failures_unknown", id, n, "external success/catch selection and implicit failures are not proven")
	if expr != nil {
		return b.operation(expr, id)
	}
	b.omit("workflow.try_expression_missing", id, n, "try call unavailable")
	return id
}

func (b *workflowBuilder) predicate(n *types.ASTNode, yes, no string) string {
	if n == nil {
		return no
	}
	op := n.GetAttributeString("operator")
	if n.Kind == types.KindExprBinaryOp && len(n.Children) == 2 {
		if op == "&&" {
			right := b.predicate(n.Children[1], yes, no)
			return b.predicate(n.Children[0], right, no)
		}
		if op == "||" {
			right := b.predicate(n.Children[1], yes, no)
			return b.predicate(n.Children[0], yes, right)
		}
	}
	id := b.addNode("condition", n)
	cid := id + ":condition"
	b.graph.Conditions = append(b.graph.Conditions, types.WorkflowCondition{ID: cid, NodeID: id, Range: b.span(n), Expression: workflowExpression(n)})
	if n.StartLine == 0 || n.EndByte <= n.StartByte {
		b.omit("workflow.condition_location_missing", id, n, "parser did not preserve an exact predicate span")
	}
	b.accesses(n, id, false)
	b.edge(id, yes, "true", cid, "true")
	b.edge(id, no, "false", cid, "false")
	return b.inputs(n.Children, id)
}

func (b *workflowBuilder) branch(n *types.ASTNode, next string) string {
	var condition, yes, no *types.ASTNode
	for _, child := range n.Children {
		if child == nil {
			continue
		}
		if child.GetAttributeString("cond_role") == "if" {
			condition = child
		} else if yes == nil {
			yes = child
		} else {
			no = child
		}
	}
	if condition == nil {
		id := b.addNode("unknown", n)
		b.omit("workflow.condition_missing", id, n, "if predicate unavailable")
		return id
	}
	left := b.statement(yes, next)
	right := b.statement(no, next)
	return b.predicate(condition, left, right)
}

func (b *workflowBuilder) conditional(n *types.ASTNode, next string) string {
	var condition, yes, no *types.ASTNode
	for _, child := range n.Children {
		if child == nil {
			continue
		}
		switch child.GetAttributeString("conditional_part") {
		case "condition":
			condition = child
		case "true":
			yes = child
		case "false":
			no = child
		}
	}
	if condition == nil {
		id := b.addNode("unknown", n)
		b.omit("workflow.condition_missing", id, n, "ternary predicate unavailable")
		return id
	}
	return b.predicate(condition, b.statement(yes, next), b.statement(no, next))
}

func (b *workflowBuilder) loop(n *types.ASTNode, next string) string {
	var condition *types.ASTNode
	for _, child := range n.Children {
		if child != nil && child.GetAttributeString("cond_role") == "loop" {
			condition = child
			break
		}
	}
	header := b.addNode("loop", n)
	b.omit("workflow.loop_summary", header, n, "loop iterations and loop-carried values require bounded expansion")
	body := b.addNode("unknown", n)
	b.omit("workflow.loop_body_unexpanded", body, n, "loop body retained in source; break/continue and effects are not expanded")
	b.edge(body, header, "loop_back", "", "")
	if condition == nil {
		b.edge(header, body, "next", "", "")
		return header
	}
	test := b.predicate(condition, body, next)
	b.edge(header, test, "next", "", "")
	if n.GetAttributeString("loop_type") == "do_while" {
		return body
	}
	return header
}
