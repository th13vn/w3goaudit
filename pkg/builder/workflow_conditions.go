package builder

import (
	"strings"

	"github.com/th13vn/w3goaudit/pkg/types"
)

// workflowExpression renders an AST predicate without dropping operators,
// receivers, indexes or unary negation. It is only a fallback: when the
// builder has source bytes and a valid span, conditionExpression prefers the
// exact source text instead of reconstructing it.
func workflowExpression(n *types.ASTNode) string {
	return workflowExpressionPrec(n, 0)
}

func workflowExpressionPrec(n *types.ASTNode, parent int) string {
	if n == nil {
		return ""
	}
	out, prec := workflowExpressionKind(n)
	if out == "" {
		return ""
	}
	if prec < parent {
		return "(" + out + ")"
	}
	return out
}

func workflowExpressionKind(n *types.ASTNode) (string, int) {
	prec := 100
	var out string
	switch n.Kind {
	case types.KindExprIdentifier:
		out = n.Name
	case types.KindExprLiteral:
		out = workflowLiteralText(n)
	case types.KindExprUnaryOp:
		prec = 80
		out = workflowUnaryText(n, prec)
	case types.KindExprBinaryOp:
		op := n.GetAttributeString("operator")
		prec = workflowBinaryPrecedence(op)
		out = workflowBinaryText(n, op, prec)
	case types.KindExprMemberAccess:
		out = workflowMemberText(n)
	case types.KindExprIndexAccess:
		out = workflowIndexText(n)
	case types.KindExprConditional:
		prec = 10
		out = workflowConditionalText(n)
	case types.KindExprTuple:
		out = workflowTupleText(n)
	default:
		out = workflowOtherText(n)
	}
	return out, prec
}

func workflowLiteralText(n *types.ASTNode) string {
	if n.GetAttributeString("subtype") == "string" {
		return "\"" + n.Value + "\""
	}
	if n.Value == "" {
		return n.Name
	}
	if unit := n.GetAttributeString("subdenomination"); unit != "" {
		return n.Value + " " + unit
	}
	return n.Value
}

func workflowUnaryText(n *types.ASTNode, prec int) string {
	op := n.GetAttributeString("operator")
	child := ""
	if len(n.Children) > 0 {
		child = workflowExpressionPrec(n.Children[0], prec)
	}
	if n.GetAttributeBool("is_prefix") || op == "!" || op == "~" || op == "+" || op == "-" {
		return op + child
	}
	return child + op
}

func workflowBinaryText(n *types.ASTNode, op string, prec int) string {
	leftParent := prec
	if op == "**" {
		leftParent++
	}
	left, right := "", ""
	if len(n.Children) > 0 {
		left = workflowExpressionPrec(n.Children[0], leftParent)
	}
	if len(n.Children) > 1 {
		right = workflowExpressionPrec(n.Children[1], prec+1)
	}
	return strings.TrimSpace(left + " " + op + " " + right)
}

func workflowMemberText(n *types.ASTNode) string {
	base := ""
	if len(n.Children) > 0 {
		base = workflowExpressionPrec(n.Children[0], 90)
	}
	if base == "" {
		base = n.GetAttributeString("parent")
	}
	if base == "" {
		return n.Name
	}
	return base + "." + n.Name
}

func workflowIndexText(n *types.ASTNode) string {
	base, index := "", ""
	if len(n.Children) > 0 {
		base = workflowExpressionPrec(n.Children[0], 90)
	}
	if len(n.Children) > 1 {
		index = workflowExpressionPrec(n.Children[1], 0)
	}
	return base + "[" + index + "]"
}

func workflowConditionalText(n *types.ASTNode) string {
	parts := make([]string, 0, len(n.Children))
	for _, child := range n.Children {
		parts = append(parts, workflowExpressionPrec(child, 0))
	}
	if len(parts) == 3 {
		return parts[0] + " ? " + parts[1] + " : " + parts[2]
	}
	return strings.Join(parts, " ")
}

func workflowTupleText(n *types.ASTNode) string {
	parts := make([]string, 0, len(n.Children))
	for _, child := range n.Children {
		parts = append(parts, workflowExpressionPrec(child, 0))
	}
	return "(" + strings.Join(parts, ", ") + ")"
}

func workflowOtherText(n *types.ASTNode) string {
	if strings.HasPrefix(n.Kind, "call.") || strings.HasPrefix(n.Kind, "asm.") && n.Kind != types.KindAsmBlock {
		args := append([]*types.ASTNode(nil), n.Children...)
		receiver := ""
		if len(args) > 0 && args[0].GetAttributeBool("call_receiver") {
			receiver = workflowExpressionPrec(args[0], 90) + "."
			args = args[1:]
		}
		parts := make([]string, 0, len(args))
		for _, child := range args {
			parts = append(parts, workflowExpressionPrec(child, 0))
		}
		return receiver + n.Name + "(" + strings.Join(parts, ", ") + ")"
	}
	if n.Name != "" {
		return n.Name
	}
	parts := make([]string, 0, len(n.Children))
	for _, child := range n.Children {
		parts = append(parts, workflowExpressionPrec(child, 0))
	}
	return strings.Join(parts, " ")
}

func workflowBinaryPrecedence(op string) int {
	switch op {
	case "||":
		return 20
	case "&&":
		return 30
	case "==", "!=", "<", "<=", ">", ">=":
		return 40
	case "<<", ">>":
		return 45
	case "|":
		return 34
	case "^":
		return 35
	case "&":
		return 36
	case "+", "-":
		return 50
	case "*", "/", "%":
		return 60
	case "**":
		return 70
	default:
		return 40
	}
}

func (b *workflowBuilder) conditionExpression(n *types.ASTNode) string {
	if n != nil && b.source != "" && n.StartByte >= 0 && n.EndByte > n.StartByte && n.EndByte <= len(b.source) {
		if exact := strings.TrimSpace(b.source[n.StartByte:n.EndByte]); exact != "" {
			return exact
		}
	}
	return workflowExpression(n)
}

func (b *workflowBuilder) tryCatch(n *types.ASTNode, next string) string {
	id := b.addNode("condition", n)
	cid := id + ":condition"
	b.graph.Conditions = append(b.graph.Conditions, types.WorkflowCondition{ID: cid, NodeID: id, Range: b.span(n), Expression: b.conditionExpression(n)})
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
	b.graph.Conditions = append(b.graph.Conditions, types.WorkflowCondition{ID: cid, NodeID: id, Range: b.span(n), Expression: b.conditionExpression(n)})
	if n.StartLine == 0 || n.EndByte <= n.StartByte {
		b.omit("workflow.condition_location_missing", id, n, "parser did not preserve an exact predicate span")
	}
	b.accesses(n, id, false)
	b.edge(id, yes, "true", cid, "true")
	b.edge(id, no, "false", cid, "false")
	if types.IsAnyCall(n.Kind) || n.Kind == types.KindAsmOperation && b.yulFunctions[n.Name] != nil {
		return b.statement(n, id)
	}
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
	var init, body, post []*types.ASTNode
	for _, c := range n.Children {
		if c == nil {
			continue
		}
		switch {
		case c.GetAttributeString("cond_role") == "loop":
			condition = c
		case c.GetAttributeString("workflow_loop_part") == "init":
			init = append(init, c)
		case c.GetAttributeString("workflow_loop_part") == "post":
			post = append(post, c)
		default:
			body = append(body, c)
		}
	}
	limit := b.addNode("unknown", n)
	b.omit("workflow.loop_bound", limit, n, "one iteration is expanded; further iterations require another bounded query")
	testAgain := limit
	if condition != nil {
		testAgain = b.predicate(condition, limit, next)
	}
	previousBreak, previousContinue := b.breakTo, b.continueTo
	b.breakTo = next
	b.continueTo = testAgain
	postStart := b.statements(post, testAgain)
	b.continueTo = postStart
	bodyStart := b.statements(body, postStart)
	b.breakTo, b.continueTo = previousBreak, previousContinue
	start := bodyStart
	if n.GetAttributeString("loop_type") != "do_while" && condition != nil {
		start = b.predicate(condition, bodyStart, next)
	}
	header := b.addNode("loop", n)
	b.edge(header, start, "next", "", "")
	b.edge(limit, header, "loop_back", "", "")
	return b.statements(init, header)
}
