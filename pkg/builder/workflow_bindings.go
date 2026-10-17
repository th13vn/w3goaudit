package builder

import (
	"encoding/json"
	"github.com/th13vn/w3goaudit/pkg/types"
	"regexp"
	"strconv"
	"strings"
)

var workflowAtomicValue = regexp.MustCompile(`^[a-zA-Z_$][a-zA-Z0-9_$]*$|^[0-9]+$|^(true|false)$`)

func cloneWorkflowBindings(src map[string]string) map[string]string {
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}
func workflowValueKey(n *types.ASTNode, owner string) string {
	if n == nil {
		return ""
	}
	if n.RefID != "" {
		return n.RefID
	}
	return owner + "::" + n.Name
}
func workflowCallValueKey(n *types.ASTNode, owner string) string {
	if n == nil {
		return ""
	}
	return owner + "::call:" + workflowExpression(n)
}
func boundWorkflowExpression(n *types.ASTNode, owner string, env map[string]string) string {
	if n == nil {
		return ""
	}
	if n.Kind == types.KindExprIdentifier {
		if v, ok := env[workflowValueKey(n, owner)]; ok {
			return v
		}
	}
	if types.IsAnyCall(n.Kind) {
		if v, ok := env[workflowCallValueKey(n, owner)]; ok {
			return v
		}
	}
	copy := *n
	copy.Children = make([]*types.ASTNode, len(n.Children))
	for i, c := range n.Children {
		if c == nil {
			continue
		}
		text := boundWorkflowExpression(c, owner, env)
		child := *c
		if text != workflowExpression(c) {
			if !workflowAtomicValue.MatchString(text) {
				text = "(" + text + ")"
			}
			child = types.ASTNode{Kind: types.KindExprIdentifier, Name: text}
		}
		copy.Children[i] = &child
	}
	return workflowExpression(&copy)
}
func (w *workflowWalk) bindCall(f *types.WorkflowFlow, n types.WorkflowNode, ast *types.ASTNode) {
	if ast == nil {
		return
	}
	var fn *types.Function
	for _, candidate := range w.db.FreeFunctions {
		if types.MakeFunctionID(candidate.SourceFile, "$file", candidate.Selector) == n.TargetID {
			fn = candidate
		}
	}
	for _, c := range w.db.Contracts {
		for _, candidate := range c.Functions {
			if types.MakeFunctionID(c.SourceFile, c.Name, candidate.Selector) == n.TargetID {
				fn = candidate
			}
		}
	}
	if fn == nil {
		return
	}
	args := ast.Children
	if len(args) > 0 && args[0].GetAttributeBool("call_receiver") && len(args) != len(fn.Parameters) {
		args = args[1:]
	}
	if len(args) != len(fn.Parameters) {
		f.Omissions = append(f.Omissions, types.WorkflowOmission{Code: "workflow.argument_binding_unavailable", NodeID: n.ID, Range: n.Range})
		return
	}
	env := cloneWorkflowBindings(f.Bindings)
	for i, p := range fn.Parameters {
		if p == nil || p.Name == "" {
			continue
		}
		value := boundWorkflowExpression(args[i], w.owner[n.ID], f.Bindings)
		if strings.Contains(p.TypeName, "[") || strings.Contains(p.TypeName, "mapping") {
			f.Omissions = append(f.Omissions, types.WorkflowOmission{Code: "workflow.alias_binding_unknown", NodeID: n.ID, Range: n.Range})
			continue
		}
		env[n.TargetID+"."+p.Name] = value
		env[n.TargetID+"::"+p.Name] = value
		// Parameter IDs are declaration-owned, including overloaded selectors.
		if fn.AST != nil {
			fn.AST.WalkDescendants(func(x *types.ASTNode) bool {
				if x.RefKind == "parameter" && x.Name == p.Name {
					env[x.RefID] = value
				}
				return true
			})
		}
	}
	f.Bindings = env
}
func (w *workflowWalk) bindAssignment(f *types.WorkflowFlow, n *types.ASTNode, owner string) {
	if w.bindTupleAssignment(f, n, owner) {
		return
	}
	if n != nil && n.Kind == types.KindExprUnaryOp && len(n.Children) == 1 {
		op := n.GetAttributeString("operator")
		lhs := n.Children[0]
		if lhs.Kind == types.KindExprIdentifier && lhs.RefKind != "state_var" && (op == "++" || op == "--") {
			old := boundWorkflowExpression(lhs, owner, f.Bindings)
			symbol := "+"
			if op == "--" {
				symbol = "-"
			}
			f.Bindings[workflowValueKey(lhs, owner)] = "(" + old + " " + symbol + " 1)"
		}
		return
	}
	if n == nil || (n.Kind != types.KindStmtAssign && !(n.Kind == types.KindDeclVariable && n.GetAttributeBool("assembly"))) || len(n.Children) != 2 {
		return
	}
	lhs, rhs := n.Children[0], n.Children[1]
	if lhs == nil || lhs.Kind != types.KindExprIdentifier || lhs.RefKind == "state_var" {
		return
	}
	if n.GetAttributeString("operator") != "" && n.GetAttributeString("operator") != "=" {
		delete(f.Bindings, workflowValueKey(lhs, owner))
		return
	}
	value := boundWorkflowExpression(rhs, owner, f.Bindings)
	if types.IsAnyCall(rhs.Kind) && value == workflowExpression(rhs) {
		delete(f.Bindings, workflowValueKey(lhs, owner))
		return
	}
	if f.Bindings == nil {
		f.Bindings = map[string]string{}
	}
	f.Bindings[workflowValueKey(lhs, owner)] = value
}

func (w *workflowWalk) bindTupleAssignment(f *types.WorkflowFlow, n *types.ASTNode, owner string) bool {
	if n == nil || n.Kind != types.KindStmtAssign || len(n.Children) < 3 {
		return false
	}
	count, e := strconv.Atoi(n.GetAttributeString("assignment_lhs_count"))
	if e != nil || count < 2 || count >= len(n.Children) {
		return false
	}
	rhs := n.Children[len(n.Children)-1]
	value := f.Bindings[workflowCallValueKey(rhs, owner)]
	var values []string
	if !strings.HasPrefix(value, "@tuple:") || json.Unmarshal([]byte(strings.TrimPrefix(value, "@tuple:")), &values) != nil {
		return false
	}
	for _, lhs := range n.Children[:count] {
		index, e := strconv.Atoi(lhs.GetAttributeString("tuple_index"))
		if e != nil || index >= len(values) || lhs.RefKind == "state_var" {
			continue
		}
		f.Bindings[workflowValueKey(lhs, owner)] = values[index]
	}
	return true
}

func (w *workflowWalk) bindNamedReturn(f *types.WorkflowFlow, owner string) {
	fn, ok := w.db.GetFunctionByID(owner)
	if !ok {
		for _, candidate := range w.db.FreeFunctions {
			if types.MakeFunctionID(candidate.SourceFile, "$file", candidate.Selector) == owner {
				fn = candidate
			}
		}
	}
	if fn == nil || len(fn.Returns) == 0 {
		return
	}
	values := []string{}
	for _, result := range fn.Returns {
		if result.Name == "" {
			return
		}
		value := "0"
		if result.TypeName == "bool" {
			value = "false"
		}
		if result.TypeName == "string" {
			value = "\"\""
		}
		if fn.AST != nil {
			fn.AST.WalkDescendants(func(n *types.ASTNode) bool {
				if n.Kind == types.KindExprIdentifier && n.Name == result.Name {
					if v, exists := f.Bindings[workflowValueKey(n, owner)]; exists {
						value = v
					}
				}
				return true
			})
		}
		values = append(values, value)
	}
	if len(values) == 1 {
		f.ReturnValue = values[0]
	} else {
		raw, _ := json.Marshal(values)
		f.ReturnValue = "@tuple:" + string(raw)
	}
}

func (w *workflowWalk) bindReturn(f *types.WorkflowFlow, id string) {
	ast := w.asts[id]
	if ast != nil && len(ast.Children) == 0 {
		w.bindNamedReturn(f, w.owner[id])
		return
	}
	if ast == nil || len(ast.Children) != 1 {
		return
	}
	value := ast.Children[0]
	f.ReturnValue = boundWorkflowExpression(value, w.owner[id], f.Bindings)
	if value.Kind == types.KindExprTuple {
		values := []string{}
		for _, v := range value.Children {
			values = append(values, boundWorkflowExpression(v, w.owner[id], f.Bindings))
		}
		raw, _ := json.Marshal(values)
		f.ReturnValue = "@tuple:" + string(raw)
	}
}
