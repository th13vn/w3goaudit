package builder

import "github.com/th13vn/w3goaudit/pkg/types"

func (w *workflowWalk) helperLayers(target string, f *types.WorkflowFlow) []string {
	fn, ok := w.db.GetFunctionByID(target)
	if !ok {
		return []string{target}
	}
	layers := []string{}
	for _, call := range fn.Calls {
		if call.CallType != types.CallTypeModifier {
			continue
		}
		if fn.IsConstructor && call.ResolvedFunction == "" && w.db.GetContract(call.ResolvedContractID) != nil {
			continue
		}
		modID := call.ResolvedContractID + "." + call.ResolvedFunction
		if _, exists := w.graphs[modID]; !exists {
			f.Omissions = append(f.Omissions, types.WorkflowOmission{Code: "workflow.modifier_unresolved", Message: modID})
			continue
		}
		layers = append(layers, modID)
		owner := w.db.GetContract(call.ResolvedContractID)
		if owner == nil {
			continue
		}
		for _, mod := range owner.Modifiers {
			if mod.Name != call.ResolvedFunction {
				continue
			}
			if len(mod.Parameters) != len(call.Arguments) {
				f.Omissions = append(f.Omissions, types.WorkflowOmission{Code: "workflow.modifier_binding_unknown", Message: modID})
				continue
			}
			for i, p := range mod.Parameters {
				value := boundWorkflowExpression(call.Arguments[i], target, f.Bindings)
				if mod.AST != nil {
					mod.AST.WalkDescendants(func(n *types.ASTNode) bool {
						if n.Name == p.Name && n.RefKind == "parameter" {
							f.Bindings[workflowValueKey(n, modID)] = value
						}
						return true
					})
				}
			}
		}
	}
	return append(layers, target)
}
