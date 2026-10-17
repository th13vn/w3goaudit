package builder

import (
	"github.com/th13vn/w3goaudit/pkg/types"
	"strings"
)

func (w *workflowWalk) runtimeCallTarget(target string, ast *types.ASTNode) string {
	if target == "" || w.root.RuntimeContractID == "" {
		return target
	}
	if ast != nil {
		text := workflowExpression(ast)
		if strings.HasPrefix(text, "super.") || strings.Contains(text, ".") {
			return target
		}
	}
	file, declaring, selector := types.ParseFunctionID(target)
	owner := w.db.GetContract(types.MakeContractID(file, declaring))
	if owner == nil {
		return target
	}
	var declared *types.Function
	for _, fn := range owner.Functions {
		if fn.Selector == selector {
			declared = fn
		}
	}
	if declared == nil || declared.Visibility == types.VisibilityPrivate || !declared.IsVirtual {
		return target
	}
	runtime := w.db.GetContract(w.root.RuntimeContractID)
	if runtime == nil {
		return target
	}
	for _, c := range w.db.LinearizedContracts(runtime) {
		for _, fn := range c.Functions {
			if fn != nil && fn.Selector == selector {
				return types.MakeFunctionID(c.SourceFile, c.Name, fn.Selector)
			}
		}
	}
	return target
}
