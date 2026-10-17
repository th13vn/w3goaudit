package builder

import "github.com/th13vn/w3goaudit/pkg/types"

func (b *Builder) bindWorkflowFreeCalls() {
	for _, fn := range b.functionASTs {
		_ = fn
	}
	functions := append([]*types.Function{}, b.db.FreeFunctions...)
	for _, c := range b.db.Contracts {
		functions = append(functions, c.Functions...)
	}
	for _, fn := range functions {
		if fn.AST == nil {
			continue
		}
		fn.AST.WalkDescendants(func(n *types.ASTNode) bool {
			if n.Kind != types.KindCallInternal || n.RefID != "" {
				return true
			}
			var candidates []*types.Function
			for _, free := range b.db.FreeFunctions {
				if free.SourceFile != fn.SourceFile || free.Name != n.Name || len(free.Parameters) != len(n.Children) {
					continue
				}
				candidates = append(candidates, free)
			}
			if len(candidates) == 1 {
				target := candidates[0]
				n.RefID = types.MakeFunctionID(target.SourceFile, "$file", target.Selector)
				n.RefKind = "function"
			}
			return true
		})
	}
}
