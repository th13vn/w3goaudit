package builder

import "github.com/th13vn/w3goaudit/pkg/types"

func (b *Builder) bindWorkflowFreeCalls() {
	functions := append([]*types.Function{}, b.db.FreeFunctions...)
	for _, c := range b.db.Contracts {
		functions = append(functions, c.Functions...)
	}
	for _, fn := range functions {
		if fn.AST == nil {
			continue
		}
		fn.AST.WalkDescendants(func(n *types.ASTNode) bool {
			if (n.Kind != types.KindCallInternal && n.Kind != types.KindCallExternal) || n.RefID != "" {
				return true
			}
			name := n.Name
			args := n.Children
			if len(args) > 0 && args[0].GetAttributeBool("call_receiver") {
				name = workflowExpression(args[0]) + "." + name
				args = args[1:]
			}
			var candidates []*types.Function
			for _, free := range b.db.FreeFunctions {
				if !workflowFreeVisible(b.db, fn.SourceFile, free, name) || len(free.Parameters) != len(args) {
					continue
				}
				candidates = append(candidates, free)
			}
			if len(candidates) > 1 {
				typed := []*types.Function{}
				for _, candidate := range candidates {
					matches := true
					for i, arg := range args {
						actual := arg.GetAttributeString("type")
						if actual == "" || types.NormalizeType(actual, nil) != types.NormalizeType(candidate.Parameters[i].TypeName, nil) {
							matches = false
							break
						}
					}
					if matches {
						typed = append(typed, candidate)
					}
				}
				if len(typed) == 1 {
					candidates = typed
				}
			}
			if len(candidates) == 1 {
				target := candidates[0]
				n.RefID = types.MakeFunctionID(target.SourceFile, "$file", target.Selector)
				n.RefKind = "function"
				n.Kind = types.KindCallInternal
				n.SetAttribute("call_type", string(types.CallTypeInternal))
			}
			return true
		})
	}
}

func workflowFreeVisible(db *types.Database, file string, fn *types.Function, name string) bool {
	if fn.SourceFile == file {
		return fn.Name == name
	}
	sf := db.SourceFiles[file]
	if sf == nil {
		return false
	}
	for _, binding := range sf.ImportBindings {
		if binding.ResolvedFile != fn.SourceFile {
			continue
		}
		if binding.UnitAlias != "" {
			if name == binding.UnitAlias+"."+fn.Name {
				return true
			}
			continue
		}
		if len(binding.Symbols) == 0 {
			return name == fn.Name
		}
		for _, symbol := range binding.Symbols {
			local := symbol.Alias
			if local == "" {
				local = symbol.Symbol
			}
			if symbol.Symbol == fn.Name && local == name {
				return true
			}
		}
	}
	return false
}
