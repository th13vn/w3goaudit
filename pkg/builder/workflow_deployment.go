package builder

import "github.com/th13vn/w3goaudit/pkg/types"

func (w *workflowWalk) visitDeployment(runtime *types.Contract, rootFn *types.Function, initial types.WorkflowFlow) {
	layers := []string{}
	contracts := w.db.LinearizedContracts(runtime)
	for i := len(contracts) - 1; i >= 0; i-- {
		c := contracts[i]
		if _, ok := w.graphs[c.ID+"@initializers"]; ok {
			layers = append(layers, c.ID+"@initializers")
		}
		for _, fn := range c.Functions {
			if !fn.IsConstructor {
				continue
			}
			id := types.MakeFunctionID(c.SourceFile, c.Name, "constructor")
			if _, ok := w.graphs[id]; !ok {
				continue
			}
			layers = append(layers, id)
			if c.ID != runtime.ID && len(fn.Parameters) > 0 {
				bound := false
				for _, call := range rootFn.Calls {
					if call.ResolvedContractID == c.ID && len(call.Arguments) == len(fn.Parameters) {
						ast := types.NewASTNode(types.KindCallInternal)
						ast.Children = call.Arguments
						w.bindCall(&initial, types.WorkflowNode{TargetID: id}, ast)
						bound = true
						break
					}
				}
				if !bound {
					initial.Omissions = append(initial.Omissions, types.WorkflowOmission{Code: "workflow.constructor_arguments_unknown", Message: id})
				}
			}
		}
	}
	if len(layers) == 0 {
		w.finish(initial, "unknown")
		return
	}
	frames := []workflowFrame{}
	for i := len(layers) - 1; i >= 1; i-- {
		frames = append(frames, workflowFrame{node: w.graphs[layers[i]].EntryID, layer: -1, depth: 0})
	}
	w.visit(w.graphs[layers[0]].EntryID, -1, frames, initial, map[string]int{}, 0)
}
