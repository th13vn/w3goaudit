package engine

import (
	"github.com/th13vn/w3goaudit/pkg/types"
	"strings"
)

func (e *Engine) reentrancyAnalysis(fn *types.Function, runtime *types.Contract) types.ReentrancyGuardAnalysis {
	key := ""
	if fn != nil && runtime != nil {
		key = types.MakeFunctionID(fn.SourceFile, fn.ContractName, fn.Selector) + "@" + runtime.ID
	}
	if e.mutexCache == nil {
		e.mutexCache = map[string]types.ReentrancyGuardAnalysis{}
	}
	if a, ok := e.mutexCache[key]; ok && key != "" {
		return a
	}
	a := fn.AnalyzeReentrancyGuard(e.db, runtime, types.ReentrancyAnalysisOptions{})
	if key != "" {
		e.mutexCache[key] = a
	}
	if a.Status == "unknown" && e.db != nil && fn != nil {
		d := types.Diagnostic{Code: types.DiagnosticSemanticUnsupported, Severity: types.DiagnosticWarning, Phase: "reentrancy", Message: "mutex proof unavailable: " + strings.Join(a.Reasons, "; "), File: fn.SourceFile, Line: fn.StartLine, Symbol: key, Incomplete: true}
		exists := false
		for _, old := range e.db.Diagnostics {
			if old == d {
				exists = true
				break
			}
		}
		if !exists {
			e.db.Diagnostics = append(e.db.Diagnostics, d)
			e.db.NormalizeDiagnostics()
		}
	}
	return a
}
