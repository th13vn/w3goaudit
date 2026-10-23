package types

import "sort"

// ReentrancyAnalysisOptions bounds a single immutable entry analysis. Zero uses defaults.
type ReentrancyAnalysisOptions struct{ MaxDepth, MaxSteps, MaxPaths, MaxEntries int }

// ReentrancyGuardAnalysis is a bounded proof, not a whole-contract safety verdict.
type ReentrancyGuardAnalysis struct {
	Status      string                      `json:"status"`
	Obligations []ReentrancyGuardObligation `json:"obligations"`
	Reasons     []string                    `json:"reasons,omitempty"`
}

type ReentrancyGuardObligation struct {
	Callback  SemanticSourceRange `json:"callback"`
	LockKey   string              `json:"lockKey,omitempty"`
	Predicate SemanticSourceRange `json:"predicate"`
	Acquire   SemanticSourceRange `json:"acquire"`
	Status    string              `json:"status"`
	Reason    string              `json:"reason"`
}

type mutexAnalysis struct {
	db                *Database
	runtime           *Contract
	entry             *Function
	opts              ReentrancyAnalysisOptions
	steps             int
	reasons           map[string]bool
	obligations       []ReentrancyGuardObligation
	replay            bool
	reached           bool
	captured          []mutexState
	continueCallbacks bool
	work              *int
}

func mutexOptions(o ReentrancyAnalysisOptions) ReentrancyAnalysisOptions {
	if o.MaxDepth <= 0 {
		o.MaxDepth = 16
	}
	if o.MaxSteps <= 0 {
		o.MaxSteps = 8192
	}
	if o.MaxPaths <= 0 {
		o.MaxPaths = 256
	}
	if o.MaxEntries <= 0 {
		o.MaxEntries = 256
	}
	return o
}

// AnalyzeReentrancyGuard proves that every modeled callback rejects a fresh
// entry under the held storage state. Unsupported paths never prove a guard.
func (f *Function) AnalyzeReentrancyGuard(db *Database, runtime *Contract, opts ReentrancyAnalysisOptions) ReentrancyGuardAnalysis {
	work := 0
	a := &mutexAnalysis{db: db, runtime: runtime, entry: f, opts: mutexOptions(opts), reasons: map[string]bool{}, work: &work}
	result := ReentrancyGuardAnalysis{Status: "unknown", Obligations: []ReentrancyGuardObligation{}}
	if f == nil || db == nil || f.AST == nil || runtime == nil || db.GetContractByID(runtime.ID) != runtime {
		result.Reasons = []string{"exact entry/runtime or body unavailable"}
		return result
	}
	owner := db.GetContractByID(MakeContractID(f.SourceFile, f.ContractName))
	if owner == nil {
		result.Reasons = []string{"exact function owner unavailable"}
		return result
	}
	a.runFunction(f, newMutexState(), 0)
	result.Obligations = a.obligations
	result.Status = "unproven"
	if len(a.obligations) > 0 {
		result.Status = "proven"
		for _, o := range a.obligations {
			if o.Status != "proven" {
				result.Status = o.Status
				break
			}
		}
	}
	for reason := range a.reasons {
		result.Reasons = append(result.Reasons, reason)
	}
	sort.Strings(result.Reasons)
	if len(result.Reasons) > 0 {
		result.Status = "unknown"
	}
	return result
}

func (a *mutexAnalysis) unknown(reason string) { a.reasons[reason] = true }
func (a *mutexAnalysis) charge() bool {
	if a.work == nil {
		a.work = new(int)
	}
	*a.work++
	if *a.work > a.opts.MaxSteps {
		a.unknown("global replay step budget exhausted")
		return false
	}
	return true
}

func mutexRange(n *ASTNode, file string) SemanticSourceRange {
	if n == nil {
		return SemanticSourceRange{}
	}
	return SemanticSourceRange{File: file, StartLine: n.StartLine, EndLine: n.EndLine, StartCol: n.StartCol, EndCol: n.EndCol, StartByte: n.StartByte, EndByte: n.EndByte}
}
