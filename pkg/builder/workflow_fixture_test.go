package builder

import (
	"path/filepath"
	"testing"

	"github.com/th13vn/w3goaudit/pkg/reader"
	"github.com/th13vn/w3goaudit/pkg/types"
)

func buildWorkflowFixture(t *testing.T, name string) *types.Database {
	t.Helper()
	path := filepath.Join("../../test-data/core/workflow-audit", name)
	sources, err := reader.NewWithOptions(reader.Options{}).Read(path)
	if err != nil {
		t.Fatalf("reader.Read(%q): %v", path, err)
	}
	db, err := NewWithOptions(Options{}).Build(sources)
	if err != nil {
		t.Fatalf("Build(%q): %v", path, err)
	}
	return db
}

func findWorkflowFunction(db *types.Database, name string) *types.Function {
	for _, contract := range db.Contracts {
		for _, fn := range contract.Functions {
			if fn != nil && fn.Name == name {
				return fn
			}
		}
	}
	return nil
}

func TestWorkflowBaselineFixtureHasSafeWriteAndViewRoots(t *testing.T) {
	db := buildWorkflowFixture(t, "WorkflowBaseline.sol")
	if len(db.MainContracts) != 1 {
		t.Fatalf("main contracts = %d, want 1", len(db.MainContracts))
	}
	deposit := findWorkflowFunction(db, "deposit")
	if deposit == nil || !deposit.IsEntrypoint() {
		t.Fatalf("deposit root = %#v, want state-changing public/external entry", deposit)
	}
	balanceOf := findWorkflowFunction(db, "balanceOf")
	if balanceOf == nil || balanceOf.IsEntrypoint() || balanceOf.StateMutability != types.StateMutabilityView {
		t.Fatalf("balanceOf = %#v, want view root", balanceOf)
	}
}

func TestWorkflowBranchesFixturePreservesConditionsLoopAndBoundary(t *testing.T) {
	db := buildWorkflowFixture(t, "WorkflowBranches.sol")
	deposit := findWorkflowFunction(db, "deposit")
	if deposit == nil || deposit.AST == nil {
		t.Fatal("deposit AST missing")
	}
	var ifCount, loopCount, requireCount, externalCallCount int
	deposit.AST.WalkDescendants(func(node *types.ASTNode) bool {
		switch node.Kind {
		case types.KindStmtIf:
			ifCount++
		case types.KindStmtLoop:
			loopCount++
		case types.KindCheckRequire:
			requireCount++
		case types.KindCallExternal:
			externalCallCount++
		}
		return true
	})
	if ifCount < 2 {
		t.Fatalf("deposit if count = %d, want at least 2", ifCount)
	}
	if loopCount != 1 {
		t.Fatalf("deposit loop count = %d, want 1", loopCount)
	}
	for _, contract := range db.Contracts {
		for _, modifier := range contract.Modifiers {
			if modifier.Name == "whenNotPaused" && modifier.AST != nil {
				modifier.AST.WalkDescendants(func(node *types.ASTNode) bool {
					if node.Kind == types.KindCheckRequire {
						requireCount++
					}
					return true
				})
			}
		}
	}
	if requireCount != 1 {
		t.Fatalf("deposit and modifier require count = %d, want 1", requireCount)
	}
	pull := findWorkflowFunction(db, "pull")
	if pull == nil || pull.AST == nil {
		t.Fatal("pull AST missing")
	}
	pull.AST.WalkDescendants(func(node *types.ASTNode) bool {
		if node.Kind == types.KindCallExternal {
			externalCallCount++
		}
		return true
	})
	if externalCallCount < 1 {
		t.Fatalf("external call count = %d, want at least 1", externalCallCount)
	}
}

func TestWorkflowUnsupportedFixtureKeepsFunctionAndDiagnosticScope(t *testing.T) {
	db := buildWorkflowFixture(t, "WorkflowUnsupported.sol")
	if findWorkflowFunction(db, "invoke") == nil {
		t.Fatal("invoke function missing")
	}
	if findWorkflowFunction(db, "raw") == nil {
		t.Fatal("raw function missing")
	}
	// The fixture is intentionally used to pin a future workflow omission record.
	// It must remain a buildable function inventory even when indirect/Yul details
	// are not available to the flow builder.
	for _, diagnostic := range db.Diagnostics {
		if types.IsParseLoss(diagnostic.Code) {
			t.Fatalf("fixture should parse: %+v", diagnostic)
		}
	}
}
