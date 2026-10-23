package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/th13vn/w3goaudit/pkg/types"
)

func TestExtractHelpListsOnlyCanonicalCommands(t *testing.T) {
	var out bytes.Buffer
	extractCmd.SetOut(&out)
	defer extractCmd.SetOut(nil)
	if err := extractCmd.Help(); err != nil {
		t.Fatal(err)
	}
	want := []string{"overview", "source", "evidence", "diff"}
	for _, name := range want {
		if !strings.Contains(out.String(), name) {
			t.Fatalf("help missing canonical command %q: %s", name, out.String())
		}
	}
	for _, name := range []string{"main", "entry", "inheritance", "statevar", "selector", "involve", "workflow", "bundle", "context"} {
		if strings.Contains(out.String(), "\n  "+name+" ") {
			t.Fatalf("help exposes removed command %q: %s", name, out.String())
		}
	}
}

func TestRemovedExtractCommandsAreUnknown(t *testing.T) {
	for _, name := range []string{"main", "entry", "inheritance", "statevar", "selector", "involve", "workflow", "bundle", "context"} {
		for _, cmd := range extractCmd.Commands() {
			if cmd.Name() == name {
				t.Fatalf("removed command %q still registered", name)
			}
		}
	}
}

func duplicateExtractDB() *types.Database {
	db := types.NewDatabaseWithOptions(types.DatabaseOptions{})
	for _, file := range []string{"/a/Token.sol", "/z/Token.sol"} {
		contract := &types.Contract{
			ID: file + "#Token", Name: "Token", SourceFile: file, Kind: types.ContractKindContract,
			Functions: []*types.Function{{Name: "run", Selector: "run()", Signature: "c0406226", ContractName: "Token", SourceFile: file}},
		}
		db.AddContract(contract)
	}
	return db
}

func TestExtractResolutionRejectsAmbiguity(t *testing.T) {
	db := duplicateExtractDB()
	if _, err := resolveContractQuery(db, "Token"); err == nil || !strings.Contains(err.Error(), "ambiguous contract") {
		t.Fatalf("contract err = %v", err)
	}
	fn, contract, err := resolveFunctionQuery(db, "run", "")
	if err == nil || fn != nil || contract != nil || !strings.Contains(err.Error(), "/a/Token.sol#Token.run()\n  /z/Token.sol#Token.run()") {
		t.Fatalf("fn=%v contract=%v err=%v", fn, contract, err)
	}
}

func TestExtractResolutionAcceptsExactIDsAndQualifiers(t *testing.T) {
	db := duplicateExtractDB()
	fn, contract, err := resolveFunctionQuery(db, "/z/Token.sol#Token.run()", "")
	if err != nil || fn == nil || contract == nil || contract.SourceFile != "/z/Token.sol" {
		t.Fatalf("fn=%v contract=%v err=%v", fn, contract, err)
	}
	fn, contract, err = resolveFunctionQuery(db, "Token.run()", "/a/Token.sol#Token")
	if err != nil || fn == nil || contract == nil || contract.SourceFile != "/a/Token.sol" {
		t.Fatalf("qualified fn=%v contract=%v err=%v", fn, contract, err)
	}
}

func TestExtractDiffUsesNormalizedExactContractAndFunctionIdentities(t *testing.T) {
	makeContract := func(root, rel string, funcs []string, states []string) *types.Contract {
		file := filepath.Join(root, filepath.FromSlash(rel))
		contract := &types.Contract{Name: "Token", SourceFile: file, Kind: types.ContractKindContract}
		for _, selector := range funcs {
			name := selector
			if i := strings.IndexByte(name, '('); i >= 0 {
				name = name[:i]
			}
			fn := &types.Function{Name: name, ContractName: "Token", SourceFile: file}
			if strings.Contains(selector, "(") {
				fn.Selector = selector
			}
			contract.Functions = append(contract.Functions, fn)
		}
		for _, name := range states {
			contract.StateVariables = append(contract.StateVariables, &types.StateVariable{Name: name})
		}
		return contract
	}
	makeDB := func(root string, contracts ...*types.Contract) *types.Database {
		db := types.NewDatabaseWithOptions(types.DatabaseOptions{})
		db.Semantics.ExternalBoundaryVersion = types.ExternalBoundaryFactsVersion
		db.Semantics.AuthorizationFactsVersion = types.AuthorizationFactsVersion
		db.Semantics.TransactionContextVersion = types.TransactionContextFactsVersion
		db.Workflows = &types.WorkflowInventory{Version: types.WorkflowFactsVersion, Graphs: []types.WorkflowGraph{}, Roots: []types.WorkflowRoot{}, Omissions: []types.WorkflowOmission{}}
		db.ProjectRoot = root
		for _, contract := range contracts {
			db.AddContract(contract)
			contract.LinearizedBaseIDs = []string{contract.ID}
			db.AddSourceFile(&types.SourceFile{Path: contract.SourceFile})
			for _, f := range contract.Functions {
				selector := f.Selector
				if selector == "" {
					selector = f.Name
				}
				id := types.MakeFunctionID(contract.SourceFile, contract.Name, selector)
				db.Semantics.SetFunctionEffects(id, &types.FunctionEffects{})
				db.Semantics.AuthorizationFacts = append(db.Semantics.AuthorizationFacts, &types.AuthorizationFact{FunctionID: id})
			}
		}
		db.CalculateMainContracts()
		return db
	}

	oldRoot := "/checkout/old"
	newRoot := "/different/checkout/new"
	oldDB := makeDB(oldRoot,
		makeContract(oldRoot, "src/a/Token.sol", []string{"run(uint256)", "over(uint256)", "fallback"}, []string{"shared", "aOld"}),
		makeContract(oldRoot, "src/b/Token.sol", []string{"sync()", "removed(bytes)"}, []string{"shared", "bOld"}),
		makeContract(oldRoot, "src/d/Token.sol", []string{"gone()"}, nil),
	)
	newDB := makeDB(newRoot,
		makeContract(newRoot, "src/a/Token.sol", []string{"run(uint256)", "over(address)", "fallback"}, []string{"shared", "aNew"}),
		makeContract(newRoot, "src/b/Token.sol", []string{"sync()", "added(bool)"}, []string{"shared", "bNew"}),
		makeContract(newRoot, "src/c/Token.sol", []string{"fresh()"}, nil),
	)

	dir := t.TempDir()
	writeDB := func(name string, db *types.Database) string {
		t.Helper()
		raw, err := json.Marshal(db)
		if err != nil {
			t.Fatalf("marshal %s: %v", name, err)
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return path
	}
	oldPath := writeDB("old.json", oldDB)
	newPath := writeDB("new.json", newDB)
	outPath := filepath.Join(dir, "diff.json")
	for name, value := range map[string]string{
		"db1": oldPath, "db2": newPath, "output": outPath, "format": "json",
	} {
		if err := extractDiffCmd.Flags().Set(name, value); err != nil {
			t.Fatalf("set --%s: %v", name, err)
		}
	}
	t.Cleanup(func() {
		for _, name := range []string{"db1", "db2", "output", "format"} {
			_ = extractDiffCmd.Flags().Set(name, "")
		}
	})
	if err := extractDiffCmd.RunE(extractDiffCmd, nil); err != nil {
		t.Fatalf("extract diff: %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read diff: %v", err)
	}
	var got DiffOutput
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("decode diff: %v", err)
	}

	if !reflect.DeepEqual(got.Added.Contracts, []string{"src/c/Token.sol#Token"}) {
		t.Fatalf("added contracts = %v", got.Added.Contracts)
	}
	if !reflect.DeepEqual(got.Removed.Contracts, []string{"src/d/Token.sol#Token"}) {
		t.Fatalf("removed contracts = %v", got.Removed.Contracts)
	}
	wantChanged := []ContractDiff{
		{
			Contract:   "src/a/Token.sol#Token",
			AddedFuncs: []string{"over(address)"}, RemovedFuncs: []string{"over(uint256)"},
			AddedStateVars: []string{"aNew"}, RemovedStateVars: []string{"aOld"},
		},
		{
			Contract:   "src/b/Token.sol#Token",
			AddedFuncs: []string{"added(bool)"}, RemovedFuncs: []string{"removed(bytes)"},
			AddedStateVars: []string{"bNew"}, RemovedStateVars: []string{"bOld"},
		},
	}
	if !reflect.DeepEqual(got.Changed, wantChanged) {
		t.Fatalf("changed = %#v, want %#v", got.Changed, wantChanged)
	}
}
