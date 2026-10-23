package builder

import (
	"encoding/json"
	"github.com/th13vn/w3goaudit/pkg/types"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleaseCacheRejectsMissingCapabilitiesAndBrokenIdentities(t *testing.T) {
	db, err := NewWithOptions(Options{}).Build([]*types.SourceFile{{Path: "/C.sol", Content: `pragma solidity ^0.8.20; contract Base { function helper() internal {} } contract C is Base { function run() external {helper();} }`}})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(db)
	if err != nil {
		t.Fatal(err)
	}
	mutations := map[string]func(map[string]any){
		"empty-main-inventory": func(d map[string]any) { d["mainContracts"] = map[string]any{} },
		"empty-entry-inventory": func(d map[string]any) {
			d["mainContracts"].(map[string]any)["/C.sol#C"].(map[string]any)["entryFunctions"] = []any{}
		},
		"dangling-resolved-edge": func(d map[string]any) {
			d["callGraph"].(map[string]any)["edges"] = []any{map[string]any{"from": "/C.sol#C.missing()", "to": "/C.sol#C.absent()", "resolved": true, "type": "internal"}}
		},
		"missing-authorization-facts": func(d map[string]any) { delete(d["semantics"].(map[string]any), "authorizationFacts") },
		"missing-effects":             func(d map[string]any) { delete(d["semantics"].(map[string]any), "functionEffects") },
		"null-call-edge":              func(d map[string]any) { d["callGraph"].(map[string]any)["edges"] = []any{nil} },
		"wrong-main-mro": func(d map[string]any) {
			d["mainContracts"].(map[string]any)["/C.sol#C"].(map[string]any)["linearizedBaseIds"] = []any{"/C.sol#Missing"}
		},
		"invalid-workflow-function": func(d map[string]any) {
			roots := d["workflows"].(map[string]any)["roots"].([]any)
			roots[0].(map[string]any)["functionId"] = "/C.sol#C.missing()"
		},
		"valid":                 func(map[string]any) {},
		"missing-authorization": func(d map[string]any) { delete(d["semantics"].(map[string]any), "authorizationFactsVersion") },
		"missing-boundary":      func(d map[string]any) { delete(d["semantics"].(map[string]any), "externalBoundaryVersion") },
		"wrong-transaction":     func(d map[string]any) { d["semantics"].(map[string]any)["transactionContextVersion"] = "obsolete" },
		"missing-workflow":      func(d map[string]any) { delete(d, "workflows") },
		"invalid-workflow":      func(d map[string]any) { d["workflows"].(map[string]any)["version"] = "obsolete" },
		"missing-source":        func(d map[string]any) { delete(d["sourceFiles"].(map[string]any), "/C.sol") },
		"wrong-source-key": func(d map[string]any) {
			d["sourceFiles"].(map[string]any)["/C.sol"].(map[string]any)["path"] = "/Wrong.sol"
		},
		"null-contract": func(d map[string]any) { d["contracts"].(map[string]any)["/C.sol#C"] = nil },
		"wrong-contract-id": func(d map[string]any) {
			d["contracts"].(map[string]any)["/C.sol#C"].(map[string]any)["id"] = "/Wrong.sol#C"
		},
		"missing-mro-target": func(d map[string]any) {
			d["contracts"].(map[string]any)["/C.sol#C"].(map[string]any)["linearizedBaseIds"] = []any{"/C.sol#C", "/C.sol#Missing"}
		},
		"wrong-function-source": func(d map[string]any) {
			c := d["contracts"].(map[string]any)["/C.sol#C"].(map[string]any)
			c["functions"].([]any)[0].(map[string]any)["sourceFile"] = "/Wrong.sol"
		},
		"null-main": func(d map[string]any) { d["mainContracts"].(map[string]any)["/C.sol#C"] = nil },
		"missing-entry": func(d map[string]any) {
			d["mainContracts"].(map[string]any)["/C.sol#C"].(map[string]any)["entryFunctions"] = []any{"/C.sol#C.missing()"}
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			var d map[string]any
			if err := json.Unmarshal(raw, &d); err != nil {
				t.Fatal(err)
			}
			mutate(d)
			encoded, err := json.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(t.TempDir(), "db.json")
			if err = os.WriteFile(file, encoded, 0600); err != nil {
				t.Fatal(err)
			}
			_, err = types.LoadFromJSONWithOptions(file, types.LoadOptions{})
			if name == "valid" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "rebuild") {
				t.Fatalf("mutation %s error=%v, want rebuild rejection", name, err)
			}
		})
	}
}
