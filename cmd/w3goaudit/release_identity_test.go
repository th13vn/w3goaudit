package main

import (
	"github.com/th13vn/w3goaudit/pkg/types"
	"testing"
)

func TestReleaseExactFunctionIDRequiresCanonicalSelector(t *testing.T) {
	db := types.NewDatabaseWithOptions(types.DatabaseOptions{})
	c := &types.Contract{Name: "C", SourceFile: "/C.sol", Functions: []*types.Function{{Name: "run", Selector: "run(uint256)", Signature: "aabbccdd"}, {Name: "run", Selector: "run(address)"}}}
	db.AddContract(c)
	for _, id := range []string{"/C.sol#C.run", "/C.sol#C.aabbccdd", "/Wrong.sol#C.run(uint256)"} {
		if f, _, err := resolveFunctionQuery(db, id, ""); err == nil || f != nil {
			t.Errorf("inexact ID %s accepted", id)
		}
	}
	for _, selector := range []string{"run(uint256)", "run(address)"} {
		f, _, err := resolveFunctionQuery(db, "/C.sol#C."+selector, "")
		if err != nil || f.Selector != selector {
			t.Fatalf("exact selector %s failed: %v", selector, err)
		}
	}
	c.Functions = append(c.Functions, c.Functions[0])
	if f, _, err := resolveFunctionQuery(db, "/C.sol#C.run(uint256)", ""); err == nil || f != nil {
		t.Fatal("duplicate exact declaration accepted")
	}
}
