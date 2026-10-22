package report

import (
	"testing"

	"github.com/th13vn/w3goaudit/pkg/builder"
	"github.com/th13vn/w3goaudit/pkg/types"
)

func TestOverviewDerivedViewOverrideHasOneEffectiveCategory(t *testing.T) {
	db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/source.sol", Content: "pragma solidity ^0.8.20; contract Base {function status() public virtual returns(uint){return 1;}} contract Derived is Base {function status() public view override returns(uint){return 2;}}"}})
	if err != nil {
		t.Fatal(err)
	}
	summary := NewGeneratorWithOptions(db, GeneratorOptions{}).GenerateSummary()
	if len(summary.MainContracts) != 1 {
		t.Fatal("missing derived summary")
	}
	c := summary.MainContracts[0]
	if len(c.EntryFunctions) != 0 || len(c.ViewFunctions) != 1 {
		t.Fatalf("write/view=%d/%d, want0/1", len(c.EntryFunctions), len(c.ViewFunctions))
	}
}
