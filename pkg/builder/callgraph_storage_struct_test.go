package builder

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/th13vn/w3goaudit/pkg/reader"
	"github.com/th13vn/w3goaudit/pkg/types"
)

func TestMezoStorageStructUsingCallsResolveExactContextLibrary(t *testing.T) {
	root := filepath.Join("..", "..", "test-data", "incidents", "mezo-vebtc-library-erc2771.sol")
	root, _ = filepath.Abs(root)
	sources, err := reader.New().Read(root)
	if err != nil {
		t.Fatal(err)
	}
	db, err := New().Build(sources)
	if err != nil {
		t.Fatal(err)
	}
	libID := types.MakeContractID(root, "MezoVeERC2771Context")
	for _, name := range []string{"Vuln_MezoNFT", "Vuln_UsingListNFT"} {
		c := db.GetContractByID(types.MakeContractID(root, name))
		if c == nil {
			t.Fatalf("missing %s", name)
		}
		fn := findFunction(t, c, "safeTransferFrom")
		found := false
		for _, call := range fn.Calls {
			if call.Target == "_msgSender" && call.Resolved && call.CallType == types.CallTypeLibrary && call.ResolvedContractID == libID {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s calls=%+v, want exact context library", name, fn.Calls)
		}
	}
}

func TestUsingStructStorageReceiverResolvesExactLibrary(t *testing.T) {
	db, file := buildSourceText(t, `pragma solidity ^0.8.20;
library StoreLib { struct Store { uint256 value; } function bump(Store storage self, uint256 n) internal { self.value += n; } }
contract Uses { using StoreLib for StoreLib.Store; mapping(uint256 => StoreLib.Store) internal stores; function run(uint256 id, uint256 n) external { stores[id].bump(n); } }`)
	from := types.MakeFunctionID(file, "Uses", "run(uint256,uint256)")
	want := types.MakeFunctionID(file, "StoreLib", "bump((uint256),uint256)")
	assertStorageStructEdge(t, db, from, want)
	raw, err := json.Marshal(db)
	if err != nil {
		t.Fatal(err)
	}
	var cached types.Database
	if err := json.Unmarshal(raw, &cached); err != nil {
		t.Fatal(err)
	}
	cached.RestoreASTParents()
	assertStorageStructEdge(t, &cached, from, want)
}

func assertStorageStructEdge(t *testing.T, db *types.Database, from, want string) {
	t.Helper()
	edges := db.CallGraph.GetCallees(from)
	if len(edges) != 1 || !edges[0].Resolved || edges[0].To != want || edges[0].ResolvedContractID == "" {
		t.Fatalf("edges=%#v want=%s", edges, want)
	}
}
