package builder

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/th13vn/w3goaudit/pkg/reader"
	"github.com/th13vn/w3goaudit/pkg/types"
)

func TestStorageStructSelfAndFunctionListExactCalls(t *testing.T) {
	db, file := buildSourceText(t, `pragma solidity ^0.8.20;
library State { struct Store { uint256 x; } }
library Context { function sender(State.Store storage self) internal view returns(address) { self; return msg.sender; } function unlisted(State.Store storage self) internal { self.x++; } }
library Other { function update(State.Store storage self) internal { self.x++; } }
library Logic { using Context for State.Store; function run(State.Store storage self) external {self.sender();} }
library Listed { using {Other.update, Context.sender} for State.Store; function run(State.Store storage self) external {self.sender();} function missing(State.Store storage self) external {self.unlisted();} }
`)
	libID := types.MakeContractID(file, "Context")
	for _, name := range []string{"Logic", "Listed"} {
		c := db.GetContractByID(types.MakeContractID(file, name))
		if c == nil {
			t.Fatalf("missing %s", name)
		}
		fn := findFunction(t, c, "run")
		found := false
		for _, call := range fn.Calls {
			if call.Target == "sender" && call.Resolved && call.CallType == types.CallTypeLibrary && call.ResolvedContractID == libID {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s calls=%+v, want exact context library", name, fn.Calls)
		}
	}
	for _, call := range findFunction(t, db.GetContractByID(types.MakeContractID(file, "Listed")), "missing").Calls {
		if call.Resolved {
			t.Fatalf("unlisted function resolved: %+v", call)
		}
	}
}

func TestStorageStructUsingImportedAliases(t *testing.T) {
	for _, tc := range []struct{ name, imp, typ, lib string }{
		{"named", `import {State as S, Ops as O} from "./Vendor.sol";`, "S.Data", "O"},
		{"namespace", `import * as V from "./Vendor.sol";`, "V.State.Data", "V.Ops"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			vendor, other, entry := filepath.Join(root, "Vendor.sol"), filepath.Join(root, "Other.sol"), filepath.Join(root, "Entry.sol")
			v := `pragma solidity ^0.8.20; library State { struct Data {uint256 n;} } library Ops { function bump(State.Data storage self) internal { self.n++; } }`
			for _, p := range []string{vendor, other} {
				if err := os.WriteFile(p, []byte(v), 0600); err != nil {
					t.Fatal(err)
				}
			}
			src := "pragma solidity ^0.8.20;\n" + tc.imp + "\ncontract Entry {using " + tc.lib + " for " + tc.typ + "; " + tc.typ + " state; function run() external {state.bump();}}"
			if err := os.WriteFile(entry, []byte(src), 0600); err != nil {
				t.Fatal(err)
			}
			r := reader.NewWithOptions(reader.Options{})
			if _, err := r.Read(root); err != nil {
				t.Fatal(err)
			}
			if err := r.ResolveImports(root); err != nil {
				t.Fatal(err)
			}
			db, err := NewWithOptions(Options{}).Build(r.GetAllSources())
			if err != nil {
				t.Fatal(err)
			}
			assertStorageStructEdge(t, db, types.MakeFunctionID(entry, "Entry", "run()"), types.MakeFunctionID(vendor, "Ops", "bump((uint256))"))
		})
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

func TestNestedStorageStructMemberResolvesExactLibrary(t *testing.T) {
	db, file := buildSourceText(t, "pragma solidity ^0.8.20; library State { struct Inner { uint256 value; } struct Outer { Inner inner; } } library InnerLib { function bump(State.Inner storage self, uint256 n) internal { self.value += n; } } contract Uses { using InnerLib for State.Inner; mapping(uint256 => State.Outer) internal stores; function run(uint256 id, uint256 n) external { stores[id].inner.bump(n); } }")
	from := types.MakeFunctionID(file, "Uses", "run(uint256,uint256)")
	want := types.MakeFunctionID(file, "InnerLib", "bump((uint256),uint256)")
	assertStorageStructEdge(t, db, from, want)
}

func TestStorageStructHelperReturnResolvesExactLibrary(t *testing.T) {
	db, file := buildSourceText(t, "pragma solidity ^0.8.20; library StoreLib { struct Store { uint256 value; } function bump(Store storage self, uint256 n) internal { self.value += n; } } contract Uses { using StoreLib for StoreLib.Store; mapping(uint256 => StoreLib.Store) internal stores; function helper(uint256 id) internal view returns (StoreLib.Store storage item) { return stores[id]; } function run(uint256 id, uint256 n) external { helper(id).bump(n); } }")
	from := types.MakeFunctionID(file, "Uses", "run(uint256,uint256)")
	want := types.MakeFunctionID(file, "StoreLib", "bump((uint256),uint256)")
	assertStorageStructEdgePresent(t, db, from, want)
	raw, err := json.Marshal(db)
	if err != nil {
		t.Fatal(err)
	}
	var cached types.Database
	if err := json.Unmarshal(raw, &cached); err != nil {
		t.Fatal(err)
	}
	cached.RestoreASTParents()
	assertStorageStructEdgePresent(t, &cached, from, want)
}

func TestStorageStructMissingMemberFailsClosed(t *testing.T) {
	db, file := buildSourceText(t, "pragma solidity ^0.8.20; library StoreLib { struct Store { uint256 value; } function bump(Store storage self, uint256 n) internal { self.value += n; } } contract Uses { using StoreLib for StoreLib.Store; mapping(uint256 => StoreLib.Store) internal stores; function run(uint256 id, uint256 n) external { stores[id].missing(n); } }")
	from := types.MakeFunctionID(file, "Uses", "run(uint256,uint256)")
	for _, edge := range db.CallGraph.GetCallees(from) {
		if edge.CalledName == "missing" && edge.Resolved {
			t.Fatalf("missing member resolved library edge: %+v", edge)
		}
	}
}

func TestStorageStructExternalHelperFailsClosed(t *testing.T) {
	db, file := buildSourceText(t, "pragma solidity ^0.8.20; library StoreLib { struct Store { uint256 value; } function bump(Store storage self, uint256 n) internal { self.value += n; } } interface IStore { function helper(uint256 id) external view returns (StoreLib.Store storage); } contract Uses { using StoreLib for StoreLib.Store; IStore internal helperContract; function run(uint256 id, uint256 n) external { helperContract.helper(id).bump(n); } }")
	from := types.MakeFunctionID(file, "Uses", "run(uint256,uint256)")
	for _, edge := range db.CallGraph.GetCallees(from) {
		if edge.CalledName == "bump" && edge.Resolved {
			t.Fatalf("external helper resolved library edge: %+v", edge)
		}
	}
}

func TestStorageStructMemoryHelperFailsClosed(t *testing.T) {
	db, file := buildSourceText(t, "pragma solidity ^0.8.20; library StoreLib { struct Store { uint256 value; } function bump(Store storage self, uint256 n) internal { self.value += n; } } contract Uses { using StoreLib for StoreLib.Store; mapping(uint256 => StoreLib.Store) internal stores; function helper(uint256 id) internal view returns (StoreLib.Store memory item) { item = stores[id]; } function run(uint256 id, uint256 n) external { helper(id).bump(n); } }")
	from := types.MakeFunctionID(file, "Uses", "run(uint256,uint256)")
	for _, edge := range db.CallGraph.GetCallees(from) {
		if edge.CalledName == "bump" && edge.Resolved {
			t.Fatalf("memory helper resolved library edge: %+v", edge)
		}
	}
}

func assertStorageStructEdgePresent(t *testing.T, db *types.Database, from, want string) {
	t.Helper()
	for _, edge := range db.CallGraph.GetCallees(from) {
		if edge.Resolved && edge.To == want && edge.ResolvedContractID != "" {
			return
		}
	}
	t.Fatalf("edges=%#v want=%s", db.CallGraph.GetCallees(from), want)
}

func assertStorageStructEdge(t *testing.T, db *types.Database, from, want string) {
	t.Helper()
	edges := db.CallGraph.GetCallees(from)
	if len(edges) != 1 || !edges[0].Resolved || edges[0].To != want || edges[0].ResolvedContractID == "" {
		t.Fatalf("edges=%#v want=%s", edges, want)
	}
}
