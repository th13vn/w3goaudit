package engine

import (
	"encoding/json"
	"sort"
	"testing"

	"github.com/th13vn/w3goaudit/pkg/types"
)

func TestContractFunctionSequencesFollowExactHelpers(t *testing.T) {
	db := buildDBFromSource(t, `pragma solidity ^0.8.20;
interface IRegistry { function accepts(address target) external view returns(bool); }
contract Base {
 IRegistry public registry;
 function check(address target) internal view { require(registry.accepts(target)); }
}
contract UsesHelper is Base {
 function execute(address target) external { check(target); target.call(""); }
}
contract ChecksAfter is Base {
 function execute(address target) external { target.call(""); check(target); }
}
contract DoesNotCheck is Base {
 function execute(address target) external { target.call(""); }
}
abstract contract DispatchBase {
 IRegistry public registry;
 function check(address target) internal view virtual { require(registry.accepts(target)); }
 function execute(address target) external { check(target); target.call(""); }
}
contract InheritsCheck is DispatchBase {}
contract OverridesCheck is DispatchBase {
 function check(address) internal view override {}
}`).GetDatabase()
	tmpl, err := ParseTemplate(`meta: {id: HELPER-ORDER, severity: LOW}
query:
 select: function
 from: main_contract
 where:
  - name: ^execute$
  - not:
      not:
        sequence:
         - block: require
           arg.0:
            block: external_call
            name: ^accepts$
         - block: lowlevel_call`)
	if err != nil {
		t.Fatal(err)
	}
	check := func(db *types.Database) {
		for name, want := range map[string]bool{"UsesHelper": true, "ChecksAfter": false, "DoesNotCheck": false, "InheritsCheck": true, "OverridesCheck": false} {
			if got := NewWithOptions(db, Options{}).VerifyAtContract(db.GetContractByName(name), tmpl.Query.Match); got != want {
				t.Fatalf("contract %s match=%v, want %v", name, got, want)
			}
		}
		var got []string
		for _, f := range NewWithOptions(db, Options{}).Execute(tmpl) {
			got = append(got, f.Location.Contract)
		}
		sort.Strings(got)
		if len(got) != 2 || got[0] != "DispatchBase" || got[1] != "UsesHelper" {
			t.Fatalf("findings=%v, want inherited DispatchBase and UsesHelper only", got)
		}
	}
	check(db)
	raw, err := json.Marshal(db)
	if err != nil {
		t.Fatal(err)
	}
	var cached types.Database
	if err = json.Unmarshal(raw, &cached); err != nil {
		t.Fatal(err)
	}
	cached.RestoreASTParents()
	check(&cached)
}
