package engine

import (
	"encoding/json"
	"github.com/th13vn/w3goaudit/pkg/types"
	"sort"
	"testing"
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
		var got []string
		for _, f := range New(db).Execute(tmpl) {
			got = append(got, f.Location.Contract)
		}
		sort.Strings(got)
		if len(got) != 1 || got[0] != "UsesHelper" {
			t.Fatalf("findings=%v, want UsesHelper only", got)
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
