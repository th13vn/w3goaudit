package types

import "testing"

func TestContractHierarchyDoesNotInferMissingSourceIdentity(t *testing.T) {
	db := NewDatabaseWithOptions(DatabaseOptions{})
	c := &Contract{Name: "C", SourceFile: "/C.sol"}
	db.AddContract(c)
	c.LinearizedBaseIDs = []string{c.ID}
	if contractHierarchyContains(db, c, &Function{Name: "run", ContractName: "C"}) {
		t.Fatal("missing function source identity was guessed by name")
	}
}

func TestCalleeMatchingDoesNotInferMissingCanonicalSelector(t *testing.T) {
	fn := &Function{Name: "run"}
	if calleeNameMatches(fn, &FunctionCall{ArgCount: 1}, "run(uint256)") {
		t.Fatal("missing selector matched a bare-name legacy function")
	}
}
