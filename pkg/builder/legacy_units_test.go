package builder

import (
	"testing"

	"github.com/th13vn/w3goaudit/pkg/types"
)

// Legacy ether units must parse without dropping the following declaration.
func TestLegacyEtherUnitsParseWithoutRecovery(t *testing.T) {
	db, file := buildSourceText(t, `pragma solidity =0.6.4;
contract Legacy {
    uint256 public total;
    function deposit() public payable {
        if (msg.value >= 100 * 1 finney) { total += msg.value; }
        if (msg.value < 1 szabo) { revert("dust"); }
    }
    function afterDeposit() public view returns (uint256) { return total; }
}`)
	for _, diagnostic := range db.Diagnostics {
		if diagnostic.Code == types.DiagnosticParseRecovered || diagnostic.Code == types.DiagnosticParseSkipped {
			t.Fatalf("unexpected parse diagnostic: %+v", diagnostic)
		}
	}
	contract := db.Contracts[types.MakeContractID(file, "Legacy")]
	if contract == nil {
		t.Fatal("Legacy contract missing")
	}
	found := false
	for _, fn := range contract.Functions {
		if fn != nil && fn.Name == "afterDeposit" {
			found = true
		}
	}
	if !found {
		t.Fatal("the function after the ether units was dropped")
	}
}
