package builder

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/th13vn/w3goaudit/pkg/types"
)

func TestTryCallOptionsAndBindingsSurviveCache(t *testing.T) {
	file := filepath.Join(t.TempDir(), "Try.sol")
	const source = `pragma solidity ^0.8.20;
contract Child { constructor(uint256 amount) payable {} function ping() external {} }
interface Factory { function get(uint256 amount) external payable returns (Child); }
contract Probe {
    function check(Factory target, uint256 amount) external payable {
        try target.get{value: msg.value, gas: gasleft()}(amount) returns (Child child) {
            child.ping();
        } catch (bytes memory data) { recover(data); }
        try new Child{value: msg.value, salt: bytes32(amount)}(amount) returns (Child created) {
            created.ping();
        } catch {}
    }
    function recover(bytes memory) internal {}
    function afterTry() external {}
}`
	db, err := NewWithOptions(Options{}).Build([]*types.SourceFile{{Path: file, Content: source}})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range db.Diagnostics {
		if types.IsParseLoss(diagnostic.Code) {
			t.Fatalf("parse loss: %+v", diagnostic)
		}
	}
	checkTryOptionsAndBindings(t, db)
	raw, err := json.Marshal(db)
	if err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(t.TempDir(), "db.json")
	if err := os.WriteFile(cache, raw, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := types.LoadFromJSONWithOptions(cache, types.LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	checkTryOptionsAndBindings(t, loaded)
}

func checkTryOptionsAndBindings(t *testing.T, db *types.Database) {
	t.Helper()
	fn := funcByName(t, db, "Probe", "check")
	_ = funcByName(t, db, "Probe", "afterTry")
	tries := fn.AST.CollectDescendants(func(n *types.ASTNode) bool { return n.Kind == types.KindStmtTryCatch })
	if len(tries) != 2 {
		t.Fatalf("try nodes: got %d, want 2", len(tries))
	}
	for i, want := range []struct{ kind, name, option string }{{types.KindCallExternal, "get", "gas"}, {types.KindCallCreate, "Child", "salt"}} {
		tr := tries[i]
		if len(tr.Children) != 3 {
			t.Fatalf("try %d lost branch: %v", i, astKinds(tr))
		}
		call := tr.Children[0]
		if call.Kind != want.kind || call.Name != want.name || !call.GetAttributeBool("has_value") || !call.GetAttributeBool("has_"+want.option) {
			t.Fatalf("try %d got %s %q attrs=%v", i, call.Kind, call.Name, call.Attributes)
		}
		for _, opt := range []string{"value", want.option} {
			if len(call.CollectDescendants(func(n *types.ASTNode) bool { return n.GetAttributeString("call_option") == opt })) != 1 {
				t.Fatalf("try %d lost %s expression", i, opt)
			}
		}
		if tr.Children[1].GetAttributeString("try_part") != "body" || tr.Children[2].GetAttributeString("try_part") != "catch:0" {
			t.Fatal("lost distinct try arms")
		}
	}
	id := types.MakeFunctionID(fn.SourceFile, fn.ContractName, fn.Selector)
	var pings int
	for _, edge := range db.CallGraph.GetCallees(id) {
		if edge.CalledName == "ping" && edge.Resolved && edge.ResolvedContract == "Child" {
			pings++
		}
	}
	if pings != 2 {
		t.Fatalf("got %d resolved Child.ping calls, want 2", pings)
	}
}
