package types

import "testing"

func TestNameLookupsDoNotGuessAcrossCollisions(t *testing.T) {
	db := NewDatabaseWithOptions(DatabaseOptions{})
	for _, file := range []string{"/a/Token.sol", "/z/Token.sol"} {
		db.AddContract(&Contract{Name: "Token", SourceFile: file})
	}
	if got := db.GetContractByName("Token"); got != nil {
		t.Fatalf("name collision guessed %s", got.ID)
	}
	if got := db.ResolveContractName("Token", "/a/Other.sol"); got != nil {
		t.Fatalf("same-directory proximity guessed %s", got.ID)
	}
}

func TestCallGraphLookupRequiresExactIdentity(t *testing.T) {
	graph := NewCallGraph()
	graph.AddEdge(&CallEdge{From: "/A.sol#A.run(uint256)", To: "/A.sol#A.helper()", Resolved: true})
	if len(graph.GetCallees("/A.sol#A.run")) != 0 {
		t.Fatal("name-only caller implicitly matched selector")
	}
	if len(graph.GetCallers("/A.sol#A.helper")) != 0 {
		t.Fatal("name-only callee implicitly matched selector")
	}
}
