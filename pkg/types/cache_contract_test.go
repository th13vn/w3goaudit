package types

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDatabaseCacheRequiresCurrentFormatAndSourceSnapshots(t *testing.T) {
	db := currentTestCache(NewDatabaseWithOptions(DatabaseOptions{}))
	db.AddSourceFile(&SourceFile{Path: "/Empty.sol", Content: ""})
	raw, err := json.Marshal(db)
	if err != nil {
		t.Fatal(err)
	}
	var canonical map[string]json.RawMessage
	if err := json.Unmarshal(raw, &canonical); err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []string{"current", "missing-version", "wrong-version", "missing-snapshot", "missing-semantics"} {
		t.Run(mutation, func(t *testing.T) {
			var doc map[string]json.RawMessage
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			switch mutation {
			case "missing-version":
				delete(doc, "cacheFormatVersion")
			case "wrong-version":
				doc["cacheFormatVersion"] = json.RawMessage(`"obsolete"`)
			case "missing-semantics":
				delete(doc, "semantics")
			case "missing-snapshot":
				doc["sourceFiles"] = json.RawMessage(`{"/Empty.sol":{"path":"/Empty.sol"}}`)
			}
			encoded, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(t.TempDir(), "database.json")
			if err := os.WriteFile(file, encoded, 0600); err != nil {
				t.Fatal(err)
			}
			_, err = LoadFromJSONWithOptions(file, LoadOptions{})
			if mutation == "current" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "rebuild") {
				t.Fatalf("%s error = %v, want rebuild error", mutation, err)
			}
		})
	}
}

func TestLinearizedContractsDoesNotReconstructDisplayNames(t *testing.T) {
	db := NewDatabaseWithOptions(DatabaseOptions{})
	base := &Contract{Name: "Base", SourceFile: "/A.sol"}
	derived := &Contract{Name: "Derived", SourceFile: "/A.sol", LinearizedBases: []string{"Derived", "Base"}}
	db.AddContract(base)
	db.AddContract(derived)
	got := db.LinearizedContracts(derived)
	if len(got) != 1 || got[0] != derived {
		t.Fatalf("display-only inheritance reconstructed: %+v", got)
	}
	raw, err := json.Marshal(db)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "missing-exact-mro.json")
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFromJSONWithOptions(file, LoadOptions{}); err == nil {
		t.Fatal("cache with display-only MRO accepted")
	}
}

func TestFunctionCallJSONRejectsMissingArgumentCount(t *testing.T) {
	for _, raw := range []string{`{"callType":"internal"}`, `{"callType":"internal","argCount":null}`} {
		var call FunctionCall
		if err := json.Unmarshal([]byte(raw), &call); err == nil {
			t.Fatalf("missing canonical argCount accepted: %s", raw)
		}
	}
}
