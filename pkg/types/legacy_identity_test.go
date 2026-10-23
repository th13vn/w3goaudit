package types

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadFromJSONBackfillsFunctionSourceFileFromExactOwningContract(t *testing.T) {
	db := NewDatabaseWithOptions(DatabaseOptions{})
	aFile := "/project/a/Token.sol"
	zFile := "/project/z/Token.sol"
	db.AddContract(&Contract{
		Name:       "Token",
		SourceFile: aFile,
		Functions:  []*Function{{Name: "run", SourceFile: aFile, ContractName: "Token"}},
	})
	db.AddContract(&Contract{
		Name:       "Token",
		SourceFile: zFile,
		Functions:  []*Function{{Name: "run", SourceFile: zFile, ContractName: "Token"}},
	})

	data, err := json.Marshal(currentTestCache(db))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "legacy.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadFromJSONWithOptions(path, LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{aFile, zFile} {
		contract := loaded.GetContractByID(MakeContractID(file, "Token"))
		if contract == nil || len(contract.Functions) != 1 {
			t.Fatalf("contract %s missing after load", file)
		}
		if got := contract.Functions[0].SourceFile; got != file {
			t.Fatalf("%s Token.run sourceFile = %q, want exact owner %q", file, got, file)
		}
	}
}

func TestResolveContractNameExactRequiresSourceScopeForUniqueGlobalCandidate(t *testing.T) {
	consumerFile := "/project/src/Consumer.sol"
	unrelatedFile := "/project/elsewhere/Token.sol"

	t.Run("sole unrelated candidate fails closed", func(t *testing.T) {
		db := NewDatabaseWithOptions(DatabaseOptions{})
		db.AddSourceFile(&SourceFile{Path: consumerFile})
		db.AddContract(&Contract{Name: "Token", SourceFile: unrelatedFile})
		if resolved, exact := db.ResolveContractNameExact("Token", consumerFile); exact || resolved != nil {
			t.Fatalf("resolved = %#v, exact = %v, want source-scoped failure", resolved, exact)
		}
	})

	t.Run("same file", func(t *testing.T) {
		db := NewDatabaseWithOptions(DatabaseOptions{})
		local := &Contract{Name: "Token", SourceFile: consumerFile}
		db.AddContract(local)
		db.AddContract(&Contract{Name: "Token", SourceFile: unrelatedFile})
		if resolved, exact := db.ResolveContractNameExact("Token", consumerFile); !exact || resolved != local {
			t.Fatalf("resolved = %#v, exact = %v, want same-file Token", resolved, exact)
		}
	})

	t.Run("canonical resolved import", func(t *testing.T) {
		db := NewDatabaseWithOptions(DatabaseOptions{})
		importedFile := "/project/vendor/Token.sol"
		db.AddSourceFile(&SourceFile{Path: consumerFile, ResolvedImports: []string{importedFile}})
		imported := &Contract{Name: "Token", SourceFile: importedFile}
		db.AddContract(imported)
		db.AddContract(&Contract{Name: "Token", SourceFile: unrelatedFile})
		if resolved, exact := db.ResolveContractNameExact("Token", consumerFile); !exact || resolved != imported {
			t.Fatalf("resolved = %#v, exact = %v, want canonical imported Token", resolved, exact)
		}
	})

	t.Run("legacy relative import", func(t *testing.T) {
		db := NewDatabaseWithOptions(DatabaseOptions{})
		importedFile := "/project/vendor/Token.sol"
		db.AddSourceFile(&SourceFile{Path: consumerFile, Imports: []string{"../vendor/Token.sol"}})
		imported := &Contract{Name: "Token", SourceFile: importedFile}
		db.AddContract(imported)
		db.AddContract(&Contract{Name: "Token", SourceFile: unrelatedFile})
		if resolved, exact := db.ResolveContractNameExact("Token", consumerFile); exact || resolved != nil {
			t.Fatalf("resolved = %#v, exact = %v, want fail-closed without canonical import provenance", resolved, exact)
		}
	})

	t.Run("no context unique compatibility", func(t *testing.T) {
		db := NewDatabaseWithOptions(DatabaseOptions{})
		unique := &Contract{Name: "Token", SourceFile: unrelatedFile}
		db.AddContract(unique)
		if resolved, exact := db.ResolveContractNameExact("Token", ""); !exact || resolved != unique {
			t.Fatalf("resolved = %#v, exact = %v, want unique no-context Token", resolved, exact)
		}
	})
}

func TestResolveContractNameExactUsesStructuredImportAliases(t *testing.T) {
	db := NewDatabaseWithOptions(DatabaseOptions{})
	consumerFile := "/repo/Consumer.sol"
	leftFile := "/repo/Left.sol"
	rightFile := "/repo/Right.sol"
	left := &Contract{Name: "Base", SourceFile: leftFile}
	right := &Contract{Name: "Base", SourceFile: rightFile}
	db.AddContract(left)
	db.AddContract(right)
	db.AddSourceFile(&SourceFile{
		Path: consumerFile,
		ImportBindings: []ImportBinding{
			{
				ImportPath:   "./Left.sol",
				ResolvedFile: leftFile,
				Symbols:      []ImportSymbolBinding{{Symbol: "Base", Alias: "Parent"}},
			},
			{
				ImportPath:   "./Right.sol",
				ResolvedFile: rightFile,
				UnitAlias:    "V",
			},
		},
	})

	if resolved, exact := db.ResolveContractNameExact("Parent", consumerFile); !exact || resolved != left {
		t.Fatalf("named alias = %#v/%v, want left Base", resolved, exact)
	}
	if resolved, exact := db.ResolveContractNameExact("V.Base", consumerFile); !exact || resolved != right {
		t.Fatalf("namespace alias = %#v/%v, want right Base", resolved, exact)
	}

	db.SourceFiles[consumerFile].ImportBindings = append(db.SourceFiles[consumerFile].ImportBindings,
		ImportBinding{ResolvedFile: rightFile, Symbols: []ImportSymbolBinding{{Symbol: "Base", Alias: "Parent"}}})
	if resolved, status := db.ResolveContractNameExactWithStatus("Parent", consumerFile); status != ExactResolutionAmbiguous || resolved != nil {
		t.Fatalf("ambiguous alias = %#v/%v, want nil/ambiguous", resolved, status)
	}
}
