package types

import (
	"fmt"
	"slices"
)

// validateCache checks the current serialized analysis contract, not just the
// presence of its format marker. Incomplete analysis is allowed only when its
// recorded facts and diagnostics are intact.
func (db *Database) validateCache() error {
	if db.Semantics.ExternalBoundaryVersion != ExternalBoundaryFactsVersion || db.Semantics.AuthorizationFactsVersion != AuthorizationFactsVersion || db.Semantics.TransactionContextVersion != TransactionContextFactsVersion {
		return fmt.Errorf("missing or incompatible semantic fact versions; rebuild the database")
	}
	if err := ValidateWorkflowInventory(db.Workflows); err != nil {
		return fmt.Errorf("invalid workflow inventory: %w; rebuild the database", err)
	}
	for file, s := range db.SourceFiles {
		if s == nil || s.Path != file {
			return fmt.Errorf("source identity mismatch %q; rebuild the database", file)
		}
	}
	for id, c := range db.Contracts {
		if err := db.validateCacheContract(id, c); err != nil {
			return err
		}
	}
	for id, entry := range db.MainContracts {
		if entry == nil || db.Contracts[id] == nil {
			return fmt.Errorf("invalid main contract %q; rebuild the database", id)
		}
		if !slices.Equal(entry.LinearizedBaseIDs, db.Contracts[id].LinearizedBaseIDs) {
			return fmt.Errorf("main inheritance mismatch %q; rebuild the database", id)
		}
		for _, function := range entry.EntryFunctions {
			if _, ok := db.GetFunctionByID(function); !ok {
				return fmt.Errorf("missing entry function %q; rebuild the database", function)
			}
		}
	}
	for _, f := range db.FreeFunctions {
		if f == nil || db.SourceFiles[f.SourceFile] == nil {
			return fmt.Errorf("missing free function source; rebuild the database")
		}
	}
	for _, edge := range db.CallGraph.Edges {
		if edge == nil {
			return fmt.Errorf("null call edge; rebuild the database")
		}
	}
	for _, root := range db.Workflows.Roots {
		if !db.cacheFunctionExists(root.FunctionID) {
			return fmt.Errorf("missing workflow function %q; rebuild the database", root.FunctionID)
		}
		if root.RuntimeContractID != "" && db.Contracts[root.RuntimeContractID] == nil {
			return fmt.Errorf("missing workflow runtime contract; rebuild the database")
		}
		if root.Range.File != "" && db.SourceFiles[root.Range.File] == nil {
			return fmt.Errorf("missing workflow source %q; rebuild the database", root.Range.File)
		}
	}
	return nil
}

func (db *Database) validateCacheContract(id string, c *Contract) error {
	if c == nil || c.ID != id || id != MakeContractID(c.SourceFile, c.Name) || db.SourceFiles[c.SourceFile] == nil {
		return fmt.Errorf("invalid contract identity %q; rebuild the database", id)
	}
	if len(c.LinearizedBaseIDs) == 0 {
		return fmt.Errorf("missing exact inheritance %q; rebuild the database", id)
	}
	for _, base := range c.LinearizedBaseIDs {
		if db.Contracts[base] == nil {
			return fmt.Errorf("missing inheritance target %q; rebuild the database", base)
		}
	}
	for _, f := range c.Functions {
		if f == nil || f.SourceFile != c.SourceFile || f.ContractName != c.Name {
			return fmt.Errorf("invalid function owner in %q; rebuild the database", id)
		}
		selector := f.Selector
		if selector == "" {
			selector = f.Name
		}
		functionID := MakeFunctionID(c.SourceFile, c.Name, selector)
		if db.Semantics.FunctionEffects[functionID] == nil {
			return fmt.Errorf("missing effects for %q; rebuild the database", functionID)
		}
		found := false
		for _, fact := range db.Semantics.AuthorizationFacts {
			if fact != nil && fact.FunctionID == functionID {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("missing authorization facts for %q; rebuild the database", functionID)
		}
	}
	return nil
}

func (db *Database) cacheFunctionExists(id string) bool {
	if _, ok := db.GetFunctionByID(id); ok {
		return true
	}
	file, owner, selector := ParseFunctionID(id)
	if owner == "$file" {
		for _, f := range db.FreeFunctions {
			if f != nil && f.SourceFile == file && f.Selector == selector {
				return true
			}
		}
	}
	if c := db.Contracts[MakeContractID(file, owner)]; c != nil {
		for _, f := range c.Functions {
			if f != nil && f.Selector == "" && f.Name == selector {
				return true
			}
		}
	}
	return false
}
