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
	if err := db.validateCacheInventory(); err != nil {
		return err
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
		if !db.cacheScopeExists(edge.From) || edge.Resolved && !db.cacheScopeExists(edge.To) {
			return fmt.Errorf("dangling call edge %q -> %q; rebuild the database", edge.From, edge.To)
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

func (db *Database) validateCacheInventory() error {
	derived := *db
	derived.CalculateMainContracts()
	if len(derived.MainContracts) != len(db.MainContracts) {
		return fmt.Errorf("incomplete main contract inventory; rebuild the database")
	}
	for id, expected := range derived.MainContracts {
		entry := db.MainContracts[id]
		if entry == nil || !slices.Equal(entry.EntryFunctions, expected.EntryFunctions) {
			return fmt.Errorf("incomplete entry inventory for %q; rebuild the database", id)
		}
	}
	return nil
}

func (db *Database) cacheScopeExists(id string) bool {
	if db.cacheFunctionExists(id) {
		return true
	}
	file, owner, name := ParseFunctionID(id)
	if c := db.Contracts[MakeContractID(file, owner)]; c != nil {
		for _, m := range c.Modifiers {
			if m != nil && m.Name == name {
				return true
			}
		}
	}
	return false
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
