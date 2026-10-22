package types

import (
	"strings"
)

// GetFunctionSource returns the raw Solidity source lines for a function.
// Uses StartLine/EndLine (1-based) against the analyzed source snapshot.
// Returns empty string if source is not available.
func (db *Database) GetFunctionSource(fn *Function) string {
	if fn == nil {
		return ""
	}
	// Prefer the file recorded on the function itself. Resolving the owning
	// contract by name is ambiguous under collisions and is not supported.
	sourceFile := fn.SourceFile
	if sourceFile == "" {
		return ""
	}
	return db.GetSourceLines(sourceFile, fn.StartLine, fn.EndLine)
}

// GetModifierSource returns the raw Solidity source for a modifier defined in
// the given contract. Mirrors GetFunctionSource.
func (db *Database) GetModifierSource(contract *Contract, mod *Modifier) string {
	if contract == nil || mod == nil {
		return ""
	}
	return db.GetSourceLines(contract.SourceFile, mod.StartLine, mod.EndLine)
}

// GetSourceLines returns lines [startLine, endLine] (1-based, inclusive) of the
// given source snapshot. Returns "" when unavailable; it never reads live disk.
func (db *Database) GetSourceLines(sourceFilePath string, startLine, endLine int) string {
	if sourceFilePath == "" || startLine <= 0 || endLine <= 0 {
		return ""
	}

	if db == nil || db.SourceFiles[sourceFilePath] == nil {
		return ""
	}
	content := db.SourceFiles[sourceFilePath].Content

	lines := strings.Split(content, "\n")
	start := startLine - 1 // convert to 0-based
	end := endLine         // EndLine is an inclusive line number → exclusive slice bound

	if start < 0 {
		start = 0
	}
	if end > len(lines) {
		end = len(lines)
	}
	if start >= end {
		return ""
	}
	return strings.Join(lines[start:end], "\n")
}

// GetFunctionSourceByName finds a function by name within a named contract
// and returns its raw Solidity source. Returns ("", nil) if not found.
func (db *Database) GetFunctionSourceByName(contractName, funcName string) (string, *Function) {
	contract := db.GetContractByName(contractName)
	if contract == nil {
		return "", nil
	}
	for _, fn := range contract.Functions {
		if fn.Name == funcName {
			return db.GetFunctionSource(fn), fn
		}
	}
	return "", nil
}
