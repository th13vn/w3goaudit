package types

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/th13vn/w3goaudit/pkg/logging"
)

// DatabaseOptions configures an in-memory Database instance.
type DatabaseOptions struct {
	Logger *logging.Logger
}

// LoadOptions configures a database JSON load.
type LoadOptions struct {
	Logger *logging.Logger
}

// ImportSymbolBinding maps one symbol name in an imported source unit to the
// local name visible in the importing file. Alias is empty for an unrenamed
// named import.
type ImportSymbolBinding struct {
	Symbol string `json:"symbol"`
	Alias  string `json:"alias,omitempty"`
}

// ImportBinding preserves one authored import occurrence, its canonical
// resolved source file, and any local unit/symbol aliases. It is additive to
// Imports and ResolvedImports so older schema-2.0.0 caches remain readable.
type ImportBinding struct {
	ImportPath   string                `json:"importPath"`
	ResolvedFile string                `json:"resolvedFile,omitempty"`
	UnitAlias    string                `json:"unitAlias,omitempty"`
	Symbols      []ImportSymbolBinding `json:"symbols,omitempty"`
}

// SourceFile represents a parsed Solidity source file
type SourceFile struct {
	// Path is the file path
	Path string `json:"path"`

	// Content is the file content.
	//
	// Serialized so a `build → JSON → scan --db` round-trip is self-contained:
	// source-text predicates (`regex`, `scope: source`) reproduce the
	// same findings without depending on the original files still being present
	// at their absolute paths. The engine still falls back to reading the file
	// from disk when Content is empty (e.g. a database produced before this
	// field was serialized), and warns when neither is available.
	Content string `json:"content,omitempty"`

	// AST is the raw parsed AST tree (stored for deep analysis).
	//
	// Deliberately not serialized (`json:"-"`): it holds a solast-go node tree
	// behind an interface{} that does not round-trip cleanly through JSON, and
	// no current operator walks the file-level tree — source-scope matching uses
	// Content (above), and function-level matching uses Function.AST (which does
	// round-trip). If a future operator needs to walk this tree from a reloaded
	// database, it must be rebuilt from source rather than relied upon here.
	AST interface{} `json:"-"`

	// Contracts defined in this file
	Contracts []string `json:"contracts,omitempty"`

	// Imports in this file
	Imports []string `json:"imports,omitempty"`

	// ResolvedImports contains the canonical absolute files that the reader
	// actually resolved and loaded for this source. It preserves import
	// provenance across database JSON round-trips, including remapped imports.
	ResolvedImports []string `json:"resolvedImports,omitempty"`

	// ImportBindings preserves per-directive alias semantics and exact resolved
	// source provenance. Multiple occurrences of the same path remain distinct.
	ImportBindings []ImportBinding `json:"importBindings,omitempty"`

	// PragmaVersion from the file
	PragmaVersion string `json:"pragmaVersion,omitempty"`

	// Checksum is the SHA256 hash of the file content
	Checksum string `json:"checksum,omitempty"`
}

// Database represents the complete project database
type Database struct {
	logger *logging.Logger
	legacy bool

	// ProjectRoot is the root directory of the project
	ProjectRoot string `json:"projectRoot"`

	// ScanTarget is the original source file or directory selected for analysis.
	// It is distinct from ProjectRoot for scans of a project subdirectory/file.
	ScanTarget string `json:"scanTarget,omitempty"`

	// Diagnostics persist analysis loss across source and database-cache scans.
	Diagnostics []Diagnostic `json:"diagnostics,omitempty"`

	// SourceFiles maps file path to source file info
	SourceFiles map[string]*SourceFile `json:"sourceFiles"`

	// Contracts maps contract ID (absPath#Name) to contract definition
	Contracts map[string]*Contract `json:"contracts"`
	// FreeFunctions are source-unit functions, never synthetic deployable contracts.
	FreeFunctions []*Function `json:"freeFunctions,omitempty"`

	// MainContracts maps main contract ID to its entry with resolved functions and linearized inheritance
	// Keys are deployable contract IDs ranked by inheritance weight
	MainContracts map[string]*MainContractEntry `json:"mainContracts"`

	// UserDefinedValueTypes are all `type X is <T>;` declarations across the
	// project (file-level and contract-level), keyed by absPath#Name via
	// UDVTDef.ID(). Captured so `X.wrap(...)`/`X.unwrap(...)` occurrences bind
	// to a jump target (xref).
	UserDefinedValueTypes []*UDVTDef `json:"userDefinedValueTypes,omitempty"`

	// CallGraph for the entire project
	CallGraph *CallGraph `json:"callGraph"`

	// DataFlow tracks intra-procedural operations and assignments
	DataFlow *DataFlowGraph `json:"dataFlow"`

	// Workflows is nil for legacy caches, not a complete empty flow analysis.
	Workflows *WorkflowInventory `json:"workflows,omitempty"`

	// Semantics stores lightweight inferred type/symbol facts used by WQL and
	// later analysis phases. It is serialized with the database so build-cache
	// scans retain the same facts.
	Semantics *SemanticFacts `json:"semantics"`

	// Framework detected for the project
	Framework string `json:"framework"`
}

// MainContractEntry represents a main contract with its resolved entry functions and inheritance
type MainContractEntry struct {
	// EntryFunctions are the resolved entry function IDs, in the exact form
	// absPath#ContractName.selector(paramTypes) produced by MakeFunctionID.
	// The ID names the contract that DECLARES the function, which for an
	// inherited entry is a base of this main contract, not the main contract
	// itself. Consumers keying on an entry must therefore pair the ID with the
	// main contract ID to keep deployed identities distinct.
	EntryFunctions []string `json:"entryFunctions"`

	// LinearizedBases is the C3 linearization order (method resolution order)
	// Most derived (current contract) first, most base contract last
	LinearizedBases []string `json:"linearizedBases"`

	// LinearizedBaseIDs is the compact exact file#Contract C3 chain in
	// derived-first order. It preserves the relative order of resolvable entries
	// but is not index-aligned with LinearizedBases when a display entry is
	// unresolved. Older schema-2.0.0 cache files omit it and use
	// Database.LinearizedContracts' source-scoped compatibility fallback.
	LinearizedBaseIDs []string `json:"linearizedBaseIds,omitempty"`
}

// MakeFunctionID creates a unique function ID: absPath#ContractName.selector
// Note: funcSelector should be the full function selector (e.g. "transfer(address,uint256)")
// to ensure overloaded functions are uniquely identified.
func MakeFunctionID(filePath, contractName, funcSelector string) string {
	return filePath + "#" + contractName + "." + funcSelector
}

// MakeModifierID creates a unique modifier ID: absPath#ContractName.modifierName
// Modifiers are named entities within contracts similar to functions
func MakeModifierID(filePath, contractName, modifierName string) string {
	return filePath + "#" + contractName + "." + modifierName
}

// ParseFunctionID extracts file path, contract name, and function selector from ID
func ParseFunctionID(id string) (filePath, contractName, funcSelector string) {
	parts := strings.SplitN(id, "#", 2)
	if len(parts) < 2 {
		return id, "", ""
	}
	filePath = parts[0]
	rest := parts[1]

	dotParts := strings.SplitN(rest, ".", 2)
	contractName = dotParts[0]
	if len(dotParts) > 1 {
		funcSelector = dotParts[1]
	}
	return
}

// GetFunctionByID resolves only a fully qualified exact function identity.
func (db *Database) GetFunctionByID(id string) (*Function, bool) {
	if db == nil || id == "" {
		return nil, false
	}
	file, contractName, selector := ParseFunctionID(id)
	if file == "" || contractName == "" || selector == "" {
		return nil, false
	}
	contract := db.GetContractByID(MakeContractID(file, contractName))
	if contract == nil {
		return nil, false
	}
	var match *Function
	for _, fn := range contract.Functions {
		if fn == nil || fn.Selector != selector && !(fn.IsConstructor && selector == "constructor") {
			continue
		}
		if match != nil {
			return nil, false
		}
		match = fn
	}
	return match, match != nil
}

// ExternalBoundarySnapshot returns a deterministic deep-copy fact snapshot.
func (db *Database) ExternalBoundarySnapshot() ([]*ExternalBoundaryFact, error) {
	if db == nil || db.Semantics == nil || db.Semantics.ExternalBoundaryVersion != ExternalBoundaryFactsVersion {
		return nil, ErrExternalBoundaryFactsUnavailable
	}
	return NormalizeExternalBoundaryFacts(db.Semantics.ExternalBoundaries), nil
}

// GetExternalBoundaryByID returns a deep copy of one exact fact identity.
func (db *Database) GetExternalBoundaryByID(id string) (*ExternalBoundaryFact, bool) {
	facts, err := db.ExternalBoundarySnapshot()
	if err != nil {
		return nil, false
	}
	index := sort.Search(len(facts), func(i int) bool { return facts[i].ID >= id })
	if index >= len(facts) || facts[index].ID != id {
		return nil, false
	}
	return facts[index], true
}

// QueryExternalBoundaries performs a bounded exact-ID query over boundary facts.
func (db *Database) QueryExternalBoundaries(query ExternalBoundaryQuery) (*ExternalBoundaryPage, error) {
	facts, err := db.ExternalBoundarySnapshot()
	if err != nil {
		return nil, err
	}
	filter, err := db.compileExternalBoundaryQuery(query)
	if err != nil {
		return nil, err
	}
	matches := make([]*ExternalBoundaryFact, 0, len(facts))
	for _, fact := range facts {
		if filter.matches(fact) {
			matches = append(matches, fact)
		}
	}
	return externalBoundaryPage(matches, query), nil
}

type externalBoundaryFilter struct {
	contractID      string
	scopeID         string
	functionID      string
	entryFunctionID string
	kinds           map[string]bool
}

func (db *Database) compileExternalBoundaryQuery(query ExternalBoundaryQuery) (externalBoundaryFilter, error) {
	if query.Limit < 1 || query.Limit > MaxExternalBoundaryQueryLimit {
		return externalBoundaryFilter{}, fmt.Errorf("external-boundary query limit must be between 1 and %d", MaxExternalBoundaryQueryLimit)
	}
	if query.Offset < 0 {
		return externalBoundaryFilter{}, fmt.Errorf("external-boundary query offset must be non-negative")
	}
	contract, err := db.externalBoundaryQueryContract(query.ContractID)
	if err != nil {
		return externalBoundaryFilter{}, err
	}
	function, err := db.externalBoundaryQueryFunction(query.FunctionID, query.ContractID, contract)
	if err != nil {
		return externalBoundaryFilter{}, err
	}
	if err := db.validateExternalBoundaryQueryScope(query, contract, function); err != nil {
		return externalBoundaryFilter{}, err
	}
	if query.EntryFunctionID != "" && !db.isExactEntryFunctionID(query.EntryFunctionID) {
		return externalBoundaryFilter{}, fmt.Errorf("external-boundary entry function not found: %s", query.EntryFunctionID)
	}
	kinds, err := externalBoundaryQueryKinds(query.Kinds)
	if err != nil {
		return externalBoundaryFilter{}, err
	}
	return externalBoundaryFilter{
		contractID:      query.ContractID,
		scopeID:         query.ScopeID,
		functionID:      query.FunctionID,
		entryFunctionID: query.EntryFunctionID,
		kinds:           kinds,
	}, nil
}

func (db *Database) externalBoundaryQueryContract(contractID string) (*Contract, error) {
	if contractID == "" {
		return nil, nil
	}
	contract := db.GetContractByID(contractID)
	if contract == nil {
		return nil, fmt.Errorf("external-boundary contract not found: %s", contractID)
	}
	return contract, nil
}

func (db *Database) externalBoundaryQueryFunction(functionID, contractID string, contract *Contract) (*Function, error) {
	if functionID == "" {
		return nil, nil
	}
	function, ok := db.GetFunctionByID(functionID)
	if !ok {
		return nil, fmt.Errorf("external-boundary function not found: %s", functionID)
	}
	if contract != nil && (function.SourceFile != contract.SourceFile || function.ContractName != contract.Name) {
		return nil, fmt.Errorf("external-boundary function %s is not declared by contract %s", functionID, contractID)
	}
	return function, nil
}

func (db *Database) validateExternalBoundaryQueryScope(query ExternalBoundaryQuery, contract *Contract, function *Function) error {
	if query.ScopeID == "" {
		return nil
	}
	scopeContractID, scopeKind, ok := db.externalBoundaryScope(query.ScopeID)
	if !ok {
		return fmt.Errorf("external-boundary scope not found: %s", query.ScopeID)
	}
	if contract != nil && scopeContractID != contract.ID {
		return fmt.Errorf("external-boundary scope %s is not declared by contract %s", query.ScopeID, query.ContractID)
	}
	if function != nil && (scopeKind != ExternalBoundaryScopeFunction || query.ScopeID != query.FunctionID) {
		return fmt.Errorf("external-boundary scope %s does not match function %s", query.ScopeID, query.FunctionID)
	}
	return nil
}

func externalBoundaryQueryKinds(values []string) (map[string]bool, error) {
	kinds := make(map[string]bool, len(values))
	for _, kind := range values {
		if !IsExternalBoundaryKind(kind) {
			return nil, fmt.Errorf("unsupported external-boundary kind: %s", kind)
		}
		kinds[kind] = true
	}
	return kinds, nil
}

func (filter externalBoundaryFilter) matches(fact *ExternalBoundaryFact) bool {
	if filter.contractID != "" && fact.ContractID != filter.contractID {
		return false
	}
	if filter.functionID != "" && fact.FunctionID != filter.functionID {
		return false
	}
	if filter.scopeID != "" && fact.ScopeID != filter.scopeID {
		return false
	}
	if filter.entryFunctionID != "" && !containsString(fact.ReachableFrom, filter.entryFunctionID) {
		return false
	}
	return len(filter.kinds) == 0 || filter.kinds[fact.Kind]
}

func externalBoundaryPage(matches []*ExternalBoundaryFact, query ExternalBoundaryQuery) *ExternalBoundaryPage {
	start := query.Offset
	if start > len(matches) {
		start = len(matches)
	}
	end := start + query.Limit
	if end > len(matches) {
		end = len(matches)
	}
	return &ExternalBoundaryPage{
		Items:     matches[start:end],
		Total:     len(matches),
		Offset:    query.Offset,
		Limit:     query.Limit,
		Truncated: end < len(matches),
	}
}

func (db *Database) externalBoundaryScope(id string) (string, ExternalBoundaryScopeKind, bool) {
	if fn, ok := db.GetFunctionByID(id); ok {
		return MakeContractID(fn.SourceFile, fn.ContractName), ExternalBoundaryScopeFunction, true
	}
	for contractID, contract := range db.Contracts {
		if contract == nil {
			continue
		}
		for _, modifier := range contract.Modifiers {
			if modifier != nil && MakeModifierID(contract.SourceFile, contract.Name, modifier.Name) == id {
				return contractID, ExternalBoundaryScopeModifier, true
			}
		}
	}
	return "", "", false
}

func (db *Database) isExactEntryFunctionID(id string) bool {
	if _, ok := db.GetFunctionByID(id); !ok {
		return false
	}
	for _, entry := range db.MainContracts {
		if entry != nil && containsString(entry.EntryFunctions, id) {
			return true
		}
	}
	return false
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

// NewDatabase creates an empty database that preserves legacy package-global
// verbose logging. New scan pipelines should use NewDatabaseWithOptions.
func NewDatabase() *Database {
	return newDatabase(nil, true)
}

// NewDatabaseWithOptions creates an empty database with scan-local logging.
// A nil logger is treated as disabled and never falls back to package globals.
func NewDatabaseWithOptions(opts DatabaseOptions) *Database {
	return newDatabase(opts.Logger, false)
}

func newDatabase(logger *logging.Logger, legacy bool) *Database {
	if logger == nil && !legacy {
		logger = logging.Disabled()
	}
	return &Database{
		SourceFiles:   make(map[string]*SourceFile),
		Contracts:     make(map[string]*Contract),
		CallGraph:     NewCallGraph(),
		DataFlow:      NewDataFlowGraph(),
		Semantics:     NewSemanticFacts(),
		MainContracts: make(map[string]*MainContractEntry),
		Diagnostics:   make([]Diagnostic, 0),
		logger:        logger,
		legacy:        legacy,
	}
}

// AddDiagnostic appends a structured analysis diagnostic. Call
// NormalizeDiagnostics before serialization or external presentation.
func (db *Database) AddDiagnostic(diagnostic Diagnostic) {
	if db == nil {
		return
	}
	db.Diagnostics = append(db.Diagnostics, diagnostic)
}

// NormalizeDiagnostics removes exact duplicate serialized records and applies
// the stable diagnostic total order. It also enriches legacy schema-2.0.0
// databases with identity diagnostics before any read-only consumer observes
// them; LinearizedContracts itself deliberately remains pure.
func (db *Database) NormalizeDiagnostics() {
	if db == nil {
		return
	}
	db.recordLegacyIdentityDiagnostics()
	if len(db.Diagnostics) == 0 {
		if db.Diagnostics == nil {
			db.Diagnostics = make([]Diagnostic, 0)
		}
		return
	}

	seen := make(map[Diagnostic]struct{}, len(db.Diagnostics))
	unique := make([]Diagnostic, 0, len(db.Diagnostics))
	for _, diagnostic := range db.Diagnostics {
		if _, exists := seen[diagnostic]; exists {
			continue
		}
		seen[diagnostic] = struct{}{}
		unique = append(unique, diagnostic)
	}
	SortDiagnostics(unique)
	db.Diagnostics = unique
}

// AnalysisComplete reports whether no durable diagnostic marks known analysis
// loss. Informational diagnostics may coexist with a complete analysis.
func (db *Database) AnalysisComplete() bool {
	if db == nil {
		return false
	}
	for _, diagnostic := range db.Diagnostics {
		if diagnostic.Incomplete {
			return false
		}
	}
	return true
}

func (db *Database) logf(format string, args ...any) {
	if db != nil && db.legacy {
		VerboseLog(format, args...)
		return
	}
	if db != nil {
		db.logger.Printf(format, args...)
	}
}

// LoadFromJSON loads a database from a JSON file
// This enables database caching - build once, reuse multiple times
func LoadFromJSON(path string) (*Database, error) {
	return loadFromJSON(path, nil, true)
}

// LoadFromJSONWithOptions loads a cached database with scan-local logging.
func LoadFromJSONWithOptions(path string, opts LoadOptions) (*Database, error) {
	return loadFromJSON(path, opts.Logger, false)
}

func loadFromJSON(path string, logger *logging.Logger, legacy bool) (*Database, error) {
	if logger == nil && !legacy {
		logger = logging.Disabled()
	}
	if legacy {
		VerboseLog("Loading database from JSON file: %s", path)
	} else {
		logger.Printf("Loading database from JSON file: %s", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var db Database
	if err := json.Unmarshal(data, &db); err != nil {
		return nil, err
	}
	db.logger = logger
	db.legacy = legacy

	// Initialize maps if nil (defensive)
	if db.SourceFiles == nil {
		db.SourceFiles = make(map[string]*SourceFile)
	}
	if db.Contracts == nil {
		db.Contracts = make(map[string]*Contract)
	}
	if db.MainContracts == nil {
		db.MainContracts = make(map[string]*MainContractEntry)
	}
	if db.CallGraph == nil {
		db.CallGraph = NewCallGraph()
	}
	if db.DataFlow == nil {
		db.DataFlow = NewDataFlowGraph()
	}
	if db.Semantics == nil {
		db.Semantics = NewSemanticFacts()
	} else {
		if db.Semantics.Symbols == nil {
			db.Semantics.Symbols = make(map[string]*SemanticSymbol)
		}
		if db.Semantics.FunctionEffects == nil {
			db.Semantics.FunctionEffects = make(map[string]*FunctionEffects)
		}
		if db.Semantics.ExternalBoundaries == nil {
			db.Semantics.ExternalBoundaries = make([]*ExternalBoundaryFact, 0)
		}
		if db.Semantics.AuthorizationFacts == nil {
			db.Semantics.AuthorizationFacts = make([]*AuthorizationFact, 0)
		}
		if db.Semantics.TransactionContextFacts == nil {
			db.Semantics.TransactionContextFacts = make([]*TransactionContextFact, 0)
		}
	}
	if db.Diagnostics == nil {
		db.Diagnostics = make([]Diagnostic, 0)
	}
	// Legacy schema-2.0.0 caches predate Function.SourceFile. Backfill from the
	// exact owning contract object, never by short-name lookup, so duplicate
	// contract names in different files retain their own source identity.
	for _, contract := range db.Contracts {
		if contract == nil {
			continue
		}
		for _, fn := range contract.Functions {
			if fn != nil && fn.SourceFile == "" {
				fn.SourceFile = contract.SourceFile
			}
		}
	}
	db.NormalizeDiagnostics()
	db.RestoreASTParents()

	return &db, nil
}

// RestoreASTParents rebuilds AST parent links lost during JSON round-trips.
func (db *Database) RestoreASTParents() {
	if db == nil {
		return
	}
	for _, contract := range db.Contracts {
		if contract == nil {
			continue
		}
		for _, fn := range contract.Functions {
			if fn == nil {
				continue
			}
			if fn.AST != nil {
				fn.AST.RestoreParents()
			}
			for _, call := range fn.Calls {
				if call == nil {
					continue
				}
				for _, argument := range call.Arguments {
					if argument != nil {
						argument.RestoreParents()
					}
				}
			}
		}
		for _, modifier := range contract.Modifiers {
			if modifier != nil && modifier.AST != nil {
				modifier.AST.RestoreParents()
			}
		}
	}
}

// AddContract adds a contract to the database using its ID
func (db *Database) AddContract(contract *Contract) {
	if contract.ID == "" {
		contract.ID = MakeContractID(contract.SourceFile, contract.Name)
	}
	db.Contracts[contract.ID] = contract
}

// AddSourceFile adds a source file to the database
func (db *Database) AddSourceFile(sf *SourceFile) {
	db.SourceFiles[sf.Path] = sf
}

// GetContract returns a contract by ID
func (db *Database) GetContract(id string) *Contract {
	return db.Contracts[id]
}

// UnresolvedBases returns the sorted set of base-contract names referenced in
// inheritance lists that are not present in the database. These are typically
// contracts whose imports failed to resolve; surfacing them tells an auditor
// what the analysis could not see rather than implying full coverage.
func (db *Database) UnresolvedBases() []string {
	seen := make(map[string]bool)
	var out []string
	for _, c := range db.Contracts {
		for _, baseName := range c.BaseContracts {
			if baseName == "" || seen[baseName] {
				continue
			}
			if db.GetContractByName(baseName) == nil {
				seen[baseName] = true
				out = append(out, baseName)
			}
		}
	}
	sort.Strings(out)
	return out
}

// GetContractByName finds a contract by unqualified name.
//
// IMPORTANT: name collisions are common (e.g. a `Token` in `/src/Token.sol`
// AND a `Token` in `/test/mocks/Token.sol`). Go map iteration is randomized,
// so a naive "return first match" produces non-deterministic analysis.
//
// This implementation collects every candidate and returns the one with the
// lexicographically smallest ID. Behaviour is therefore deterministic across
// runs, but if you have a true ambiguity, prefer GetContractByID with the
// fully-qualified ID (`absPath#ContractName`).
func (db *Database) GetContractByName(name string) *Contract {
	var candidates []*Contract
	for _, c := range db.Contracts {
		if c.Name == name {
			candidates = append(candidates, c)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	if len(candidates) == 1 {
		return candidates[0]
	}
	sort.Slice(candidates, func(i, j int) bool {
		return MakeContractID(candidates[i].SourceFile, candidates[i].Name) <
			MakeContractID(candidates[j].SourceFile, candidates[j].Name)
	})
	db.logf("GetContractByName(%q): %d candidates, returning %s (lex-min)",
		name, len(candidates),
		MakeContractID(candidates[0].SourceFile, candidates[0].Name))
	return candidates[0]
}

// GetContractByID returns the contract with the exact fully-qualified ID
// (`absPath#ContractName`). Prefer this over GetContractByName whenever the
// caller already has an ID — it's O(1) and unambiguous.
func (db *Database) GetContractByID(id string) *Contract {
	return db.Contracts[id]
}

// UniqueUDVTByName returns the sole user-defined value type with the given name,
// or nil when there is none or the name is ambiguous (declared in more than one
// file). Ambiguity yields nil so binding stays precise rather than guessing.
func (db *Database) UniqueUDVTByName(name string) *UDVTDef {
	if db == nil || name == "" {
		return nil
	}
	var match *UDVTDef
	for _, u := range db.UserDefinedValueTypes {
		if u == nil || u.Name != name {
			continue
		}
		if match != nil && match.ID() != u.ID() {
			return nil
		}
		match = u
	}
	return match
}

// FindContractsByName returns every contract sharing the given unqualified
// name. Useful when the caller needs to handle collisions explicitly.
func (db *Database) FindContractsByName(name string) []*Contract {
	var out []*Contract
	for _, c := range db.Contracts {
		if c.Name == name {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return MakeContractID(out[i].SourceFile, out[i].Name) <
			MakeContractID(out[j].SourceFile, out[j].Name)
	})
	return out
}

// ResolveContractName resolves an unqualified contract name to a concrete
// contract, preferring the candidate "closest" to fromFile when the name is
// ambiguous (the same name defined in more than one file — e.g. a real `Token`
// and a `test/mocks/Token`). Resolution order:
//
//  1. exactly one contract has the name → return it (the overwhelmingly common
//     case — zero behaviour change versus a plain lookup);
//  2. a contract defined in fromFile itself (an intra-file reference is
//     unambiguous);
//  3. a contract in the same directory as fromFile;
//  4. a contract whose file a relative import in fromFile resolves to exactly;
//  5. otherwise the lexicographically-smallest ID (GetContractByName's default).
//
// This is a deterministic heuristic, not full import-scope resolution (which
// would require the resolved absolute path of every import — imports are stored
// as raw strings). It is never worse than the bare lex-min pick and strictly
// more precise when a collision exists and fromFile gives a usable scope. Pass
// fromFile = "" (or a path with no contracts) to get the plain lex-min result.
func (db *Database) ResolveContractName(name, fromFile string) *Contract {
	candidates := db.FindContractsByName(name) // sorted lex-min by ID
	switch len(candidates) {
	case 0:
		return nil
	case 1:
		return candidates[0]
	}
	if fromFile != "" {
		for _, candidate := range candidates {
			if candidate.SourceFile == fromFile {
				return candidate
			}
		}
		fromDir := filepath.Dir(fromFile)
		for _, candidate := range candidates {
			if filepath.Dir(candidate.SourceFile) == fromDir {
				return candidate
			}
		}
		if sf := db.SourceFiles[fromFile]; sf != nil {
			for _, imp := range sf.Imports {
				resolved := imp
				if !filepath.IsAbs(resolved) {
					resolved = filepath.Join(fromDir, imp)
				}
				resolved = filepath.Clean(resolved)
				for _, candidate := range candidates {
					if filepath.Clean(candidate.SourceFile) == resolved {
						return candidate
					}
				}
			}
		}
	}

	// 5. Deterministic lex-min fallback (matches GetContractByName).
	db.logf("ResolveContractName(%q, from=%q): %d candidates, lex-min fallback %s",
		name, fromFile, len(candidates), candidates[0].ID)
	return candidates[0]
}

// ExactResolutionStatus distinguishes a resolved exact identity from missing
// and ambiguous source-scoped bindings without changing the historical
// ResolveContractNameExact signature.
type ExactResolutionStatus uint8

const (
	ExactResolutionMissing ExactResolutionStatus = iota
	ExactResolutionResolved
	ExactResolutionAmbiguous
	ExactResolutionBindingMissing
)

// ResolveContractNameExact resolves a source-scoped contract name or imported
// local alias only when it identifies one concrete file#Contract candidate.
// Unlike ResolveContractName, it never chooses directory or lexicographic
// proximity. The bool remains the compatibility view over the detailed status.
func (db *Database) ResolveContractNameExact(name, fromFile string) (*Contract, bool) {
	contract, status := db.ResolveContractNameExactWithStatus(name, fromFile)
	return contract, status == ExactResolutionResolved
}

// ResolveContractNameExactWithStatus is the diagnostic-aware exact resolver.
// It recognizes named aliases and namespace-qualified imports before applying
// the existing canonical-import and legacy-relative fallbacks.
func (db *Database) ResolveContractNameExactWithStatus(name, fromFile string) (*Contract, ExactResolutionStatus) {
	candidates := db.FindContractsByName(name)
	if fromFile == "" {
		if contract, status, ok := exactResolutionFromCandidates(candidates); ok {
			return contract, status
		}
		return nil, ExactResolutionMissing
	}

	var sameFile []*Contract
	for _, candidate := range candidates {
		if candidate.SourceFile == fromFile {
			sameFile = append(sameFile, candidate)
		}
	}
	if contract, status, ok := exactResolutionFromCandidates(sameFile); ok {
		return contract, status
	}

	fromDir := filepath.Dir(fromFile)
	if sf := db.SourceFiles[fromFile]; sf != nil {
		if bindingMatches, matchedBinding := db.resolveImportBindingContracts(sf, name, fromDir); matchedBinding {
			if len(bindingMatches) == 0 {
				return nil, ExactResolutionBindingMissing
			}
			contract, status, _ := exactResolutionFromCandidates(bindingMatches)
			return contract, status
		}

		if contract, status, ok := db.resolveCanonicalImportCandidate(sf, candidates); ok {
			return contract, status
		}

		if contract, status, ok := db.resolveLegacyRelativeImportCandidate(sf, candidates, fromDir); ok {
			return contract, status
		}
	}

	if len(candidates) > 0 {
		return nil, ExactResolutionAmbiguous
	}
	return nil, ExactResolutionMissing
}

func exactResolutionFromCandidates(candidates []*Contract) (*Contract, ExactResolutionStatus, bool) {
	switch len(candidates) {
	case 0:
		return nil, ExactResolutionMissing, false
	case 1:
		return candidates[0], ExactResolutionResolved, true
	default:
		return nil, ExactResolutionAmbiguous, true
	}
}

// resolveCanonicalImportCandidate uses authoritative reader provenance for
// relative, remapped, node_modules, lib, and monorepo imports.
func (db *Database) resolveCanonicalImportCandidate(sf *SourceFile, candidates []*Contract) (*Contract, ExactResolutionStatus, bool) {
	resolvedSet := make(map[string]bool, len(sf.ResolvedImports))
	if len(sf.ImportBindings) > 0 {
		for _, binding := range sf.ImportBindings {
			if binding.UnitAlias == "" && len(binding.Symbols) == 0 && binding.ResolvedFile != "" {
				resolvedSet[filepath.Clean(binding.ResolvedFile)] = true
			}
		}
	} else {
		for _, importedFile := range sf.ResolvedImports {
			resolvedSet[filepath.Clean(importedFile)] = true
		}
	}

	var matches []*Contract
	for _, candidate := range candidates {
		if resolvedSet[filepath.Clean(candidate.SourceFile)] {
			matches = append(matches, candidate)
		}
	}
	return exactResolutionFromCandidates(matches)
}

// resolveLegacyRelativeImportCandidate reconstructs only relative raw imports
// from old caches that lack canonical resolver/remapping provenance.
func (db *Database) resolveLegacyRelativeImportCandidate(sf *SourceFile, candidates []*Contract, fromDir string) (*Contract, ExactResolutionStatus, bool) {
	legacyImports := sf.Imports
	if len(sf.ImportBindings) > 0 {
		legacyImports = nil
		for _, binding := range sf.ImportBindings {
			if binding.UnitAlias == "" && len(binding.Symbols) == 0 {
				legacyImports = append(legacyImports, binding.ImportPath)
			}
		}
	}

	imported := make(map[string]bool)
	for _, imp := range legacyImports {
		if !strings.HasPrefix(imp, "./") && !strings.HasPrefix(imp, "../") && !filepath.IsAbs(imp) {
			continue
		}
		resolved := imp
		if !filepath.IsAbs(resolved) {
			resolved = filepath.Join(fromDir, imp)
		}
		imported[filepath.Clean(resolved)] = true
	}

	var matches []*Contract
	for _, candidate := range candidates {
		if imported[filepath.Clean(candidate.SourceFile)] {
			matches = append(matches, candidate)
		}
	}
	return exactResolutionFromCandidates(matches)
}

func (db *Database) resolveImportBindingContracts(sf *SourceFile, name, fromDir string) ([]*Contract, bool) {
	if sf == nil || name == "" {
		return nil, false
	}
	namespace, qualifiedName, qualified := strings.Cut(name, ".")
	matchedBinding := false
	resolved := make(map[string]*Contract)
	for _, binding := range sf.ImportBindings {
		originalName := ""
		if qualified && binding.UnitAlias == namespace && qualifiedName != "" {
			matchedBinding = true
			originalName = qualifiedName
		} else if !qualified {
			for _, symbol := range binding.Symbols {
				localName := symbol.Alias
				if localName == "" {
					localName = symbol.Symbol
				}
				if localName == name {
					matchedBinding = true
					originalName = symbol.Symbol
					break
				}
			}
		}
		if originalName == "" {
			continue
		}
		resolvedFile := binding.ResolvedFile
		if resolvedFile == "" && binding.ImportPath != "" &&
			(strings.HasPrefix(binding.ImportPath, "./") || strings.HasPrefix(binding.ImportPath, "../") || filepath.IsAbs(binding.ImportPath)) {
			resolvedFile = binding.ImportPath
			if !filepath.IsAbs(resolvedFile) {
				resolvedFile = filepath.Join(fromDir, resolvedFile)
			}
		}
		resolvedFile = filepath.Clean(resolvedFile)
		if resolvedFile == "." || resolvedFile == "" {
			continue
		}
		for _, candidate := range db.FindContractsByName(originalName) {
			if filepath.Clean(candidate.SourceFile) == resolvedFile {
				resolved[candidate.ID] = candidate
			}
		}
	}
	if !matchedBinding {
		return nil, false
	}
	ids := make([]string, 0, len(resolved))
	for id := range resolved {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]*Contract, 0, len(ids))
	for _, id := range ids {
		out = append(out, resolved[id])
	}
	return out, true
}

// LinearizedContracts returns a contract's C3 method-resolution order as exact
// objects. New databases use LinearizedBaseIDs directly. Databases serialized
// before exact IDs were added retain schema 2.0.0 and fall back to the legacy
// display-name slice: the first self entry is always the supplied object, while
// inherited names are resolved relative to that contract's source file.
func (db *Database) LinearizedContracts(contract *Contract) []*Contract {
	if db == nil || contract == nil {
		return nil
	}
	if len(contract.LinearizedBaseIDs) > 0 {
		out := make([]*Contract, 0, len(contract.LinearizedBaseIDs))
		for _, id := range contract.LinearizedBaseIDs {
			if base := db.GetContractByID(id); base != nil {
				out = append(out, base)
			}
		}
		return out
	}
	return db.linearizedContractsFromNames(contract)
}

func (db *Database) linearizedContractsFromNames(contract *Contract) []*Contract {
	names := contract.LinearizedBases
	if len(names) == 0 {
		return []*Contract{contract}
	}

	out := make([]*Contract, 0, len(names))
	seen := make(map[string]bool, len(names))
	for i, name := range names {
		var base *Contract
		if i == 0 && name == contract.Name {
			base = contract
		} else {
			base, _ = db.ResolveContractNameExact(name, contract.SourceFile)
		}
		if base == nil || seen[base.ID] {
			continue
		}
		seen[base.ID] = true
		out = append(out, base)
	}
	return out
}

// recordLegacyIdentityDiagnostics validates name-only MROs from older
// schema-2.0.0 caches before report generation. New databases carry exact
// LinearizedBaseIDs and skip this compatibility pass entirely.
func (db *Database) recordLegacyIdentityDiagnostics() {
	if db == nil {
		return
	}
	for _, contract := range db.Contracts {
		if contract == nil || len(contract.LinearizedBaseIDs) > 0 {
			continue
		}
		for i, name := range contract.LinearizedBases {
			if name == "" || (i == 0 && name == contract.Name) {
				continue
			}
			_, status := db.ResolveContractNameExactWithStatus(name, contract.SourceFile)
			if status == ExactResolutionResolved {
				continue
			}
			db.AddDiagnostic(Diagnostic{
				Code:     DiagnosticIdentity,
				Severity: DiagnosticWarning,
				Phase:    "types",
				Message: fmt.Sprintf(
					"legacy linearized base %q from %q is unresolved (%s)",
					name, contract.SourceFile, exactResolutionStatusLabel(status),
				),
				File:       contract.SourceFile,
				Symbol:     name,
				Incomplete: true,
			})
		}
	}
}

func exactResolutionStatusLabel(status ExactResolutionStatus) string {
	switch status {
	case ExactResolutionResolved:
		return "resolved"
	case ExactResolutionAmbiguous:
		return "ambiguous"
	case ExactResolutionBindingMissing:
		return "binding missing"
	case ExactResolutionMissing:
		return "missing"
	default:
		return "unknown"
	}
}

// MakeContractID creates a unique contract ID: absPath#ContractName
func MakeContractID(filePath, contractName string) string {
	return filePath + "#" + contractName
}

// ParseContractID extracts file path and contract name from ID
func ParseContractID(id string) (filePath, contractName string) {
	parts := strings.SplitN(id, "#", 2)
	if len(parts) == 2 {
		return parts[0], parts[1]
	}
	return "", id
}

// CalculateMainContracts identifies main contracts and builds their entry functions
// A main contract is a deployable contract that is NOT inherited by any other contract
// Entry functions are resolved from the inheritance chain
func (db *Database) CalculateMainContracts() {
	// Build set of contracts that are inherited by others, keyed by resolved
	// contract ID (not bare name). Keying by name would let a same-named mock
	// that IS inherited somewhere wrongly mark the real, uninherited contract as
	// inherited — excluding it from main contracts. Bases are resolved relative
	// to the deriving contract's file so the right same-named base is chosen.
	inheritedContracts := make(map[string]bool)
	for _, contract := range db.Contracts {
		for _, baseName := range contract.BaseContracts {
			if base, exact := db.ResolveContractNameExact(baseName, contract.SourceFile); exact {
				inheritedContracts[base.ID] = true
			} else if len(db.FindContractsByName(baseName)) == 0 {
				// Unresolved base: fall back to name so we don't lose the signal.
				inheritedContracts[baseName] = true
			}
		}
	}

	var candidates []*Contract
	for _, contract := range db.Contracts {
		// Only consider deployable contracts that are NOT inherited by others.
		if contract.IsMainCandidate() && !inheritedContracts[contract.ID] && !inheritedContracts[contract.Name] {
			candidates = append(candidates, contract)
		}
	}

	// Sort by inheritance weight (descending)
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].InheritanceWeight > candidates[j].InheritanceWeight
	})

	// Build MainContracts map with entry functions and linearized inheritance
	db.MainContracts = make(map[string]*MainContractEntry)
	for _, c := range candidates {
		db.MainContracts[c.ID] = &MainContractEntry{
			EntryFunctions:    db.buildEntryFunctionsForContract(c),
			LinearizedBases:   c.LinearizedBases,
			LinearizedBaseIDs: c.LinearizedBaseIDs,
		}
	}
}

// buildEntryFunctionsForContract builds the resolved entry functions for a contract
// Creates a list of function IDs from the inheritance chain
func (db *Database) buildEntryFunctionsForContract(contract *Contract) []string {
	// Collect resolved entry functions (by signature to handle overrides)
	// Map signature -> function ID
	resolvedBySignature := make(map[string]string)

	// LinearizedBases is derived-first: [MostDerived, ..., MostBase], so the first
	// declaration of a signature is the most derived one.
	//
	// The signature slot is claimed by that most-derived declaration REGARDLESS of
	// whether it is an entry point, and only then filtered. Checking IsEntrypoint
	// first was a real defect: a derived override that is `view`/`pure` never
	// occupied its slot, so an inherited declaration for the same selector — often a
	// nonpayable INTERFACE stub, which does look like an entry point — was admitted
	// in its place. Detectors then reported bodyless interface declarations, where
	// there is nothing to fix (7 false positives on Uniswap v4 IHooks in one real
	// scan). An override shadows its base even when it is not externally callable;
	// in that case the selector simply has no entry function.
	claimed := make(map[string]bool)
	for _, baseContract := range db.LinearizedContracts(contract) {
		for _, fn := range baseContract.Functions {
			signature := fn.GetSignature(nil)
			if signature == "" {
				continue
			}
			if claimed[signature] {
				continue
			}
			claimed[signature] = true
			if !fn.IsEntrypoint() {
				continue
			}
			selector := fn.Selector
			if selector == "" {
				selector = fn.Name
			}
			resolvedBySignature[signature] = MakeFunctionID(baseContract.SourceFile, baseContract.Name, selector)
		}
	}

	// Convert map to slice of function IDs, sorted for deterministic output.
	// MainContractEntry.EntryFunctions is serialized into the cached database;
	// a random map order made the cache non-reproducible across runs.
	ids := make([]string, 0, len(resolvedBySignature))
	for _, funcID := range resolvedBySignature {
		ids = append(ids, funcID)
	}
	sort.Strings(ids)

	return ids
}

// GetAllFunctions returns all functions across all contracts
func (db *Database) GetAllFunctions() []*Function {
	var result []*Function
	for _, contract := range db.Contracts {
		result = append(result, contract.Functions...)
	}
	return result
}

// GetContractByFile returns contracts defined in a specific file
func (db *Database) GetContractByFile(path string) []*Contract {
	var result []*Contract
	for _, contract := range db.Contracts {
		if contract.SourceFile == path {
			result = append(result, contract)
		}
	}
	return result
}

// Stats returns database statistics
type DatabaseStats struct {
	TotalFiles          int    `json:"totalFiles"`
	TotalContracts      int    `json:"totalContracts"`
	TotalInterfaces     int    `json:"totalInterfaces"`
	TotalLibraries      int    `json:"totalLibraries"`
	TotalFunctions      int    `json:"totalFunctions"`
	TotalEntryFunctions int    `json:"totalEntryFunctions"`
	MainContractsCount  int    `json:"mainContractsCount"`
	NSLOC               int    `json:"nsloc"`
	Framework           string `json:"framework"`
}

func (db *Database) GetStats() *DatabaseStats {
	stats := &DatabaseStats{
		TotalFiles:          len(db.SourceFiles),
		TotalContracts:      0,
		MainContractsCount:  len(db.MainContracts),
		TotalEntryFunctions: db.countEntryFunctions(),
		Framework:           db.Framework,
	}

	for _, contract := range db.Contracts {
		switch contract.Kind {
		case ContractKindContract, ContractKindAbstract:
			stats.TotalContracts++
		case ContractKindInterface:
			stats.TotalInterfaces++
		case ContractKindLibrary:
			stats.TotalLibraries++
		}
		stats.TotalFunctions += len(contract.Functions)
	}

	// Calculate nSLOC
	for _, sf := range db.SourceFiles {
		lines := strings.Split(sf.Content, "\n")
		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" && !strings.HasPrefix(trimmed, "//") && !strings.HasPrefix(trimmed, "*") && !strings.HasPrefix(trimmed, "/*") && !strings.HasSuffix(trimmed, "*/") {
				stats.NSLOC++
			}
		}
	}

	return stats
}

// countEntryFunctions counts all entry functions across main contracts
func (db *Database) countEntryFunctions() int {
	count := 0
	for _, entry := range db.MainContracts {
		count += len(entry.EntryFunctions)
	}
	return count
}
