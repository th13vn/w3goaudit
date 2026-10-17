package main

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"github.com/th13vn/w3goaudit/pkg/types"
)

// ── Parent command ──────────────────────────────────────────────────────────

var extractCmd = &cobra.Command{
	Use:   "extract",
	Short: "Extract information from a contract database",
	Long: `Extract specific information from a contract database.

Like the root scan, every subcommand can build the database on the fly from a
source path, or load a pre-built one with --db. Output defaults to markdown
(human/LLM-friendly); pass --format=json (or -o file.json) for the
machine-readable shape. The format is also inferred from the -o extension
(.md → markdown, .json → json).

Subcommands, ordered from widest to narrowest scope:
  main        — Main (deployable) contracts in a project
  entry       — Entry point functions for a contract
  inheritance — C3 linearization for a main contract (derived → base)
  statevar    — State variables in storage order (including inherited)
  selector    — Function selectors for a contract
  involve     — All entry-point workflows that involve a given function (Mermaid charts)
  workflow    — Full transitive source for an entry function (report-ready)
  bundle      — One LLM-ready document: source + callers + callees + state + inheritance + selectors
  context     — Combined context package for a function
  source      — Raw Solidity source for a function
  evidence    — Bounded structured workflow evidence for AI and review
  diff        — Compare two pre-built databases`,
	// Without an explicit RunE, cobra silently prints help (exit 0) for an
	// unknown subcommand like `extract entryy`. Take over so a typo gets a
	// clear error plus a near-miss suggestion, while a bare `extract` still
	// shows help.
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return cmd.Help()
		}
		msg := fmt.Sprintf("unknown extract subcommand %q", args[0])
		if sugs := cmd.SuggestionsFor(args[0]); len(sugs) > 0 {
			msg += fmt.Sprintf("\n\nDid you mean %q?", sugs[0])
		}
		msg += "\n\nRun `w3goaudit extract --help` to list all subcommands"
		return fmt.Errorf("%s", msg)
	},
	SilenceUsage:  true,
	SilenceErrors: true,
}

func init() {
	// Preserve AddCommand order in help listings instead of cobra's default
	// alphabetical sort, so `--help` shows subcommands widest-scope first.
	cobra.EnableCommandSorting = false

	// Enable near-miss suggestions for mistyped subcommands (e.g. `entryy` →
	// `entry`); the default distance of 0 only matches prefixes.
	extractCmd.SuggestionsMinimumDistance = 2

	// Subcommands — registered widest-scope first (project → contract → function
	// → utility) so `--help` lists them large-to-small.
	extractCmd.AddCommand(extractMainCmd)
	extractCmd.AddCommand(extractOverviewCmd)
	extractCmd.AddCommand(extractEntryCmd)
	extractCmd.AddCommand(extractInheritanceCmd)
	extractCmd.AddCommand(extractStatevarCmd)
	extractCmd.AddCommand(extractSelectorCmd)
	extractCmd.AddCommand(extractInvolveCmd)
	extractCmd.AddCommand(extractWorkflowCmd)
	extractCmd.AddCommand(extractBundleCmd)
	extractCmd.AddCommand(extractContextCmd)
	extractCmd.AddCommand(extractSourceCmd)
	extractCmd.AddCommand(extractEvidenceCmd)
	extractCmd.AddCommand(extractDiffCmd)
}

// ── Helper ──────────────────────────────────────────────────────────────────

// All extract subcommands route through writeExtract() in extract_render.go,
// which handles JSON vs markdown format selection. JSON encoding for the
// json branch happens inside that helper.

// resolveExtractDB loads the database for a name-taking extract subcommand.
// args[0] is the contract/function name; an optional source path may follow as
// args[1], in which case the database is built from it on the fly — the same
// way the root scan and `extract main` accept a path. When no path is given,
// --db must point at a pre-built database.
func resolveExtractDB(cmd *cobra.Command, args []string) (*types.Database, error) {
	dbPath, _ := cmd.Flags().GetString("db")
	srcPath := ""
	if len(args) > 1 {
		srcPath = args[1]
	}
	if srcPath != "" {
		return loadOrBuildDatabase(srcPath, "", false)
	}
	if dbPath != "" {
		return loadOrBuildDatabase("", dbPath, false)
	}
	return nil, fmt.Errorf("no database: pass a source path (e.g. `%s <name> ./contracts/`) to build one, or --db <database.json> to load a pre-built one", cmd.CommandPath())
}

func findContract(db *types.Database, name string) *types.Contract {
	contract, _ := resolveContractQuery(db, name)
	return contract
}

// ── extract entry ───────────────────────────────────────────────────────────

type EntryOutput struct {
	SchemaVersion  string          `json:"schemaVersion"`
	Contract       string          `json:"contract"`
	SourceFile     string          `json:"sourceFile"`
	EntryCount     int             `json:"entryCount"`
	EntryFunctions []EntryFuncInfo `json:"entryFunctions"`
}

type EntryFuncInfo struct {
	Name       string   `json:"name"`
	Selector   string   `json:"selector"`
	Signature  string   `json:"signature"`
	Visibility string   `json:"visibility"`
	Mutability string   `json:"mutability"`
	Modifiers  []string `json:"modifiers,omitempty"`
	StartLine  int      `json:"startLine"`
	EndLine    int      `json:"endLine"`
}

var extractEntryCmd = &cobra.Command{
	Use:   "entry <contract-name> [path]",
	Short: "Extract entry point functions for a contract",
	Long: `Extract all public/external entry point functions for a named contract.
Build from a source path, or load a pre-built database with --db.

Example:
  w3goaudit extract entry MyToken ./contracts/
  w3goaudit extract entry MyToken --db database.json
  w3goaudit extract entry MyToken --db database.json -o entry.json`,
	Args: cobra.RangeArgs(1, 2),
	RunE: func(cmd *cobra.Command, args []string) error {
		outPath, _ := cmd.Flags().GetString("output")

		db, err := resolveExtractDB(cmd, args)
		if err != nil {
			return err
		}
		contract, err := resolveContractQuery(db, args[0])
		if err != nil {
			return err
		}

		var funcs []EntryFuncInfo
		for _, fn := range contract.Functions {
			if fn.IsEntrypoint() {
				funcs = append(funcs, EntryFuncInfo{
					Name:       fn.Name,
					Selector:   fn.Selector,
					Signature:  fn.Signature,
					Visibility: string(fn.Visibility),
					Mutability: string(fn.StateMutability),
					Modifiers:  fn.Modifiers,
					StartLine:  fn.StartLine,
					EndLine:    fn.EndLine,
				})
			}
		}

		output := EntryOutput{
			SchemaVersion:  ExtractSchemaVersion,
			Contract:       contract.Name,
			SourceFile:     contract.SourceFile,
			EntryCount:     len(funcs),
			EntryFunctions: funcs,
		}

		return writeExtract(output,
			func() string { return renderEntryMarkdown(output, db) },
			outPath, resolveExtractFormat(cmd))
	},
}

func init() {
	extractEntryCmd.Flags().String("db", "", "Path to a pre-built database JSON (optional; or pass a source path)")
	extractEntryCmd.Flags().StringP("output", "o", "", "Output file path (default: stdout)")
	addExtractFormatFlag(extractEntryCmd)
}

// ── extract main ────────────────────────────────────────────────────────────

type MainOutput struct {
	SchemaVersion string             `json:"schemaVersion"`
	MainContracts []MainContractInfo `json:"mainContracts"`
	Stats         interface{}        `json:"stats"`
}

type MainContractInfo struct {
	Name             string   `json:"name"`
	SourceFile       string   `json:"sourceFile"`
	InheritanceChain []string `json:"inheritanceChain"`
	EntryFuncCount   int      `json:"entryFuncCount"`
	FunctionCount    int      `json:"functionCount"`
	StateVarCount    int      `json:"stateVarCount"`
}

var extractMainCmd = &cobra.Command{
	Use:   "main [path]",
	Short: "Extract main (deployable) contracts",
	Long: `Extract main contracts from a project. Can build from source path or use pre-built database.

Examples:
  w3goaudit extract main ./contracts/
  w3goaudit extract main --db database.json
  w3goaudit extract main ./contracts/ -o main.json`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		dbPath, _ := cmd.Flags().GetString("db")
		outPath, _ := cmd.Flags().GetString("output")

		inputPath := ""
		if len(args) > 0 {
			inputPath = args[0]
		}

		if inputPath == "" && dbPath == "" {
			return fmt.Errorf("provide a source path or use --db to load a database")
		}

		db, err := loadOrBuildDatabase(inputPath, dbPath, false)
		if err != nil {
			return err
		}

		var mains []MainContractInfo
		for contractID, entry := range db.MainContracts {
			contract := db.Contracts[contractID]
			if contract == nil {
				continue
			}
			mains = append(mains, MainContractInfo{
				Name:             contract.Name,
				SourceFile:       contract.SourceFile,
				InheritanceChain: entry.LinearizedBases,
				EntryFuncCount:   len(entry.EntryFunctions),
				FunctionCount:    len(contract.Functions),
				StateVarCount:    len(contract.StateVariables),
			})
		}

		// Sort for deterministic output (map iteration above is randomized);
		// matches the diff-friendly ordering the other extract subcommands use.
		sort.Slice(mains, func(i, j int) bool {
			if mains[i].Name != mains[j].Name {
				return mains[i].Name < mains[j].Name
			}
			return mains[i].SourceFile < mains[j].SourceFile
		})

		output := MainOutput{
			SchemaVersion: ExtractSchemaVersion,
			MainContracts: mains,
			Stats:         db.GetStats(),
		}

		return writeExtract(output,
			func() string { return renderMainMarkdown(output, db) },
			outPath, resolveExtractFormat(cmd))
	},
}

func init() {
	extractMainCmd.Flags().String("db", "", "Path to database JSON file (optional)")
	extractMainCmd.Flags().StringP("output", "o", "", "Output file path (default: stdout)")
	addExtractFormatFlag(extractMainCmd)
}

// CallEdgeInfo is the shared call-edge shape used by `extract context`,
// `extract bundle`, and `extract involve` JSON outputs.
type CallEdgeInfo struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Type     string `json:"type"`
	Line     int    `json:"line,omitempty"`
	Resolved bool   `json:"resolved"`
}

// shortFuncName extracts "Contract.func" from "path#Contract.func"
func shortFuncName(fullID string) string {
	if idx := strings.LastIndex(fullID, "#"); idx >= 0 {
		return fullID[idx+1:]
	}
	return fullID
}

// ── extract inheritance ─────────────────────────────────────────────────────

type InheritanceOutput struct {
	SchemaVersion     string             `json:"schemaVersion"`
	Contract          string             `json:"contract"`
	LinearizedBases   []string           `json:"linearizedBases"`
	InheritanceWeight int                `json:"inheritanceWeight"`
	BaseContracts     []string           `json:"baseContracts"`
	Chain             []InheritanceEntry `json:"chain"`
}

type InheritanceEntry struct {
	Order int    `json:"order"`
	Name  string `json:"name"`
	Kind  string `json:"kind"`
}

var extractInheritanceCmd = &cobra.Command{
	Use:   "inheritance <main-contract-name> [path]",
	Short: "Extract C3 linearization for a main (deployable) contract",
	Long: `Show the full C3 linearization (most-derived → most-base) for a main
contract. The argument MUST resolve to a contract marked as deployable —
interfaces, libraries, abstract contracts, and contracts that are never
deployed are rejected with the list of valid main contracts.

This restriction reflects how auditors actually use the data: linearization
matters for the contracts you can call from the outside, not for utility
mixins that compose into them.

Example:
  w3goaudit extract inheritance MyToken ./contracts/
  w3goaudit extract inheritance MyToken --db database.json`,
	Args: cobra.RangeArgs(1, 2),
	RunE: func(cmd *cobra.Command, args []string) error {
		outPath, _ := cmd.Flags().GetString("output")

		db, err := resolveExtractDB(cmd, args)
		if err != nil {
			return err
		}
		contract, err := resolveContractQuery(db, args[0])
		if err != nil {
			return err
		}

		// Validate the contract is a main (deployable) contract — surface a
		// helpful list of valid choices when it isn't.
		contractID := contract.SourceFile + "#" + contract.Name
		if _, isMain := db.MainContracts[contractID]; !isMain {
			mainNames := make([]string, 0, len(db.MainContracts))
			for id := range db.MainContracts {
				if c := db.Contracts[id]; c != nil {
					mainNames = append(mainNames, c.Name)
				}
			}
			sort.Strings(mainNames)
			hint := "no main contracts in this database"
			if len(mainNames) > 0 {
				preview := mainNames
				if len(preview) > 10 {
					preview = append(preview[:10], "…")
				}
				hint = "valid main contracts: " + strings.Join(preview, ", ")
			}
			return fmt.Errorf("contract %q is not a main (deployable) contract — %s",
				contract.Name, hint)
		}

		var chain []InheritanceEntry
		for i, baseName := range contract.LinearizedBases {
			kind := "unknown"
			if base := linearizedContractAt(db, contract, i); base != nil {
				kind = string(base.Kind)
			}
			chain = append(chain, InheritanceEntry{
				Order: i + 1,
				Name:  baseName,
				Kind:  kind,
			})
		}

		output := InheritanceOutput{
			SchemaVersion:     ExtractSchemaVersion,
			Contract:          contract.Name,
			LinearizedBases:   contract.LinearizedBases,
			InheritanceWeight: contract.InheritanceWeight,
			BaseContracts:     contract.BaseContracts,
			Chain:             chain,
		}

		return writeExtract(output,
			func() string { return renderInheritanceMarkdown(output) },
			outPath, resolveExtractFormat(cmd))
	},
}

func init() {
	extractInheritanceCmd.Flags().String("db", "", "Path to a pre-built database JSON (optional; or pass a source path)")
	extractInheritanceCmd.Flags().StringP("output", "o", "", "Output file path (default: stdout)")
	addExtractFormatFlag(extractInheritanceCmd)
}

// ── extract statevar ────────────────────────────────────────────────────────

type StatevarOutput struct {
	SchemaVersion string         `json:"schemaVersion"`
	Contract      string         `json:"contract"`
	TotalCount    int            `json:"totalCount"`
	Variables     []StateVarInfo `json:"variables"`
}

type StateVarInfo struct {
	Name        string `json:"name"`
	TypeName    string `json:"typeName"`
	Visibility  string `json:"visibility"`
	IsConstant  bool   `json:"isConstant,omitempty"`
	IsImmutable bool   `json:"isImmutable,omitempty"`
	DefinedIn   string `json:"definedIn"`
}

var extractStatevarCmd = &cobra.Command{
	Use:   "statevar <contract-name> [path]",
	Short: "List all state variables (including inherited)",
	Long: `List all state variables for a contract, including those inherited from base contracts.
Variables are listed in storage-layout order (most-base first).

Example:
  w3goaudit extract statevar MyToken ./contracts/
  w3goaudit extract statevar MyToken --db database.json`,
	Args: cobra.RangeArgs(1, 2),
	RunE: func(cmd *cobra.Command, args []string) error {
		outPath, _ := cmd.Flags().GetString("output")

		db, err := resolveExtractDB(cmd, args)
		if err != nil {
			return err
		}
		contract, err := resolveContractQuery(db, args[0])
		if err != nil {
			return err
		}

		var vars []StateVarInfo

		// Walk the exact inheritance chain base-first to get storage order.
		for _, base := range linearizedContractsBaseFirst(db, contract) {
			for _, sv := range base.StateVariables {
				vars = append(vars, StateVarInfo{
					Name:        sv.Name,
					TypeName:    sv.TypeName,
					Visibility:  sv.Visibility,
					IsConstant:  sv.IsConstant,
					IsImmutable: sv.IsImmutable,
					DefinedIn:   base.Name,
				})
			}
		}

		output := StatevarOutput{
			SchemaVersion: ExtractSchemaVersion,
			Contract:      contract.Name,
			TotalCount:    len(vars),
			Variables:     vars,
		}

		return writeExtract(output,
			func() string { return renderStatevarMarkdown(output) },
			outPath, resolveExtractFormat(cmd))
	},
}

func init() {
	extractStatevarCmd.Flags().String("db", "", "Path to a pre-built database JSON (optional; or pass a source path)")
	extractStatevarCmd.Flags().StringP("output", "o", "", "Output file path (default: stdout)")
	addExtractFormatFlag(extractStatevarCmd)
}

// ── extract selector ────────────────────────────────────────────────────────

type SelectorOutput struct {
	SchemaVersion string         `json:"schemaVersion"`
	Contract      string         `json:"contract"`
	Count         int            `json:"count"`
	Selectors     []SelectorInfo `json:"selectors"`
}

type SelectorInfo struct {
	Name       string `json:"name"`
	Selector   string `json:"selector"`
	Signature  string `json:"signature"`
	Visibility string `json:"visibility"`
	Mutability string `json:"mutability"`
}

var extractSelectorCmd = &cobra.Command{
	Use:   "selector <contract-name> [path]",
	Short: "List function selectors for a contract",
	Long: `List all function selectors (4-byte keccak256 hashes) for a contract.

Example:
  w3goaudit extract selector MyToken ./contracts/
  w3goaudit extract selector MyToken --db database.json`,
	Args: cobra.RangeArgs(1, 2),
	RunE: func(cmd *cobra.Command, args []string) error {
		outPath, _ := cmd.Flags().GetString("output")

		db, err := resolveExtractDB(cmd, args)
		if err != nil {
			return err
		}
		contract, err := resolveContractQuery(db, args[0])
		if err != nil {
			return err
		}

		var sels []SelectorInfo
		for _, fn := range contract.Functions {
			if fn.Selector == "" && fn.Signature == "" {
				continue // skip constructors, fallback etc.
			}
			sels = append(sels, SelectorInfo{
				Name:       fn.Name,
				Selector:   fn.Selector,
				Signature:  fn.Signature,
				Visibility: string(fn.Visibility),
				Mutability: string(fn.StateMutability),
			})
		}

		output := SelectorOutput{
			SchemaVersion: ExtractSchemaVersion,
			Contract:      contract.Name,
			Count:         len(sels),
			Selectors:     sels,
		}

		return writeExtract(output,
			func() string { return renderSelectorMarkdown(output) },
			outPath, resolveExtractFormat(cmd))
	},
}

func init() {
	extractSelectorCmd.Flags().String("db", "", "Path to a pre-built database JSON (optional; or pass a source path)")
	extractSelectorCmd.Flags().StringP("output", "o", "", "Output file path (default: stdout)")
	addExtractFormatFlag(extractSelectorCmd)
}

// ── extract diff ────────────────────────────────────────────────────────────

type DiffOutput struct {
	SchemaVersion string           `json:"schemaVersion"`
	Db1Path       string           `json:"db1Path"`
	Db2Path       string           `json:"db2Path"`
	Added         DiffContractList `json:"added"`
	Removed       DiffContractList `json:"removed"`
	Changed       []ContractDiff   `json:"changed,omitempty"`
}

type DiffContractList struct {
	Contracts []string `json:"contracts"`
	Functions []string `json:"functions,omitempty"`
}

type ContractDiff struct {
	Contract         string   `json:"contract"`
	AddedFuncs       []string `json:"addedFunctions,omitempty"`
	RemovedFuncs     []string `json:"removedFunctions,omitempty"`
	AddedStateVars   []string `json:"addedStateVars,omitempty"`
	RemovedStateVars []string `json:"removedStateVars,omitempty"`
}

var extractDiffCmd = &cobra.Command{
	Use:   "diff",
	Short: "Compare two databases",
	Long: `Compare two pre-built databases and show added, removed, and changed contracts/functions.

Example:
  w3goaudit extract diff --db1 old.json --db2 new.json
  w3goaudit extract diff --db1 old.json --db2 new.json -o diff.json`,
	RunE: func(cmd *cobra.Command, args []string) error {
		db1Path, _ := cmd.Flags().GetString("db1")
		db2Path, _ := cmd.Flags().GetString("db2")
		outPath, _ := cmd.Flags().GetString("output")

		if db1Path == "" || db2Path == "" {
			return fmt.Errorf("both --db1 and --db2 are required")
		}

		db1, err := types.LoadFromJSON(db1Path)
		if err != nil {
			return fmt.Errorf("error loading db1: %w", err)
		}
		db2, err := types.LoadFromJSON(db2Path)
		if err != nil {
			return fmt.Errorf("error loading db2: %w", err)
		}

		output := diffDatabases(db1Path, db2Path, db1, db2)

		return writeExtract(output,
			func() string { return renderDiffMarkdown(output) },
			outPath, resolveExtractFormat(cmd))
	},
}

func diffDatabases(db1Path, db2Path string, db1, db2 *types.Database) DiffOutput {
	contracts1 := normalizedContractIndex(db1)
	contracts2 := normalizedContractIndex(db2)
	addedContracts, removedContracts := diffStringSets(contractKeys(contracts1), contractKeys(contracts2))

	shared := make([]string, 0)
	for key := range contracts1 {
		if contracts2[key] != nil {
			shared = append(shared, key)
		}
	}
	sort.Strings(shared)
	changed := make([]ContractDiff, 0)
	for _, key := range shared {
		oldContract := contracts1[key]
		newContract := contracts2[key]
		addedFuncs, removedFuncs := diffStringSets(functionIdentitySet(oldContract), functionIdentitySet(newContract))
		addedVars, removedVars := diffStringSets(stateVariableSet(oldContract), stateVariableSet(newContract))
		if len(addedFuncs) == 0 && len(removedFuncs) == 0 && len(addedVars) == 0 && len(removedVars) == 0 {
			continue
		}
		changed = append(changed, ContractDiff{
			Contract:         key,
			AddedFuncs:       addedFuncs,
			RemovedFuncs:     removedFuncs,
			AddedStateVars:   addedVars,
			RemovedStateVars: removedVars,
		})
	}

	return DiffOutput{
		SchemaVersion: ExtractSchemaVersion,
		Db1Path:       db1Path,
		Db2Path:       db2Path,
		Added:         DiffContractList{Contracts: addedContracts},
		Removed:       DiffContractList{Contracts: removedContracts},
		Changed:       changed,
	}
}

func normalizedContractIndex(db *types.Database) map[string]*types.Contract {
	index := make(map[string]*types.Contract)
	if db == nil {
		return index
	}
	for _, contract := range db.Contracts {
		if contract == nil {
			continue
		}
		index[normalizedContractKey(db, contract)] = contract
	}
	return index
}

func normalizedContractKey(db *types.Database, contract *types.Contract) string {
	source := filepath.Clean(contract.SourceFile)
	if contract.SourceFile == "" {
		source = ""
	} else if db != nil && db.ProjectRoot != "" {
		if rel, err := filepath.Rel(db.ProjectRoot, source); err == nil && rel != ".." &&
			!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel) {
			source = filepath.Clean(rel)
		}
	}
	return filepath.ToSlash(source) + "#" + contract.Name
}

func contractKeys(contracts map[string]*types.Contract) map[string]bool {
	keys := make(map[string]bool, len(contracts))
	for key := range contracts {
		keys[key] = true
	}
	return keys
}

func functionIdentitySet(contract *types.Contract) map[string]bool {
	identities := make(map[string]bool)
	if contract == nil {
		return identities
	}
	for _, fn := range contract.Functions {
		if fn == nil {
			continue
		}
		identity := fn.Selector
		if identity == "" {
			identity = fn.Name
		}
		identities[identity] = true
	}
	return identities
}

func stateVariableSet(contract *types.Contract) map[string]bool {
	names := make(map[string]bool)
	if contract == nil {
		return names
	}
	for _, state := range contract.StateVariables {
		if state != nil {
			names[state.Name] = true
		}
	}
	return names
}

// diffStringSets returns values present only in right as added and only in
// left as removed. Both slices are sorted for stable JSON and Markdown.
func diffStringSets(left, right map[string]bool) (added, removed []string) {
	for value := range right {
		if !left[value] {
			added = append(added, value)
		}
	}
	for value := range left {
		if !right[value] {
			removed = append(removed, value)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

func init() {
	extractDiffCmd.Flags().String("db1", "", "Path to first (old) database JSON")
	extractDiffCmd.Flags().String("db2", "", "Path to second (new) database JSON")
	extractDiffCmd.Flags().StringP("output", "o", "", "Output file path (default: stdout)")
	addExtractFormatFlag(extractDiffCmd)
	extractDiffCmd.MarkFlagRequired("db1")
	extractDiffCmd.MarkFlagRequired("db2")
}

// ── extract source ──────────────────────────────────────────────────────────

// SourceOutput is the JSON result of extract source.
type SourceOutput struct {
	SchemaVersion string `json:"schemaVersion"`
	Contract      string `json:"contract"`
	Function      string `json:"function"`
	File          string `json:"file"`
	StartLine     int    `json:"startLine"`
	EndLine       int    `json:"endLine"`
	SourceCode    string `json:"sourceCode"`
}

var extractSourceCmd = &cobra.Command{
	Use:   "source <function-name> [path]",
	Short: "Extract raw Solidity source code for a function",
	Long: `Extract the raw Solidity source lines for a named function.
Searches all contracts; use --contract to disambiguate when multiple match.

Examples:
  w3goaudit extract source withdraw ./contracts/
  w3goaudit extract source withdraw --db database.json
  w3goaudit extract source withdraw --db database.json --contract DeFiVault -o src.md`,
	Args: cobra.RangeArgs(1, 2),
	RunE: func(cmd *cobra.Command, args []string) error {
		outPath, _ := cmd.Flags().GetString("output")
		contractFilter, _ := cmd.Flags().GetString("contract")

		db, err := resolveExtractDB(cmd, args)
		if err != nil {
			return err
		}
		funcName := args[0]

		fn, contract, err := resolveFunctionQuery(db, funcName, contractFilter)
		if err != nil {
			return err
		}

		output := SourceOutput{
			SchemaVersion: ExtractSchemaVersion,
			Contract:      contract.Name,
			Function:      fn.Name,
			File:          contract.SourceFile,
			StartLine:     fn.StartLine,
			EndLine:       fn.EndLine,
			SourceCode:    db.GetFunctionSource(fn),
		}
		return writeExtract(output,
			func() string { return renderSourceMarkdown(output, db) },
			outPath, resolveExtractFormat(cmd))
	},
}

func init() {
	extractSourceCmd.Flags().String("db", "", "Path to a pre-built database JSON (optional; or pass a source path)")
	extractSourceCmd.Flags().StringP("output", "o", "", "Output file path (default: stdout)")
	extractSourceCmd.Flags().String("contract", "", "Restrict search to a specific contract name")
	addExtractFormatFlag(extractSourceCmd)
}

// ── extract context ─────────────────────────────────────────────────────────

// ContextOutput is the JSON result of extract context.
type ContextOutput struct {
	SchemaVersion string          `json:"schemaVersion"`
	Function      ContextFunction `json:"function"`
	Contract      ContextContract `json:"contract"`
	Callees       []CallEdgeInfo  `json:"callees,omitempty"`
	Callers       []CallEdgeInfo  `json:"callers,omitempty"`
	StateVars     []StateVarInfo  `json:"stateVars,omitempty"`
}

// ContextFunction mirrors function metadata + source.
type ContextFunction struct {
	Name       string   `json:"name"`
	Signature  string   `json:"signature"`
	Selector   string   `json:"selector"`
	Visibility string   `json:"visibility"`
	Mutability string   `json:"mutability"`
	Modifiers  []string `json:"modifiers,omitempty"`
	StartLine  int      `json:"startLine"`
	EndLine    int      `json:"endLine"`
	SourceCode string   `json:"sourceCode"`
}

// ContextContract contains contract metadata.
type ContextContract struct {
	Name            string   `json:"name"`
	Kind            string   `json:"kind"`
	SourceFile      string   `json:"sourceFile"`
	LinearizedBases []string `json:"linearizedBases"`
}

var extractContextCmd = &cobra.Command{
	Use:   "context <function-name> [path]",
	Short: "Extract combined context package for a function",
	Long: `Extract a comprehensive context package for a function: source + call edges + state vars + inheritance.
Suitable as input for analysis or report writing.

Examples:
  w3goaudit extract context withdraw ./contracts/
  w3goaudit extract context withdraw --db database.json
  w3goaudit extract context withdraw --db database.json --contract DeFiVault -o ctx.md`,
	Args: cobra.RangeArgs(1, 2),
	RunE: func(cmd *cobra.Command, args []string) error {
		outPath, _ := cmd.Flags().GetString("output")
		contractFilter, _ := cmd.Flags().GetString("contract")

		db, err := resolveExtractDB(cmd, args)
		if err != nil {
			return err
		}
		funcName := args[0]

		fn, contract, err := resolveFunctionQuery(db, funcName, contractFilter)
		if err != nil {
			return err
		}

		funcID := exactFunctionID(contract, fn)

		var callees, callers []CallEdgeInfo
		if db.CallGraph != nil {
			for _, edge := range db.CallGraph.GetCallees(funcID) {
				callees = append(callees, edgeToInfo(edge))
			}
			for _, edge := range db.CallGraph.GetCallers(funcID) {
				callers = append(callers, edgeToInfo(edge))
			}
		}

		// State vars — exact inheritance order, base-first (storage order).
		var stateVars []StateVarInfo
		for _, base := range linearizedContractsBaseFirst(db, contract) {
			for _, sv := range base.StateVariables {
				stateVars = append(stateVars, StateVarInfo{
					Name: sv.Name, TypeName: sv.TypeName, Visibility: sv.Visibility,
					IsConstant: sv.IsConstant, IsImmutable: sv.IsImmutable,
					DefinedIn: base.Name,
				})
			}
		}

		output := ContextOutput{
			SchemaVersion: ExtractSchemaVersion,
			Function: ContextFunction{
				Name: fn.Name, Signature: fn.Signature, Selector: fn.Selector,
				Visibility: string(fn.Visibility), Mutability: string(fn.StateMutability),
				Modifiers: fn.Modifiers,
				StartLine: fn.StartLine, EndLine: fn.EndLine,
				SourceCode: db.GetFunctionSource(fn),
			},
			Contract: ContextContract{
				Name: contract.Name, Kind: string(contract.Kind),
				SourceFile:      contract.SourceFile,
				LinearizedBases: contract.LinearizedBases,
			},
			Callees:   callees,
			Callers:   callers,
			StateVars: stateVars,
		}
		return writeExtract(output,
			func() string { return renderContextMarkdown(output, db) },
			outPath, resolveExtractFormat(cmd))
	},
}

func init() {
	extractContextCmd.Flags().String("db", "", "Path to a pre-built database JSON (optional; or pass a source path)")
	extractContextCmd.Flags().StringP("output", "o", "", "Output file path (default: stdout)")
	extractContextCmd.Flags().String("contract", "", "Restrict search to a specific contract name")
	addExtractFormatFlag(extractContextCmd)
}

// ── extract workflow ─────────────────────────────────────────────────────────

// WorkflowFunction represents one function in the workflow bundle.
type WorkflowFunction struct {
	Contract   string `json:"contract"`
	Function   string `json:"function"`
	File       string `json:"file"`
	Visibility string `json:"visibility"`
	StartLine  int    `json:"startLine"`
	EndLine    int    `json:"endLine"`
	SourceCode string `json:"sourceCode"`
	CallDepth  int    `json:"callDepth"` // 0 = entry, 1 = direct callee, …
}

// WorkflowOutput is the JSON result of extract workflow.
type WorkflowOutput struct {
	SchemaVersion string             `json:"schemaVersion"`
	EntryFunction string             `json:"entryFunction"`
	EntryContract string             `json:"entryContract"`
	TotalFuncs    int                `json:"totalFunctions"`
	Functions     []WorkflowFunction `json:"functions"`
	// CombinedSource is a ready-to-paste concatenation for copy-pasting into a report.
	CombinedSource string `json:"combinedSource"`
}

var extractWorkflowCmd = &cobra.Command{
	Use:   "workflow <entry-function-name> [path]",
	Short: "Extract full transitive source for an entry function (report-ready)",
	Long: `Extract the complete source code workflow for an entry function:
  - The entry function itself
  - All internal/inherited functions it calls (transitively)
  - Modifiers used along the call path

This gives auditors a self-contained, scrollable code bundle for writing finding reports
without needing to manually track down every helper function.

Options:
  --contract  Restrict entry function search to a named contract
  --depth     Maximum call depth to recurse (default: 10)

Examples:
  w3goaudit extract workflow withdraw ./contracts/
  w3goaudit extract workflow withdraw --db database.json
  w3goaudit extract workflow withdraw --db database.json --contract DeFiVault -o workflow.md
  w3goaudit extract workflow transfer --db database.json --depth 5`,
	Args: cobra.RangeArgs(1, 2),
	RunE: func(cmd *cobra.Command, args []string) error {
		outPath, _ := cmd.Flags().GetString("output")
		contractFilter, _ := cmd.Flags().GetString("contract")
		maxDepth, _ := cmd.Flags().GetInt("depth")

		db, err := resolveExtractDB(cmd, args)
		if err != nil {
			return err
		}
		entryFuncName := args[0]

		fn, contract, err := resolveFunctionQuery(db, entryFuncName, contractFilter)
		if err != nil {
			return err
		}

		// BFS over call graph, collecting internal/library/super callees
		type queueItem struct {
			funcID string
			depth  int
		}

		visited := make(map[string]bool)
		var collected []WorkflowFunction
		var combined strings.Builder

		entryFuncID := exactFunctionID(contract, fn)
		queue := []queueItem{{entryFuncID, 0}}

		for len(queue) > 0 {
			item := queue[0]
			queue = queue[1:]

			if visited[item.funcID] || item.depth > maxDepth {
				continue
			}
			visited[item.funcID] = true

			// Resolve the node from its ID — it may be a function OR a modifier
			// (modifier edges are enqueued below; resolving only functions
			// previously dropped them, contradicting the documented behavior).
			filePath, cName, fSelector := parseWorkflowFuncID(item.funcID)
			c := db.GetContractByID(types.MakeContractID(filePath, cName))
			if c == nil {
				continue
			}

			var wf WorkflowFunction
			var src string
			if resolvedFn := findFunctionBySelector(c, fSelector); resolvedFn != nil {
				src = db.GetFunctionSource(resolvedFn)
				wf = WorkflowFunction{
					Contract:   c.Name,
					Function:   resolvedFn.Name,
					File:       c.SourceFile,
					Visibility: string(resolvedFn.Visibility),
					StartLine:  resolvedFn.StartLine,
					EndLine:    resolvedFn.EndLine,
					SourceCode: src,
					CallDepth:  item.depth,
				}
			} else if mod := findModifierByName(c, fSelector); mod != nil {
				src = db.GetModifierSource(c, mod)
				wf = WorkflowFunction{
					Contract:   c.Name,
					Function:   mod.Name,
					File:       c.SourceFile,
					Visibility: "modifier",
					StartLine:  mod.StartLine,
					EndLine:    mod.EndLine,
					SourceCode: src,
					CallDepth:  item.depth,
				}
			} else {
				continue
			}
			collected = append(collected, wf)

			// Append to combined source with a section header
			combined.WriteString(fmt.Sprintf("\n// ─── %s.%s (depth %d, %s:%d-%d) ───\n",
				c.Name, wf.Function, item.depth, shortPath(c.SourceFile), wf.StartLine, wf.EndLine))
			combined.WriteString(src)
			combined.WriteString("\n")

			// Enqueue callees using the actual edge.To IDs from the call graph
			if db.CallGraph != nil {
				for _, edge := range db.CallGraph.GetCallees(item.funcID) {
					callType := string(edge.Type)
					isInternal := callType == "internal" || callType == "inherited" ||
						callType == "library" || callType == "super" || callType == "modifier"
					if !isInternal {
						continue // always skip external — they're in other contracts
					}
					if !visited[edge.To] && item.depth+1 <= maxDepth {
						queue = append(queue, queueItem{edge.To, item.depth + 1})
					}
				}
			}
		}

		output := WorkflowOutput{
			SchemaVersion:  ExtractSchemaVersion,
			EntryFunction:  fn.Name,
			EntryContract:  contract.Name,
			TotalFuncs:     len(collected),
			Functions:      collected,
			CombinedSource: combined.String(),
		}
		return writeExtract(output,
			func() string { return renderWorkflowMarkdown(output, db) },
			outPath, resolveExtractFormat(cmd))
	},
}

func init() {
	extractWorkflowCmd.Flags().String("db", "", "Path to a pre-built database JSON (optional; or pass a source path)")
	extractWorkflowCmd.Flags().StringP("output", "o", "", "Output file path (default: stdout)")
	extractWorkflowCmd.Flags().String("contract", "", "Restrict entry function search to a named contract")
	extractWorkflowCmd.Flags().Int("depth", 10, "Maximum call depth to recurse")
	addExtractFormatFlag(extractWorkflowCmd)
}

// ── shared helpers ────────────────────────────────────────────────────────────

// findFunction locates a function by name, optionally filtered by contract name.
// Returns (nil, nil) if not found.
func findFunction(db *types.Database, funcName, contractFilter string) (*types.Function, *types.Contract) {
	fn, contract, _ := resolveFunctionQuery(db, funcName, contractFilter)
	return fn, contract
}

// findFunctionBySelector finds a function in a contract by name, 4-byte selector, or full signature.
func findFunctionBySelector(c *types.Contract, nameOrSelector string) *types.Function {
	for _, f := range c.Functions {
		if f.Name == nameOrSelector || f.Selector == nameOrSelector || f.Signature == nameOrSelector {
			return f
		}
	}
	return nil
}

// findModifierByName finds a modifier in a contract by name. Used so the
// workflow call-graph walk can resolve modifier edges (modifiers live in
// c.Modifiers, not c.Functions).
func findModifierByName(c *types.Contract, name string) *types.Modifier {
	for _, m := range c.Modifiers {
		if m.Name == name {
			return m
		}
	}
	return nil
}

// edgeToInfo converts a CallEdge to a CallEdgeInfo.
func edgeToInfo(edge *types.CallEdge) CallEdgeInfo {
	return CallEdgeInfo{
		From: edge.From, To: edge.To,
		Type: string(edge.Type), Line: edge.Line, Resolved: edge.Resolved,
	}
}

// parseWorkflowFuncID cracks "absPath#ContractName.selector" into its parts.
func parseWorkflowFuncID(id string) (filePath, contractName, selector string) {
	hashIdx := strings.LastIndex(id, "#")
	if hashIdx < 0 {
		return "", id, ""
	}
	filePath = id[:hashIdx]
	rest := id[hashIdx+1:]
	dotIdx := strings.Index(rest, ".")
	if dotIdx < 0 {
		return filePath, rest, ""
	}
	return filePath, rest[:dotIdx], rest[dotIdx+1:]
}

// shortPath returns just the filename for display.
func shortPath(p string) string {
	idx := strings.LastIndexAny(p, "/\\")
	if idx >= 0 {
		return p[idx+1:]
	}
	return p
}
