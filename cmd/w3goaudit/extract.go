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

Primary commands:
  overview  Contracts, functions, state and coverage
  source    Raw Solidity source for one function
  evidence  Numbered flows, conditions, citations and source/sink facts
  diff      Compare two databases

The command set is intentionally small. Use --format=json for machine output
or --format=md for a human-readable projection.`,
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

	extractCmd.AddCommand(extractOverviewCmd)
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

		db1, err := types.LoadFromJSONWithOptions(db1Path, types.LoadOptions{})
		if err != nil {
			return fmt.Errorf("error loading db1: %w", err)
		}
		db2, err := types.LoadFromJSONWithOptions(db2Path, types.LoadOptions{})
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
