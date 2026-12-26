package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/th13vn/w3goaudit/pkg/home"
)

// TestRunScanWritesBundle verifies a scan produces the full result folder:
// consolidated human reports, machine data, and one file per main contract.
func TestRunScanWritesBundle(t *testing.T) {
	resetScanGlobals := func() {
		templatePath = ""
		outputPath = ""
		dbPath = ""
		verbose = false
		htmlOutput = false
		stdoutOnly = false
		noColor = false
		ignoreInvalidTemplates = false
		severityList = ""
		minSeverity = ""
		includeTemplates = ""
		excludeTemplates = ""
		listTemplates = false
		strictImports = false
	}
	resetScanGlobals()
	t.Cleanup(resetScanGlobals)

	// Isolate HOME and pin an explicit template dir so the scan never touches
	// the real ~/.w3goaudit or hits the network (EnsureInit is skipped when
	// --template is set).
	t.Setenv("HOME", t.TempDir())

	cmd := &cobra.Command{}

	noColor = true
	templatePath = "../../templates/official"
	outDir := filepath.Join(t.TempDir(), "missing", "nested", "report")
	outputPath = outDir

	if err := runScan(cmd, []string{"../../test-data/core/build-database/01-basic-contracts.sol"}); err != nil {
		t.Fatalf("runScan failed: %v", err)
	}

	// Top-level artifacts.
	for _, name := range []string{"README.md", "audit.md", "results.sarif", "run.log"} {
		if _, err := os.Stat(filepath.Join(outDir, name)); err != nil {
			t.Errorf("expected %s to be created: %v", name, err)
		}
	}

	// data/ (machine-readable mirror + manifest index).
	for _, name := range []string{"database.json", "findings.json", "overview.json", "diagnostics.json", "manifest.json"} {
		if _, err := os.Stat(filepath.Join(outDir, "data", name)); err != nil {
			t.Errorf("expected data/%s to be created: %v", name, err)
		}
	}

	// The legacy corpus/ folder must NOT exist under the new layout.
	if _, err := os.Stat(filepath.Join(outDir, "corpus")); err == nil {
		t.Error("unexpected legacy corpus/ folder in new-layout bundle")
	}

	for _, legacy := range []string{"summary.md", "overview.md", "findings.md", "overview.html", "findings.html"} {
		if _, err := os.Stat(filepath.Join(outDir, legacy)); !os.IsNotExist(err) {
			t.Errorf("legacy root artifact survived: %s (%v)", legacy, err)
		}
	}

	// At least one per-contract Markdown report, with no fragmented detail files.
	foundContract := false
	err := filepath.WalkDir(filepath.Join(outDir, "contracts"), func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(p, ".md") {
			foundContract = true
		}
		if d.Name() == "state-changes.md" || d.Name() == "workflows" || d.Name() == "README.md" {
			t.Errorf("fragmented contract artifact survived: %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking contracts dir: %v", err)
	}
	if !foundContract {
		t.Error("expected one Markdown report under contracts/")
	}

	manifestBytes, err := os.ReadFile(filepath.Join(outDir, "data", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Contracts []struct {
			Report string `json:"report"`
		} `json:"contracts"`
	}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatal(err)
	}
	for _, contract := range manifest.Contracts {
		if _, err := os.Stat(filepath.Join(outDir, filepath.FromSlash(contract.Report))); err != nil {
			t.Errorf("manifest contract report %s is missing: %v", contract.Report, err)
		}
	}
}

func TestPrintResultLocationUsesConsolidatedLayout(t *testing.T) {
	var out bytes.Buffer
	printResultLocationTo(&out, "result", true, true)
	got := out.String()
	for _, want := range []string{"README.md", "audit.md", "audit.html", "data/ (interactions.json", "contracts/<source-path>__<Contract>.md"} {
		if !strings.Contains(got, want) {
			t.Errorf("completion output missing %q:\n%s", want, got)
		}
	}
	for _, legacy := range []string{"summary.md", "overview.md", "findings.md", "overview.html", "findings.html", "workflows/"} {
		if strings.Contains(got, legacy) {
			t.Errorf("completion output still advertises %q:\n%s", legacy, got)
		}
	}
}

func TestRootHelpDescribesConsolidatedAgentReadyLayout(t *testing.T) {
	for _, want := range []string{"README.md", "audit.md", "data/interactions.json", "one Markdown deep dive per main contract"} {
		if !strings.Contains(rootCmd.Long, want) {
			t.Errorf("root help missing %q:\n%s", want, rootCmd.Long)
		}
	}
	for _, legacy := range []string{"README, summary, overview, findings", "per-entry workflow files", "state-change report"} {
		if strings.Contains(rootCmd.Long, legacy) {
			t.Errorf("root help still advertises legacy layout %q:\n%s", legacy, rootCmd.Long)
		}
	}
}

func TestStrictImportsRejectsSourceAndCacheWithStderrParity(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "Missing.sol")
	content := "pragma solidity ^0.8.0; import './Absent.sol'; contract Missing {}"
	if err := os.WriteFile(source, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	db, err := buildDatabaseWithOptions(databaseLoadOptions{
		InputPath: source,
		Stdout:    io.Discard,
		Stderr:    io.Discard,
	})
	if err != nil {
		t.Fatalf("build strict fixture: %v", err)
	}
	data, err := json.Marshal(db)
	if err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(dir, "database.json")
	if err := os.WriteFile(cache, data, 0o644); err != nil {
		t.Fatal(err)
	}

	stderrByMode := make(map[string]string)
	for _, mode := range []string{"source", "cache"} {
		t.Run(mode, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			opts := scanOptions{
				InputPath:     source,
				StrictImports: true,
				StdoutOnly:    true,
				Stdout:        &stdout,
				Stderr:        &stderr,
			}
			if mode == "cache" {
				opts.InputPath = ""
				opts.DBPath = cache
			}
			err := executeScan(opts)
			if err == nil || !strings.Contains(err.Error(), "strict imports: unresolved import") {
				t.Fatalf("executeScan error = %v", err)
			}
			if !strings.Contains(stderr.String(), `"./Absent.sol"`) {
				t.Fatalf("stderr = %q, want unresolved import warning", stderr.String())
			}
			if strings.Contains(stdout.String(), "Warning:") || strings.Contains(stdout.String(), "Absent.sol") {
				t.Fatalf("stdout was polluted by warning: %q", stdout.String())
			}
			stderrByMode[mode] = stderr.String()
		})
	}
	if stderrByMode["source"] != stderrByMode["cache"] {
		t.Fatalf("source/cache stderr differs:\nsource: %q\n cache: %q", stderrByMode["source"], stderrByMode["cache"])
	}
}

type capturedScan struct {
	opts scanOptions
	out  *bytes.Buffer
	mark string
	err  error
}

func TestConcurrentScanOptionsDoNotCrossTalk(t *testing.T) {
	left := isolatedStdoutScan(t, "left")
	right := isolatedStdoutScan(t, "right")
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		left.err = executeScan(left.opts)
	}()
	go func() {
		defer wg.Done()
		right.err = executeScan(right.opts)
	}()
	wg.Wait()
	assertNoCrossTalk(t, left, right)
}

func isolatedStdoutScan(t *testing.T, label string) capturedScan {
	t.Helper()
	buf := new(bytes.Buffer)
	path := filepath.Join(t.TempDir(), label+".sol")
	contract := strings.ToUpper(label[:1]) + label[1:]
	if err := os.WriteFile(path, []byte("pragma solidity ^0.8.0; contract "+contract+" { function run() external {} }"), 0o644); err != nil {
		t.Fatal(err)
	}
	return capturedScan{
		out:  buf,
		mark: path,
		opts: scanOptions{
			InputPath:    path,
			TemplatePath: "../../templates/official/medium/tx-origin-auth.yaml",
			StdoutOnly:   true,
			Verbose:      true,
			NoColor:      true,
			Stdout:       buf,
			Stderr:       io.Discard,
			Now:          func() time.Time { return time.Unix(int64(len(label)), 0) },
		},
	}
}

func assertNoCrossTalk(t *testing.T, left, right capturedScan) {
	t.Helper()
	if left.err != nil || right.err != nil {
		t.Fatalf("left=%v right=%v", left.err, right.err)
	}
	if left.out.String() == "" || right.out.String() == "" {
		t.Fatal("missing scan output")
	}
	if !strings.Contains(left.out.String(), left.mark) || strings.Contains(left.out.String(), right.mark) {
		t.Fatalf("left=%q", left.out.String())
	}
	if !strings.Contains(right.out.String(), right.mark) || strings.Contains(right.out.String(), left.mark) {
		t.Fatalf("right=%q", right.out.String())
	}
}

// TestResolveOutputDir covers the default-naming and source-collision guard.
func TestResolveOutputDir(t *testing.T) {
	// Explicit -o always wins.
	if got := resolveOutputDir("whatever", "", "out/here"); got != "out/here" {
		t.Errorf("explicit output: got %q, want out/here", got)
	}

	// A .sol file uses its stem.
	if got := resolveOutputDir("contracts/Token.sol", "", ""); got != "Token" {
		t.Errorf("file stem: got %q, want Token", got)
	}

	// A database path uses its stem.
	if got := resolveOutputDir("", "audit/data/database.json", ""); got != "database" {
		t.Errorf("db stem: got %q, want database", got)
	}
}

func TestStrictImportsConfigRespectsExplicitCLIFlag(t *testing.T) {
	cfg := &home.Config{}
	cfg.Scan.StrictImports = true

	defaultCmd := &cobra.Command{}
	defaultCmd.Flags().Bool("strict-imports", false, "")
	defaultOpts := scanOptions{}
	applyConfigDefaults(defaultCmd, cfg, &defaultOpts)
	if !defaultOpts.StrictImports {
		t.Fatal("config strict_imports was not applied when the CLI flag was absent")
	}

	explicitCmd := &cobra.Command{}
	explicitCmd.Flags().Bool("strict-imports", false, "")
	if err := explicitCmd.Flags().Set("strict-imports", "false"); err != nil {
		t.Fatal(err)
	}
	explicitOpts := scanOptions{}
	applyConfigDefaults(explicitCmd, cfg, &explicitOpts)
	if explicitOpts.StrictImports {
		t.Fatal("explicit --strict-imports=false did not override config")
	}

	if rootCmd.Flags().Lookup("strict-imports") == nil || buildCmd.Flags().Lookup("strict-imports") == nil {
		t.Fatal("root and build commands must both expose --strict-imports")
	}
}

func TestBuildVerboseFlagAcceptsNoValue(t *testing.T) {
	flag := buildCmd.Flags().Lookup("verbose")
	if flag == nil {
		t.Fatal("build --verbose flag is missing")
	}
	if flag.NoOptDefVal != "true" {
		t.Fatalf("build --verbose NoOptDefVal = %q, want true", flag.NoOptDefVal)
	}
}

// unparsableSource contains a construct the parser cannot represent. It exists so
// coverage-loss tests do not depend on any specific parser gap being open: what
// matters is that parse.* diagnostics are surfaced loudly, not which syntax
// produced them.
const unparsableSource = "pragma solidity ^0.8.0;\ncontract Broken {\n" +
	"    function ok() public pure returns (uint256) { return 1; }\n" +
	"    function bad() public pure { this is not solidity ]]] }\n" +
	"    uint256 public afterBad;\n}\n"

// TestStrictParseRejectsSourceAndCacheWithStderrParity mirrors the strict-imports
// contract for parse coverage loss: --strict-parse must fail before template
// execution or report writing, identically for a source build and a --db scan,
// and the warning must go to stderr while stdout stays machine-clean.
func TestStrictParseRejectsSourceAndCacheWithStderrParity(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "Broken.sol")
	if err := os.WriteFile(source, []byte(unparsableSource), 0o644); err != nil {
		t.Fatal(err)
	}

	db, err := buildDatabaseWithOptions(databaseLoadOptions{
		InputPath: source,
		Stdout:    io.Discard,
		Stderr:    io.Discard,
	})
	if err != nil {
		t.Fatalf("build strict-parse fixture: %v", err)
	}
	if !hasParseLoss(db) {
		t.Fatal("fixture produced no parse diagnostics; pick a different construct")
	}
	data, err := json.Marshal(db)
	if err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(dir, "database.json")
	if err := os.WriteFile(cache, data, 0o644); err != nil {
		t.Fatal(err)
	}

	stderrByMode := make(map[string]string)
	for _, mode := range []string{"source", "cache"} {
		t.Run(mode, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			opts := scanOptions{
				InputPath:   source,
				StrictParse: true,
				StdoutOnly:  true,
				Stdout:      &stdout,
				Stderr:      &stderr,
			}
			if mode == "cache" {
				opts.InputPath = ""
				opts.DBPath = cache
			}
			err := executeScan(opts)
			if err == nil || !strings.Contains(err.Error(), "strict parse:") {
				t.Fatalf("executeScan error = %v, want a strict parse failure", err)
			}
			if !strings.Contains(stderr.String(), "Broken.sol") {
				t.Fatalf("stderr = %q, want the affected file named", stderr.String())
			}
			// stdout legitimately echoes the input path in the progress line;
			// what must not leak there is the warning itself.
			if strings.Contains(stdout.String(), "could not be parsed") {
				t.Fatalf("stdout was polluted by the warning: %q", stdout.String())
			}
			stderrByMode[mode] = stderr.String()
		})
	}
	if stderrByMode["source"] != stderrByMode["cache"] {
		t.Fatalf("source/cache stderr differs:\nsource: %q\n cache: %q", stderrByMode["source"], stderrByMode["cache"])
	}
}

// TestParseLossIsLoudByDefault is the core of F-1b: a default (tolerant) scan
// must still say out loud that source was dropped. Before this, the only signal
// was analysisComplete:false buried in data/manifest.json, so a confident-looking
// finding count could hide an entirely unanalyzed file.
func TestParseLossIsLoudByDefault(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "Broken.sol")
	if err := os.WriteFile(source, []byte(unparsableSource), 0o644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	opts := scanOptions{
		InputPath:    source,
		TemplatePath: "../../templates/official",
		StdoutOnly:   true,
		NoColor:      true,
		Stdout:       &stdout,
		Stderr:       &stderr,
	}
	if err := executeScan(opts); err != nil {
		t.Fatalf("default scan must stay tolerant, got: %v", err)
	}

	out := stdout.String()
	if !strings.Contains(out, "Incomplete parse") {
		t.Errorf("stdout missing the parse-loss warning:\n%s", out)
	}
	if !strings.Contains(out, "Broken.sol") {
		t.Errorf("stdout does not name the affected file:\n%s", out)
	}
	if !strings.Contains(out, "--strict-parse") {
		t.Errorf("stdout does not point at --strict-parse:\n%s", out)
	}
}

// TestNoParseLossWarningWhenClean pins that a healthy scan stays quiet, so the
// warning keeps its signal value.
func TestNoParseLossWarningWhenClean(t *testing.T) {
	var stdout, stderr bytes.Buffer
	opts := scanOptions{
		InputPath:    "../../test-data/core/build-database/01-basic-contracts.sol",
		TemplatePath: "../../templates/official",
		StdoutOnly:   true,
		NoColor:      true,
		Stdout:       &stdout,
		Stderr:       &stderr,
	}
	if err := executeScan(opts); err != nil {
		t.Fatalf("executeScan: %v", err)
	}
	if strings.Contains(stdout.String(), "Incomplete parse") {
		t.Errorf("clean scan emitted a parse-loss warning:\n%s", stdout.String())
	}
}

func TestExecuteScanRejectsRemovedAIKey(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "C.sol")
	if err := os.WriteFile(source, []byte("pragma solidity ^0.8.0; contract C { function run() external {} }"), 0o644); err != nil {
		t.Fatal(err)
	}
	template := filepath.Join(dir, "ai.yaml")
	templateYAML := `meta:
  id: ai-preflight
  severity: medium
  confidence: medium
ai:
  enabled: true
  invariant: Unsafe behavior must be reachable.
  trigger_conditions:
    - The behavior can cause a security impact.
query:
  select: function
  from: function
  where:
    - name: run
`
	if err := os.WriteFile(template, []byte(templateYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	err := executeScan(scanOptions{
		InputPath: source, TemplatePath: template, StdoutOnly: true,
		Stdout: io.Discard, Stderr: io.Discard,
	})
	if err == nil || !strings.Contains(err.Error(), "field ai not found") {
		t.Fatalf("executeScan error = %v", err)
	}
}

// TestStrictParseConfigRespectsExplicitCLIFlag mirrors the strict-imports config
// precedence rule: config supplies the default, an explicit flag always wins.
func TestStrictParseConfigRespectsExplicitCLIFlag(t *testing.T) {
	cfg := &home.Config{}
	cfg.Scan.StrictParse = true

	defaultCmd := &cobra.Command{}
	defaultCmd.Flags().Bool("strict-parse", false, "")
	defaultOpts := scanOptions{}
	applyConfigDefaults(defaultCmd, cfg, &defaultOpts)
	if !defaultOpts.StrictParse {
		t.Fatal("config strict_parse was not applied when the CLI flag was absent")
	}

	explicitCmd := &cobra.Command{}
	explicitCmd.Flags().Bool("strict-parse", false, "")
	if err := explicitCmd.Flags().Set("strict-parse", "false"); err != nil {
		t.Fatal(err)
	}
	explicitOpts := scanOptions{}
	applyConfigDefaults(explicitCmd, cfg, &explicitOpts)
	if explicitOpts.StrictParse {
		t.Fatal("explicit --strict-parse=false did not override config")
	}

	if rootCmd.Flags().Lookup("strict-parse") == nil || buildCmd.Flags().Lookup("strict-parse") == nil {
		t.Fatal("root and build commands must both expose --strict-parse")
	}
}
