package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestReviewOutputPreservesSourceContextAndFindings(t *testing.T) {
	root := filepath.Join(t.TempDir(), "project")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"Main.sol": `// Unicode before source spans: kiểm thử.
pragma solidity ^0.8.20;
import "./Base.sol";
contract Main is Base {
    function run(uint256 amount) external allowed { emit Done(_prepare(amount)); }
    event Done(uint256);
}
`,
		"Base.sol": `pragma solidity ^0.8.20;
import "./Math.sol";
contract Base {
    modifier allowed() { require(_allowed()); _; }
    function _allowed() internal view returns (bool) { return msg.sender != address(0); }
    function _prepare(uint256 amount) internal pure returns (uint256) { return Math.prepare(amount); }
}
`,
		"Math.sol": `pragma solidity ^0.8.20;
library Math {
    function prepare(uint256 amount) internal pure returns (uint256) { return amount / 2 * 2; }
}
`,
		"Incomplete.sol": `pragma solidity ^0.8.20; import "./Missing.sol"; interface Incomplete {}`,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	parent := t.TempDir()
	templatePath := filepath.Join(parent, "source-marker.yaml")
	if err := os.WriteFile(templatePath, []byte(`meta:
  id: TEST-SOURCE-MARKER
  title: Test source marker
  severity: INFO
  confidence: HIGH
query:
  from: source
  where:
    - regex: 'Unicode before source spans'
`), 0600); err != nil {
		t.Fatal(err)
	}
	full, review := filepath.Join(parent, "full"), filepath.Join(parent, "review")
	opts := scanOptions{InputPath: root, TemplatePath: templatePath, OutputPath: full, Stdout: io.Discard, Stderr: io.Discard, Now: func() time.Time { return time.Unix(1, 0) }}
	if err := executeScan(opts); err != nil {
		t.Fatal(err)
	}
	opts.Review = true
	opts.OutputPath = review
	if err := executeScan(opts); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"findings.json", "diagnostics.json"} {
		if !bytes.Equal(reviewTestRead(t, review, "data", name), reviewTestRead(t, full, "data", name)) {
			t.Fatalf("%s differs between profiles", name)
		}
	}
	var findingDoc struct{ Findings []json.RawMessage }
	if err := json.Unmarshal(reviewTestRead(t, review, "data", "findings.json"), &findingDoc); err != nil || len(findingDoc.Findings) == 0 {
		t.Fatalf("fixture must exercise nonempty findings: %v", err)
	}
	var m reviewTestManifest
	if err := json.Unmarshal(reviewTestRead(t, review, "data", "manifest.json"), &m); err != nil {
		t.Fatal(err)
	}
	if m.Profile != "review" || m.AnalysisComplete || len(m.Sources) != len(files) {
		t.Fatalf("bad review manifest: %+v", m)
	}
	assertReviewSourceNavigation(t, review, files, m)
	for _, name := range []string{"database.json", "workflows.json", "nav.json", "xref.json"} {
		if _, err := os.Stat(filepath.Join(review, "data", name)); !os.IsNotExist(err) {
			t.Fatalf("unexpected artifact %s: %v", name, err)
		}
	}
	// Cache review must use the recorded snapshot, not modified live files.
	if err := os.WriteFile(filepath.Join(root, "Base.sol"), []byte("contract Changed {}"), 0600); err != nil {
		t.Fatal(err)
	}
	opts.InputPath, opts.DBPath, opts.OutputPath = "", filepath.Join(full, "data", "database.json"), filepath.Join(parent, "cache-review")
	if err := executeScan(opts); err != nil {
		t.Fatal(err)
	}
	for _, src := range m.Sources {
		if !bytes.Equal(reviewTestRead(t, opts.OutputPath, src.Snapshot), reviewTestRead(t, review, src.Snapshot)) {
			t.Fatalf("source/cache snapshot mismatch: %s", src.File)
		}
	}
	if !bytes.Equal(reviewTestRead(t, opts.OutputPath, "data", "manifest.json"), reviewTestRead(t, review, "data", "manifest.json")) {
		t.Fatal("source/cache review manifests differ")
	}
	for _, name := range []string{"findings.json", "diagnostics.json"} {
		if !bytes.Equal(reviewTestRead(t, opts.OutputPath, "data", name), reviewTestRead(t, review, "data", name)) {
			t.Fatalf("source/cache review %s differs", name)
		}
	}
	opts.OutputPath = review
	if err := executeScan(opts); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("repeat into nonempty folder: %v", err)
	}
	if !bytes.Equal(reviewTestRead(t, filepath.Join(parent, "cache-review"), "data", "manifest.json"), reviewTestRead(t, review, "data", "manifest.json")) {
		t.Fatal("refused write changed the previous packet")
	}
}

type reviewTestManifest struct {
	Profile          string
	AnalysisComplete bool
	Sources          []struct{ File, Snapshot, SHA256 string }
	Definitions      []struct {
		ID, Kind, File     string
		StartByte, EndByte int
	}
	Links []struct{ From, To, Kind string }
}

func assertReviewSourceNavigation(t *testing.T, review string, files map[string]string, m reviewTestManifest) {
	t.Helper()
	for _, src := range m.Sources {
		raw := reviewTestRead(t, review, src.Snapshot)
		if string(raw) != files[filepath.Base(src.File)] || fmt.Sprintf("%x", sha256.Sum256(raw)) != src.SHA256 {
			t.Fatalf("source snapshot changed: %+v", src)
		}
	}
	const expectHelperBody = "function prepare(uint256 amount) internal pure returns (uint256) { return amount / 2 * 2; }"
	for _, d := range m.Definitions {
		if strings.HasSuffix(d.ID, "#Math.prepare(uint256)") {
			if got := files["Math.sol"][d.StartByte:d.EndByte]; got != expectHelperBody {
				t.Fatalf("helper span = %q, want %q", got, expectHelperBody)
			}
		}
	}
	for _, s := range []string{"#Main.run(uint256)", "#Base.allowed", "#Base._allowed()", "#Base._prepare(uint256)", "#Math.prepare(uint256)"} {
		if !slices.ContainsFunc(m.Definitions, func(d struct {
			ID, Kind, File     string
			StartByte, EndByte int
		}) bool {
			return strings.HasSuffix(d.ID, s) && d.EndByte > d.StartByte && d.EndByte <= len(files[filepath.Base(d.File)])
		}) {
			t.Fatalf("missing definition and source span for %s: %+v", s, m.Definitions)
		}
	}
	for _, pair := range [][2]string{{"#Main.run(uint256)", "#Base.allowed"}, {"#Base.allowed", "#Base._allowed()"}, {"#Main.run(uint256)", "#Base._prepare(uint256)"}, {"#Base._prepare(uint256)", "#Math.prepare(uint256)"}} {
		if !slices.ContainsFunc(m.Links, func(l struct{ From, To, Kind string }) bool {
			return strings.HasSuffix(l.From, pair[0]) && strings.HasSuffix(l.To, pair[1])
		}) {
			t.Fatalf("missing link %v: %+v", pair, m.Links)
		}
	}
}

func TestReviewRejectsImportedSourceDestination(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "Main.sol")
	deps := filepath.Join(root, "deps")
	if err := os.Mkdir(deps, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(main, []byte(`import "./deps/Dep.sol"; contract Main {}`), 0600); err != nil {
		t.Fatal(err)
	}
	const dep = "contract Dep {}"
	if err := os.WriteFile(filepath.Join(deps, "Dep.sol"), []byte(dep), 0600); err != nil {
		t.Fatal(err)
	}
	err := executeScan(scanOptions{InputPath: main, TemplatePath: "../../templates/official", OutputPath: deps, Review: true, Stdout: io.Discard, Stderr: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "overlap") || string(reviewTestRead(t, deps, "Dep.sol")) != dep {
		t.Fatalf("unsafe imported source output: %v", err)
	}
}

func reviewTestRead(t *testing.T, folder string, paths ...string) []byte {
	t.Helper()
	path := filepath.Join(append([]string{folder}, paths...)...)
	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
