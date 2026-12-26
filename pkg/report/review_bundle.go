package report

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/th13vn/w3goaudit/pkg/engine"
	"github.com/th13vn/w3goaudit/pkg/types"
)

const reviewVersion = "1.0.0"

type reviewSource struct {
	File            string   `json:"file"`
	Snapshot        string   `json:"snapshot"`
	SHA256          string   `json:"sha256"`
	ResolvedImports []string `json:"resolvedImports,omitempty"`
}

type reviewDefinition struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	File      string `json:"file"`
	StartByte int    `json:"startByte"`
	EndByte   int    `json:"endByte"`
}

type reviewLink struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
}

type reviewManifest struct {
	Profile          string             `json:"profile"`
	ProfileVersion   string             `json:"profileVersion"`
	SchemaVersion    string             `json:"schemaVersion"`
	Tool             ToolMeta           `json:"tool"`
	GeneratedAt      time.Time          `json:"generatedAt"`
	ProjectRoot      string             `json:"projectRoot"`
	ScanTarget       string             `json:"scanTarget"`
	AnalysisComplete bool               `json:"analysisComplete"`
	Counts           FindingsCounts     `json:"counts"`
	Files            map[string]string  `json:"files"`
	Sources          []reviewSource     `json:"sources"`
	Definitions      []reviewDefinition `json:"definitions"`
	Links            []reviewLink       `json:"links"`
	Limitations      []string           `json:"limitations"`
}

// A review scan never repurposes a caller's nonempty directory.
func validateReviewTarget(dir string) error {
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("review output %q is not a directory or is a symlink", dir)
	}
	return fmt.Errorf("review output %q already exists; choose a new directory", dir)
}

func publishReviewGeneration(stage, dir string) error {
	if err := validateReviewTarget(dir); err != nil {
		return err
	}
	// Rename cannot replace a nonempty directory. Do not move caller data
	// aside or remove it as part of publication.
	return os.Rename(stage, dir)
}

func writeReviewBundle(dir string, db *types.Database, findings []*engine.Finding, tool ToolMeta, opts BundleOptions) error {
	now := bundleNow(opts)
	AssignFindingFingerprintsFromDatabase(findings, db)
	diagnostics := BuildDiagnosticsJSONAt(now, db)
	manifest := reviewManifest{
		Profile: "review", ProfileVersion: reviewVersion, SchemaVersion: SchemaVersion,
		Tool: tool, GeneratedAt: now, ProjectRoot: db.ProjectRoot, ScanTarget: scanTarget(db.ProjectRoot, db.ScanTarget),
		AnalysisComplete: diagnostics.AnalysisComplete, Counts: buildFindingsCounts(findings),
		Files: map[string]string{"readme": "README.md", "findings": "data/findings.json", "diagnostics": "data/diagnostics.json"},
		Limitations: []string{
			"The definition index contains static source spans and resolved links only. Dynamic dispatch, missing spans and unresolved targets can omit links.",
			"Review packets do not contain a reusable database, editor indexes, or workflow proofs.",
		},
	}
	sources, err := writeReviewSources(dir, db)
	if err != nil {
		return err
	}
	manifest.Sources = sources
	manifest.Definitions, manifest.Links = reviewNavigation(db)
	const readme = "# Source review packet\n\nStart with data/manifest.json, then open data/findings.json and data/diagnostics.json. The manifest maps original paths to source snapshots. Use the definition index and resolved links to open helper and modifier bodies. Byte spans are zero-based and half-open. Read diagnostics before drawing conclusions. This is not a database or an editor report.\n"
	if err := writeFile(filepath.Join(dir, "README.md"), readme); err != nil {
		return err
	}
	if err := writeFindingArtifact(dir, now, tool, findings, opts.Provenance); err != nil {
		return err
	}
	if err := writeJSONFile(filepath.Join(dir, "data", "diagnostics.json"), diagnostics, "diagnostics"); err != nil {
		return err
	}
	return writeJSONFile(filepath.Join(dir, "data", "manifest.json"), manifest, "review manifest")
}

func writeReviewSources(dir string, db *types.Database) ([]reviewSource, error) {
	paths := make([]string, 0, len(db.SourceFiles))
	for file := range db.SourceFiles {
		paths = append(paths, file)
	}
	slices.Sort(paths)
	sources := make([]reviewSource, 0, len(paths))
	for i, file := range paths {
		src := db.SourceFiles[file]
		if src == nil || src.Path != file {
			return nil, fmt.Errorf("invalid review source identity %q", file)
		}
		// Original paths are untrusted metadata, never output path components.
		rel := "data/sources/" + strconv.Itoa(i+1) + ".sol"
		if err := writeFile(filepath.Join(dir, filepath.FromSlash(rel)), src.Content); err != nil {
			return nil, err
		}
		imports := slices.Clone(src.ResolvedImports)
		slices.Sort(imports)
		sources = append(sources, reviewSource{File: file, Snapshot: rel, SHA256: fingerprintDigest(src.Content), ResolvedImports: slices.Compact(imports)})
	}
	return sources, nil
}

func reviewNavigation(db *types.Database) ([]reviewDefinition, []reviewLink) {
	defs := make(map[string]reviewDefinition)
	ambiguous := make(map[string]bool)
	add := func(id, kind, file string, start, end int) {
		src := db.SourceFiles[file]
		if src != nil && start >= 0 && start < end && end <= len(src.Content) {
			def := reviewDefinition{id, kind, file, start, end}
			if old, ok := defs[id]; ok && old != def {
				ambiguous[id] = true
			}
			defs[id] = def
		}
	}
	for _, contract := range db.Contracts {
		if contract == nil {
			continue
		}
		for _, fn := range contract.Functions {
			if fn != nil {
				selector := fn.Selector
				if selector == "" {
					selector = fn.Name
				}
				add(types.MakeFunctionID(fn.SourceFile, contract.Name, selector), "function", fn.SourceFile, fn.StartByte, fn.EndByte)
			}
		}
		for _, mod := range contract.Modifiers {
			if mod != nil {
				add(types.MakeModifierID(contract.SourceFile, contract.Name, mod.Name), "modifier", contract.SourceFile, mod.StartByte, mod.EndByte)
			}
		}
	}
	for _, fn := range db.FreeFunctions {
		if fn != nil {
			add(types.MakeFunctionID(fn.SourceFile, "$file", fn.Selector), "function", fn.SourceFile, fn.StartByte, fn.EndByte)
		}
	}
	for id := range ambiguous {
		delete(defs, id)
	}
	return sortedReviewDefinitions(defs), reviewLinks(db, defs)
}

func sortedReviewDefinitions(defs map[string]reviewDefinition) []reviewDefinition {
	out := make([]reviewDefinition, 0, len(defs))
	for _, def := range defs {
		out = append(out, def)
	}
	slices.SortFunc(out, func(a, b reviewDefinition) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

func reviewLinks(db *types.Database, definitions map[string]reviewDefinition) []reviewLink {
	links := make([]reviewLink, 0)
	if db.CallGraph != nil {
		for _, edge := range db.CallGraph.Edges {
			if edge != nil && edge.Resolved && definitions[edge.From].ID != "" && definitions[edge.To].ID != "" {
				links = append(links, reviewLink{edge.From, edge.To, string(edge.Type)})
			}
		}
	}
	slices.SortFunc(links, func(a, b reviewLink) int {
		return cmp.Or(cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To), cmp.Compare(a.Kind, b.Kind))
	})
	return slices.Compact(links)
}
