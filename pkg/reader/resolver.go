package reader

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/th13vn/w3goaudit/pkg/logging"
)

// Remapping represents an import remapping
type Remapping struct {
	Context string // Optional context (usually empty)
	From    string // Import path prefix to match
	To      string // Local path to map to
}

// subProject holds the remappings for one Foundry/Hardhat project rooted at Root.
// In a monorepo the scan root (e.g. a git root) contains several of these, each
// with its own foundry.toml/remappings.txt and its own lib/.
type subProject struct {
	Root         string
	Remappings   []Remapping
	LibraryRoots []string
}

// Resolver handles import resolution and remapping.
//
// ProjectRoot is the top-level scan root (often a git root). Remappings holds
// the remappings discovered at that root. In a monorepo the root frequently has
// no remappings at all — each file's imports are resolved against its nearest
// enclosing sub-project instead (see subProjectFor), so that per-package
// foundry.toml remappings and per-package lib/ directories are honored.
type Resolver struct {
	ProjectRoot string
	Remappings  []Remapping
	Framework   Framework
	logger      *logging.Logger

	// subCache memoizes per-sub-project remappings keyed by the sub-project root.
	subCache     map[string]*subProject
	libraryRoots []string
}

func newResolver(projectRoot string, loggers ...*logging.Logger) *Resolver {
	var logger *logging.Logger
	if len(loggers) > 0 {
		logger = loggers[0]
	}
	if logger == nil {
		logger = logging.Disabled()
	}
	framework := DetectFramework(projectRoot)
	r := &Resolver{
		ProjectRoot: projectRoot,
		Framework:   framework,
		Remappings:  make([]Remapping, 0),
		subCache:    make(map[string]*subProject),
		logger:      logger,
	}

	// Auto-load remappings for the top-level root.
	r.loadRemappings()

	return r
}

func (r *Resolver) logf(format string, args ...any) {
	if r != nil {
		r.logger.Printf(format, args...)
	}
}

// loadRemappings loads remappings for the top-level project root.
func (r *Resolver) loadRemappings() {
	project := r.loadSubProject(r.ProjectRoot)
	r.Remappings = append(r.Remappings, project.Remappings...)
	r.libraryRoots = project.LibraryRoots
	r.logf("Loaded %d remappings for root %s (framework: %v)", len(r.Remappings), r.ProjectRoot, r.Framework)
}

// loadRemappingsFor reads declarative configuration only. Convention-based
// paths are considered after explicit and compiler-derived remappings.
func loadRemappingsFor(root string, config foundryTomlConfig, logf func(string, ...any)) []Remapping {
	var out []Remapping
	path := filepath.Join(root, "remappings.txt")
	if hasRegularConfig(root, "remappings.txt") {
		if remappings, err := parseRemappingsFile(path); err == nil {
			out = append(out, remappings...)
		} else {
			logf("  Could not parse %s: %v", path, err)
		}
	}
	out = append(out, remappingsFromSpecs(activeFoundryRemappingSpecs(config))...)
	out = append(out, loadYAMLRemappings(root, logf)...)
	out = append(out, loadCompilerRemappings(root, logf)...)
	return out
}

func detectedLibraryRoots(config foundryTomlConfig) []string {
	libs := activeFoundryStrings(config, config.Libs, func(p foundryTomlProfile) *[]string { return p.Libs })
	if libs == nil {
		return []string{"lib"}
	}
	return libs
}

func (r *Resolver) loadSubProject(root string) *subProject {
	path := filepath.Join(root, "foundry.toml")
	config, err := readFoundryToml(path)
	if err != nil && !os.IsNotExist(err) {
		r.logf("  Could not parse %s: %v", path, err)
		config = foundryTomlConfig{}
	}
	return &subProject{Root: root, Remappings: loadRemappingsFor(root, config, r.logf), LibraryRoots: detectedLibraryRoots(config)}
}

// hasProjectConfig reports whether dir carries a declarative Solidity config
// or a framework marker. It never executes the framework config.
func hasProjectConfig(dir string) bool {
	return hasRegularConfig(dir, solidityProjectConfigs...) || hasRegularConfig(dir, compilerConfigFiles...)
}

// findSubRoot walks up from fromFile to the nearest enclosing project root,
// bounded by ProjectRoot. If no nested project config is found, ProjectRoot is
// returned. This is what makes monorepos work: a file in
// packages/eip-3/src/Foo.sol resolves against packages/eip-3, not the git root.
func (r *Resolver) findSubRoot(fromFile string) string {
	rootBoundary, err := canonicalBoundaryPath(r.ProjectRoot)
	if err != nil {
		return r.ProjectRoot
	}
	dir, err := filepath.Abs(filepath.Dir(fromFile))
	if err != nil {
		return r.ProjectRoot
	}
	dir = filepath.Clean(dir)
	dirBoundary, err := canonicalBoundaryPath(dir)
	if err != nil || !pathWithinRoot(rootBoundary, dirBoundary) {
		return r.ProjectRoot
	}

	for {
		if dirBoundary == rootBoundary {
			return r.ProjectRoot
		}
		if hasProjectConfig(dir) {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return r.ProjectRoot
		}
		parentBoundary, err := canonicalBoundaryPath(parent)
		if err != nil || !pathWithinRoot(rootBoundary, parentBoundary) {
			return r.ProjectRoot
		}
		dir = parent
		dirBoundary = parentBoundary
	}
}

// canonicalBoundaryPath resolves symlinks in the nearest existing ancestor and
// then reattaches any missing suffix. This keeps containment comparisons stable
// on systems where temporary paths such as /var resolve through /private/var.
func canonicalBoundaryPath(path string) (string, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	absPath = filepath.Clean(absPath)

	current := absPath
	var suffix []string
	for {
		resolved, resolveErr := filepath.EvalSymlinks(current)
		if resolveErr == nil {
			for i := len(suffix) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, suffix[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !os.IsNotExist(resolveErr) {
			return "", resolveErr
		}
		parent := filepath.Dir(current)
		if parent == current {
			return absPath, nil
		}
		suffix = append(suffix, filepath.Base(current))
		current = parent
	}
}

func pathWithinRoot(root, candidate string) bool {
	relative, err := filepath.Rel(root, candidate)
	if err != nil || filepath.IsAbs(relative) {
		return false
	}
	return relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator)))
}

// subProjectFor returns the sub-project (root + remappings) that owns fromFile.
// The top-level root reuses the live r.Remappings slice so that AddRemapping and
// the eager root load keep working; nested sub-projects are loaded once and
// memoized.
func (r *Resolver) subProjectFor(fromFile string) *subProject {
	root := r.findSubRoot(fromFile)
	if root == r.ProjectRoot {
		return &subProject{Root: r.ProjectRoot, Remappings: r.Remappings, LibraryRoots: r.libraryRoots}
	}
	if sp, ok := r.subCache[root]; ok {
		return sp
	}
	sp := r.loadSubProject(root)
	r.logf("Discovered sub-project %s with %d remappings", root, len(sp.Remappings))
	r.subCache[root] = sp
	return sp
}

// Resolve resolves an import path to an absolute file path
func (r *Resolver) Resolve(importPath string, fromFile string) (string, error) {
	r.logf("Resolving import: '%s' from file: %s", importPath, fromFile)

	// Relative imports are resolved from the importing file.
	if strings.HasPrefix(importPath, "./") || strings.HasPrefix(importPath, "../") {
		candidate := filepath.Join(filepath.Dir(fromFile), filepath.FromSlash(importPath))
		if isRegularFile(candidate) && withinRoot(r.ProjectRoot, candidate) {
			return filepath.Abs(candidate)
		}
		return "", nil
	}

	// Resolve against the sub-project that owns fromFile so that per-package
	// remappings and per-package lib/ directories are honored in monorepos.
	sub := r.subProjectFor(fromFile)
	r.logf("  Sub-project root: %s (%d remappings)", sub.Root, len(sub.Remappings))

	if candidate := r.resolveRemapping(sub, importPath, fromFile); candidate != "" {
		return candidate, nil
	}
	// Absolute source-unit names can match an earlier explicit remapping.
	if filepath.IsAbs(importPath) {
		if isRegularFile(importPath) && withinRoot(sub.Root, importPath) {
			return filepath.Abs(importPath)
		}
		return "", nil
	}
	if candidate := r.resolveNPM(importPath, fromFile); candidate != "" {
		return filepath.Abs(candidate)
	}
	if candidate := resolveLibrary(sub, importPath); candidate != "" {
		return filepath.Abs(candidate)
	}
	if candidate := filepath.Join(sub.Root, importPath); isRegularFile(candidate) && withinRoot(sub.Root, candidate) {
		return filepath.Abs(candidate)
	}
	if candidate, ok := resolveByConvention(sub.Root, importPath); ok {
		r.logf("  Resolved via conventional-layout heuristic: %s", candidate)
		return filepath.Abs(candidate)
	}
	if candidate, ok := r.resolveBySuffixMatch(sub.Root, importPath); ok {
		r.logf("  Resolved via suffix-match heuristic: %s", candidate)
		return filepath.Abs(candidate)
	}
	r.logf("  Import not resolved: %s", importPath)
	return importPath, nil
}

func (r *Resolver) resolveRemapping(sub *subProject, importPath, fromFile string) string {
	// Context specificity outranks import-prefix specificity; declaration
	// order breaks exact ties without mutating configured mappings.
	if len(sub.Remappings) == 0 {
		return ""
	}
	matchingRemappings := applicableRemappings(sub.Remappings, sub.Root, fromFile, importPath)
	for i, remap := range matchingRemappings {
		r.logf("  Trying remapping [%d]: context '%s', '%s' → '%s'", i, remap.Context, remap.From, remap.To)
		resolved := strings.Replace(importPath, remap.From, remap.To, 1)
		if !filepath.IsAbs(resolved) {
			resolved = filepath.Join(sub.Root, resolved)
		}
		absPath, err := filepath.Abs(resolved)
		if err != nil {
			r.logf("  ✗ Could not make remapped path absolute: %v", err)
			continue
		}
		r.logf("  → Remapped to: %s", absPath)
		if info, statErr := os.Stat(absPath); statErr == nil && info.Mode().IsRegular() && withinRoot(sub.Root, absPath) {
			r.logf("  ✓ Regular file exists - using this remapping")
			return absPath
		} else if statErr != nil {
			r.logf("  ✗ File NOT found: %v", statErr)
		} else {
			r.logf("  ✗ Candidate is not a regular in-project file")
		}
	}

	return ""
}

// resolveNPM picks the closest installed copy, including hoisted packages,
// without walking above the selected project or following external symlinks.
func (r *Resolver) resolveNPM(importPath, fromFile string) string {
	root, err := canonicalBoundaryPath(r.ProjectRoot)
	if err != nil {
		return ""
	}
	dir, err := canonicalBoundaryPath(filepath.Dir(fromFile))
	if err != nil || !pathWithinRoot(root, dir) {
		return ""
	}
	for dirPath := filepath.Dir(fromFile); pathWithinRoot(root, dir); dirPath = filepath.Dir(dirPath) {
		candidate := filepath.Join(dirPath, "node_modules", importPath)
		if isRegularFile(candidate) && withinRoot(root, candidate) {
			return candidate
		}
		if dir == root || filepath.Dir(dir) == dir || filepath.Dir(dirPath) == dirPath {
			return ""
		}
		dir = filepath.Dir(dir)
	}
	return ""
}

func resolveLibrary(sub *subProject, importPath string) string {
	pkg, tail, hasTail := strings.Cut(importPath, "/")
	libs := sub.LibraryRoots
	if libs == nil {
		libs = []string{"lib"}
	}
	for _, lib := range libs {
		if filepath.IsAbs(lib) {
			continue
		}
		root := filepath.Join(sub.Root, lib)
		if hasTail {
			candidate := filepath.Join(root, pkg, "src", tail)
			if isRegularFile(candidate) && withinRoot(sub.Root, candidate) {
				return candidate
			}
		}
		candidate := filepath.Join(root, importPath)
		if isRegularFile(candidate) && withinRoot(sub.Root, candidate) {
			return candidate
		}
	}
	return ""
}

// AddRemapping adds a custom remapping
func (r *Resolver) AddRemapping(from, to string) {
	r.Remappings = append(r.Remappings, Remapping{
		From: from,
		To:   to,
	})
}
