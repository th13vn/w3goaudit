package reader

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestReaderDiscoversDeclarativeLocalRemappings(t *testing.T) {
	t.Setenv("FOUNDRY_PROFILE", "ci")
	for _, tt := range []struct{ name, config, content, target string }{
		{"Foundry libraries", "foundry.toml", "[profile.default]\nlibs = [\"unused\"]\n[profile.ci]\nlibs = [\"dependencies\"]\n", "dependencies/pkg/src/Token.sol"},
		{"Brownie", "brownie-config.yaml", "compiler:\n  solc:\n    remappings: ['pkg/=vendor/']\n", "vendor/Token.sol"},
		{"Ape", "ape-config.yaml", "solidity:\n  import_remapping: ['pkg/=vendor/']\n", "vendor/Token.sol"},
		{"Solidity metadata", "metadata.json", `{"language":"Solidity","settings":{"remappings":["src/:pkg/=vendor/"]}}`, "vendor/Token.sol"},
		{"standard input", "standard-json-input.json", `{"language":"Solidity","settings":{"remappings":["pkg/=vendor/"]}}`, "vendor/Token.sol"},
		{"build info", "build-info.json", `{"input":{"language":"Solidity","settings":{"remappings":["pkg/=vendor/"]}}}`, "vendor/Token.sol"},
		{"plain vendored library", "", "", "lib/pkg/src/Token.sol"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			main := writeLocalRemappingSource(t, root, "src/Main.sol", `import "pkg/Token.sol"; contract Main {}`)
			want := writeLocalRemappingSource(t, root, tt.target, "contract Token {}")
			if tt.config != "" {
				mustWrite(t, filepath.Join(root, tt.config), tt.content)
			}
			project, err := DetectProjectRoot(main)
			if tt.config == "" {
				project = root
			}
			if err != nil || !withinRoot(root, project) || !withinRoot(project, root) {
				t.Fatalf("project root = %q, %v; want %s", project, err, root)
			}
			r := NewWithOptions(Options{})
			files, err := r.Read(main)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.ResolveImports(project); err != nil {
				t.Fatal(err)
			}
			want, err = canonicalPath(want)
			if err != nil || len(files[0].ResolvedImports) != 1 || files[0].ResolvedImports[0] != want || len(r.Diagnostics()) != 0 {
				t.Fatalf("imports = %v, diagnostics = %v; want %s", files[0].ResolvedImports, r.Diagnostics(), want)
			}
		})
	}
}

func TestResolverUsesNearestNPMDependencyWithinWorkspace(t *testing.T) {
	root := t.TempDir()
	main := writeLocalRemappingSource(t, root, "apps/main/contracts/Main.sol", "contract Main {}")
	mustWrite(t, filepath.Join(root, "apps/main/hardhat.config.cjs"), "throw new Error('must not execute this config')\n")
	global := writeLocalRemappingSource(t, root, "node_modules/pkg/Token.sol", "contract Global {}")
	local := writeLocalRemappingSource(t, root, "apps/main/node_modules/pkg/Token.sol", "contract Local {}")
	resolver := newResolver(root)
	for _, want := range []string{local, global} {
		got, err := resolver.Resolve("pkg/Token.sol", main)
		if err != nil || got != want {
			t.Fatalf("Resolve = %q, %v; want %q", got, err, want)
		}
		if want == local {
			if err := os.Remove(local); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestResolverRejectsConflictingCompilerSettingsAndEscapes(t *testing.T) {
	t.Run("conflicting metadata", func(t *testing.T) {
		root := t.TempDir()
		from := writeLocalRemappingSource(t, root, "src/Main.sol", "contract Main {}")
		writeLocalRemappingSource(t, root, "one/Token.sol", "contract One {}")
		writeLocalRemappingSource(t, root, "two/Token.sol", "contract Two {}")
		mustWrite(t, filepath.Join(root, "metadata.json"), `{"language":"Solidity","settings":{"remappings":["pkg/=one/"]}}`)
		mustWrite(t, filepath.Join(root, "standard-json-input.json"), `{"language":"Solidity","settings":{"remappings":["pkg/=two/"]}}`)
		got, err := newResolver(root).Resolve("pkg/Token.sol", from)
		if err != nil || got != "pkg/Token.sol" {
			t.Fatalf("conflicting metadata resolved to %q, %v", got, err)
		}
	})
	t.Run("symlink target", func(t *testing.T) {
		root := t.TempDir()
		from := writeLocalRemappingSource(t, root, "src/Main.sol", "contract Main {}")
		want := writeLocalRemappingSource(t, root, "safe/Token.sol", "contract Safe {}")
		outside := t.TempDir()
		writeLocalRemappingSource(t, outside, "Token.sol", "contract Outside {}")
		if err := os.Symlink(outside, filepath.Join(root, "outside")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		mustWrite(t, filepath.Join(root, "remappings.txt"), "pkg/=outside/\npkg/=safe/\n")
		got, err := newResolver(root).Resolve("pkg/Token.sol", from)
		if err != nil || got != want {
			t.Fatalf("Resolve = %q, %v; want in-root target %q", got, err, want)
		}
	})
}

func TestReaderResolvesAbsoluteImportOnlyInsideProject(t *testing.T) {
	root, err := canonicalPath(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	inside := writeLocalRemappingSource(t, root, "deps/Inside.sol", "contract Inside {}")
	outside := writeLocalRemappingSource(t, t.TempDir(), "Outside.sol", "contract Outside {}")
	main := writeLocalRemappingSource(t, root, "Main.sol", fmt.Sprintf("import %q; import %q; contract Main {}", inside, outside))
	r := NewWithOptions(Options{})
	files, err := r.Read(main)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.ResolveImports(root); err != nil {
		t.Fatal(err)
	}
	if got := files[0].ResolvedImports; !slices.Equal(got, []string{inside}) {
		t.Fatalf("ResolvedImports = %v, want %s only", got, inside)
	}
	diagnostics := r.Diagnostics()
	if len(diagnostics) != 1 || diagnostics[0].ImportPath != outside {
		t.Fatalf("expected unresolved external import, got %v", diagnostics)
	}
}

func writeLocalRemappingSource(t *testing.T, root, name, text string) string {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, path, text)
	return path
}
