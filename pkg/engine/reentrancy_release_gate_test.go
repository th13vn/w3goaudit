package engine

import (
	"encoding/json"
	"github.com/th13vn/w3goaudit/pkg/builder"
	"github.com/th13vn/w3goaudit/pkg/types"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestMutexReleaseGate(t *testing.T) {
	path := filepath.Join(repoRoot(t), "test-data/core/semantic-hardening/mutex/fixtures.sol")
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	extraPath := filepath.Join(filepath.Dir(path), "extra.sol")
	extra, err := os.ReadFile(extraPath)
	if err != nil {
		t.Fatal(err)
	}
	db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: path, Content: string(src)}, {Path: extraPath, Content: string(extra), Imports: []string{"./fixtures.sol"}, ResolvedImports: []string{path}, ImportBindings: []types.ImportBinding{{ImportPath: "./fixtures.sol", ResolvedFile: path}}}})
	if err != nil {
		t.Fatal(err)
	}
	labels := map[string]bool{"NoGuard": false, "EmptyName": false, "SameValue": false, "WeakPredicate": false, "ConditionalAcquire": false, "EarlyRelease": false, "DifferentKey": false, "ObservationalIf": false, "SafeBool": true, "SafeStatus": true, "SafeAddress": true, "SafeIfRevert": true, "SafeHelper": true, "SafeBody": true, "SafeMapping": true, "SafeTransient": true}
	for name, safe := range map[string]bool{"DeleteRelease": false, "TernaryAcquire": false, "ShortCircuitAcquire": false, "TransientEarlyRelease": false, "ResetSibling": false, "ConstantStatus": true, "HelperBinding": true, "TwoPlaceholders": true, "ConstantUnitVulnerable": false, "ConstantUnitSafe": true} {
		labels[name] = safe
	}
	labels["AssemblyDeleteReset"] = false
	labels["AssemblyIncrementReset"] = false
	for name, safe := range map[string]bool{"AggregateCopyReset": false, "ModifierShadowReset": false, "SequentialReset": false, "VirtualGuardReset": false, "DeadSiblingSafe": true} {
		labels[name] = safe
	}
	raw, err := json.Marshal(db)
	if err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(t.TempDir(), "cache.json")
	if err = os.WriteFile(cache, raw, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := types.LoadFromJSONWithOptions(cache, types.LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	rule, err := LoadTemplate(repoRoot(t) + "/templates/official/high/reentrancy-pattern.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var previous map[string]types.ReentrancyGuardAnalysis
	for mode, d := range map[string]*types.Database{"source": db, "cache": loaded} {
		analyses := map[string]types.ReentrancyGuardAnalysis{}
		for _, c := range d.Contracts {
			if c.Name == "Vault" || c.Name == "VirtualGuardBase" {
				continue
			}
			safe, ok := labels[c.Name]
			if !ok {
				t.Fatalf("unlabeled contract %s", c.Name)
			}
			functions := []*types.Function{}
			seenSelectors := map[string]bool{}
			for _, owner := range d.LinearizedContracts(c) {
				for _, f := range owner.Functions {
					if !seenSelectors[f.Selector] {
						seenSelectors[f.Selector] = true
						functions = append(functions, f)
					}
				}
			}
			for _, f := range functions {
				if f.Name != "withdraw" {
					continue
				}
				a := f.AnalyzeReentrancyGuard(d, c, types.ReentrancyAnalysisOptions{})
				analyses[c.Name] = a
				if a.Status == "unknown" || (a.Status == "proven") != safe {
					t.Errorf("%s %s safe=%v result=%+v", mode, c.Name, safe, a)
				}
				if len(a.Obligations) == 0 {
					t.Error("missing callback obligation")
				}
			}
		}
		if len(analyses) != len(labels) {
			t.Fatalf("case count=%d want=%d", len(analyses), len(labels))
		}
		if previous != nil && !reflect.DeepEqual(previous, analyses) {
			t.Fatal("source/cache proof mismatch")
		}
		previous = analyses
		counts := map[string]int{}
		for _, f := range NewWithOptions(d, Options{}).Execute(rule) {
			name := f.Location.Contract
			if name == "VirtualGuardBase" {
				name = "VirtualGuardReset"
			}
			counts[name]++
			if f.Context["reentrancyGuard"] == nil {
				t.Error("missing proof evidence")
			}
		}
		for name, safe := range labels {
			want := 1
			if safe {
				want = 0
			}
			if counts[name] != want {
				t.Errorf("%s %s findings=%d want=%d", mode, name, counts[name], want)
			}
		}
	}
}
