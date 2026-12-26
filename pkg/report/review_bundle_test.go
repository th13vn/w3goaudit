package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/th13vn/w3goaudit/pkg/builder"
	"github.com/th13vn/w3goaudit/pkg/types"
)

func TestReviewStageFailureDoesNotPublishPartialSources(t *testing.T) {
	root := t.TempDir()
	dest := filepath.Join(root, "packet")
	db := types.NewDatabaseWithOptions(types.DatabaseOptions{})
	db.SourceFiles["/first.sol"] = &types.SourceFile{Path: "/first.sol", Content: "contract A {}"}
	db.SourceFiles["/later.sol"] = nil // fail after the first snapshot was staged
	if err := WriteBundle(dest, db, nil, nil, ToolMeta{}, BundleOptions{Review: true}); err == nil {
		t.Fatal("invalid source was accepted")
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("partial packet or stage leaked: %v, %v", entries, err)
	}
}

func TestReviewPathsNeverUseOriginalFileNames(t *testing.T) {
	db := types.NewDatabaseWithOptions(types.DatabaseOptions{})
	for _, file := range []string{"../../escape.sol", "/real/A.sol", "/other/A.sol"} {
		db.SourceFiles[file] = &types.SourceFile{Path: file, Content: "// " + file}
	}
	root := t.TempDir()
	dest := filepath.Join(root, "packet")
	if err := WriteBundle(dest, db, nil, nil, ToolMeta{}, BundleOptions{Review: true}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dest, "data", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m reviewManifest
	if err := json.Unmarshal(raw, &m); err != nil || len(m.Sources) != 3 {
		t.Fatalf("manifest sources = %v, error = %v", m.Sources, err)
	}
	for i, src := range m.Sources {
		if want := fmt.Sprintf("data/sources/%d.sol", i+1); src.Snapshot != want {
			t.Fatalf("snapshot = %q, want %q", src.Snapshot, want)
		}
		body, err := os.ReadFile(filepath.Join(dest, src.Snapshot))
		if err != nil || string(body) != db.SourceFiles[src.File].Content {
			t.Fatalf("snapshot for %q = %q, %v", src.File, body, err)
		}
	}
}

func BenchmarkReviewBundleWriters(b *testing.B) {
	root := b.TempDir()
	sources := make([]*types.SourceFile, 0, 24)
	for i := range 24 {
		name := fmt.Sprintf("Sample%d", i)
		sources = append(sources, &types.SourceFile{Path: filepath.Join(root, name+".sol"), Content: fmt.Sprintf(`pragma solidity ^0.8.20;
contract %s {
    uint256 public total;
    modifier positive(uint256 amount) {require(amount > 0); _;}
    function increase(uint256 amount) external positive(amount) { total += _adjust(amount); }
    function _adjust(uint256 amount) internal pure returns (uint256) { return amount + 1; }
}`, name)})
	}
	db, err := builder.NewWithOptions(builder.Options{ProjectRoot: root, ScanTarget: root}).Build(sources)
	if err != nil {
		b.Fatal(err)
	}
	summary := NewGeneratorWithOptions(db, GeneratorOptions{}).GenerateSummary()
	for _, review := range []bool{false, true} {
		b.Run(fmt.Sprintf("review=%t", review), func(b *testing.B) {
			b.ReportAllocs()
			dest := filepath.Join(b.TempDir(), "out")
			for range b.N {
				if err := writeBundleInPlace(dest, db, summary, nil, ToolMeta{}, BundleOptions{Review: review, Now: func() time.Time { return time.Unix(1, 0) }}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
