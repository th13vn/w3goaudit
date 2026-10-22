package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/th13vn/w3goaudit/pkg/types"
)

func TestRuleJSONRejectsRemovedAliases(t *testing.T) {
	for _, key := range []string{"source_regex", "visibility_filter", "mutability_filter"} {
		t.Run(key, func(t *testing.T) {
			var rule Rule
			if err := json.Unmarshal([]byte(`{"`+key+`":"external"}`), &rule); err == nil {
				t.Fatalf("removed field %s was silently ignored", key)
			}
		})
	}
	var rule Rule
	if err := json.Unmarshal([]byte(`{"visibility":"external","contains":{"regex":"call"}}`), &rule); err != nil {
		t.Fatal(err)
	}
}

func TestEngineSourceContentNeverReadsLiveFilesystem(t *testing.T) {
	file := filepath.Join(t.TempDir(), "Changed.sol")
	if err := os.WriteFile(file, []byte("contract Changed {}"), 0600); err != nil {
		t.Fatal(err)
	}
	db := types.NewDatabaseWithOptions(types.DatabaseOptions{})
	db.AddSourceFile(&types.SourceFile{Path: file, Content: ""})
	e := NewWithOptions(db, Options{})
	if text := e.sourceContent(file); text != "" {
		t.Fatalf("read live source %q instead of empty snapshot", text)
	}
}
