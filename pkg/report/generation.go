package report

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

func publishBundleGeneration(stage, target string) error {
	backup := fmt.Sprintf("%s.backup-%d", target, time.Now().UnixNano())
	hadPrevious := false
	if _, err := os.Lstat(target); err == nil {
		hadPrevious = true
		if err = os.Rename(target, backup); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if hadPrevious {
		// run.log belongs to the caller and can still be open while the bundle publishes.
		if info, err := os.Lstat(filepath.Join(backup, "run.log")); err == nil && info.Mode().IsRegular() {
			if err = os.Rename(filepath.Join(backup, "run.log"), filepath.Join(stage, "run.log")); err != nil {
				_ = os.Rename(backup, target)
				return err
			}
		}
	}
	if err := os.Rename(stage, target); err != nil {
		if hadPrevious {
			if _, logErr := os.Lstat(filepath.Join(stage, "run.log")); logErr == nil {
				_ = os.Rename(filepath.Join(stage, "run.log"), filepath.Join(backup, "run.log"))
			}
			_ = os.Rename(backup, target)
		}
		return err
	}
	if hadPrevious {
		entries, _ := os.ReadDir(backup)
		managed := map[string]bool{"README.md": true, "audit.md": true, "audit.html": true, "results.sarif": true, "run.log": true, "data": true, "contracts": true, "corpus": true, "summary.md": true, "overview.md": true, "findings.md": true, "overview.html": true, "findings.html": true}
		for _, entry := range entries {
			if managed[entry.Name()] {
				continue
			}
			destination := filepath.Join(target, entry.Name())
			if _, err := os.Lstat(destination); os.IsNotExist(err) {
				if err = os.Rename(filepath.Join(backup, entry.Name()), destination); err != nil {
					return fmt.Errorf("published report but retained backup %s: %w", backup, err)
				}
			}
		}
		_ = os.RemoveAll(backup)
	}
	return nil
}
