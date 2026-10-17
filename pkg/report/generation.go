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
			_ = os.Rename(backup, target)
		}
		return err
	}
	if hadPrevious {
		_ = os.RemoveAll(backup)
	}
	return nil
}
