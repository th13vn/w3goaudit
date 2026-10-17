package report

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/th13vn/w3goaudit/pkg/engine"
)

func AssignFindingFingerprints(findings []*engine.Finding, projectRoot string) {
	ordered := append([]*engine.Finding(nil), findings...)
	sort.SliceStable(ordered, func(i, j int) bool {
		a, b := ordered[i], ordered[j]
		if a == nil {
			return false
		}
		if b == nil {
			return true
		}
		if a.Location.File != b.Location.File {
			return a.Location.File < b.Location.File
		}
		if a.Location.StartByte != b.Location.StartByte {
			return a.Location.StartByte < b.Location.StartByte
		}
		if a.Location.Line != b.Location.Line {
			return a.Location.Line < b.Location.Line
		}
		return a.Location.Col < b.Location.Col
	})
	counts := map[string]int{}
	for _, finding := range ordered {
		if finding == nil {
			continue
		}
		file := finding.Location.File
		if projectRoot != "" {
			if rel, err := filepath.Rel(projectRoot, file); err == nil && !strings.HasPrefix(rel, "..") {
				file = filepath.ToSlash(rel)
			}
		}
		group := strings.Join([]string{finding.TemplateID, file, finding.Location.Contract, finding.Location.Function}, "|")
		operation := finding.TemplateID + "|" + file + "|" + finding.Location.Contract + "|" + finding.Location.Function
		if finding.PrimaryAST != nil {
			operation += "|" + finding.PrimaryAST.Kind + "|" + finding.PrimaryAST.Name
		}
		finding.FindingID = fingerprintDigest(group)
		finding.Fingerprint = fingerprintDigest(operation)
		counts[operation]++
		finding.OccurrenceID = fingerprintDigest(fmt.Sprintf("%s|%d", operation, counts[operation]))
	}
}

func fingerprintDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
