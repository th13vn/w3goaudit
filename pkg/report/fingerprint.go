package report

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/th13vn/w3goaudit/pkg/engine"
)

func AssignFindingFingerprints(findings []*engine.Finding, projectRoot string) {
	for _, finding := range findings {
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
		finding.FindingID = fingerprintDigest(group)
		finding.Fingerprint = fingerprintDigest(operation)
		finding.OccurrenceID = fingerprintDigest(operation + "|" + finding.Location.File + "|" + fmtLocation(finding))
	}
}

func fingerprintDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
func fmtLocation(f *engine.Finding) string {
	return strings.Join([]string{fmtInt(f.Location.Line), fmtInt(f.Location.Col), fmtInt(f.Location.StartByte), fmtInt(f.Location.EndByte)}, ":")
}
func fmtInt(v int) string { return strconv.Itoa(v) }
