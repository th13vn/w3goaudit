package report

import (
	"github.com/th13vn/w3goaudit/pkg/engine"
	"github.com/th13vn/w3goaudit/pkg/types"
	"time"
)

func canonicalFindingsMarkdown(findings []*engine.Finding, db *types.Database) string {
	summary := NewGeneratorWithOptions(db, GeneratorOptions{Now: func() time.Time { return time.Unix(0, 0) }}).GenerateSummary()
	return FormatAuditMarkdown(ToolMeta{Name: "test"}, summary, findings, db)
}
func canonicalFindingsHTML(findings []*engine.Finding, db *types.Database) string {
	summary := NewGeneratorWithOptions(db, GeneratorOptions{Now: func() time.Time { return time.Unix(0, 0) }}).GenerateSummary()
	return FormatAuditHTML(ToolMeta{Name: "test"}, summary, findings, db)
}
