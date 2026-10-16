package report

import (
	"fmt"
	"strings"

	"github.com/th13vn/w3goaudit/pkg/types"
)

func renderWorkflowAuditHTML(sb *strings.Builder, db *types.Database) {
	w, err := db.WorkflowSnapshot()
	if err != nil {
		return
	}
	nodes := map[string]types.WorkflowNode{}
	conditions := map[string]types.WorkflowCondition{}
	for _, g := range w.Graphs {
		for _, n := range g.Nodes {
			nodes[n.ID] = n
		}
		for _, c := range g.Conditions {
			conditions[c.ID] = c
		}
	}
	sb.WriteString("<section><h2>Workflow audit</h2><p>Numbered structural routes, not proof of feasible execution. Unmodeled behavior is listed with each route.</p>")
	for _, root := range w.Roots {
		_, contract, selector := types.ParseFunctionID(root.FunctionID)
		fmt.Fprintf(sb, "<details><summary>%s.%s: %d flows (%s)</summary>", htmlEscape(contract), htmlEscape(selector), len(root.Flows), htmlEscape(root.Count.Kind))
		for _, f := range root.Flows {
			fmt.Fprintf(sb, "<details><summary>Flow %d: %s</summary><h4>Conditions</h4><ul>", f.Number, htmlEscape(f.Result))
			for _, d := range f.Conditions {
				c := conditions[d.ConditionID]
				expression := c.Expression
				if expression == "" {
					expression = workflowSourceText(db, c.Range)
				}
				fmt.Fprintf(sb, "<li><code>%s</code> = %s</li>", htmlEscape(expression), htmlEscape(d.Outcome))
			}
			sb.WriteString("</ul><h4>Steps</h4><ol>")
			for _, id := range f.Steps {
				n := nodes[id]
				if n.Kind == "entry" || n.Kind == "exit" {
					continue
				}
				fmt.Fprintf(sb, "<li><code>%s</code> <small>%s:%d</small></li>", htmlEscape(workflowSourceText(db, n.Range)), htmlEscape(n.Range.File), n.Range.StartLine)
			}
			fmt.Fprintf(sb, "</ol><p><strong>Result:</strong> %s. <strong>State:</strong> writes commit only if the call completes without revert.</p>", htmlEscape(f.Result))
			if len(f.Omissions) > 0 {
				sb.WriteString("<h4>Limits</h4><ul>")
				for _, o := range f.Omissions {
					text := o.Message
					if text == "" {
						text = o.Code
					}
					fmt.Fprintf(sb, "<li>%s</li>", htmlEscape(text))
				}
				sb.WriteString("</ul>")
			}
			sb.WriteString("</details>")
		}
		if len(root.Omissions) > 0 {
			sb.WriteString("<p>More routes may be unavailable. See data/workflows.json.</p>")
		}
		sb.WriteString("</details>")
	}
	sb.WriteString("</section>")
}
