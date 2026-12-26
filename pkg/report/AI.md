# pkg/report – result generation

Turns findings and the database into a deterministic result folder for humans,
CI, and editor consumers. The package owns Markdown, HTML, SARIF, JSON data,
contract deep dives, extraction bundles, and manifest indexing.

## Key files

| File | Responsibility |
|---|---|
| generator.go | Top-level report orchestration |
| bundle.go, review_bundle.go | Full report publication and separate source review packets |
| generation.go | Staged report publication and rollback while retaining the caller-owned run log |
| manifest.go | Artifact index, counts, versions, references |
| folder_docs.go, project_docs.go, contract_docs.go, workflow_render.go | Markdown reports and numbered workflow audit sections |
| markdown.go, audit_html.go, workflow_html.go | Canonical Markdown/HTML rendering; call graphs are human-only |
| sarif.go | SARIF 2.1.0 output |
| scan_formats.go, console.go | Console and format policy |
| diagnostics.go | Analysis-quality diagnostics |
| interactions.go, hunter.go, authorization.go | Semantic evidence |
| nav.go, explorer.go, xref.go | Extension-facing indexes |
| state_matrix.go | State/effect evidence |
| code_extract.go | Source/context/workflow extraction |
| evidence.go | Bounded structured workflow packet shared by CLI, AI and extension consumers |
| fingerprint.go | Relocatable finding, occurrence and SARIF identity fields |
| baseline.go | Opt-in findings baseline comparison for CI policy |
| provenance.go | Rule/filter/scope/version digests and coverage counters for comparable baselines |

## Result contract

A normal scan writes README.md, audit.md, results.sarif, run.log,
data/manifest.json, database.json, findings.json, overview.json,
diagnostics.json, versioned evidence, extension indexes, and one Markdown deep
dive per main contract. --html adds only audit.html.

Review mode writes a separately versioned source manifest, the same findings
and diagnostics, and one copy of each database source snapshot. Original file
paths are metadata only. The index links exact definition spans using resolved
call-graph edges and does not claim complete dynamic dispatch.

Manifest discovery is canonical. Timestamps may vary, but ordering, identities,
findings, evidence, and references are deterministic. Portable URIs are relative
to srcRoot; absolute checkout paths do not belong in portable artifacts.

Finding locations identify the matched statement. Entry hops travel
in entryPoint and reachability. SARIF declares columnKind unicodeCodePoints.
Managed paths are created in a sibling stage and published with rollback. The output folder cannot
overlap the source scope.

Markdown and optional HTML retain Mermaid call graphs for human viewing.
Structured workflow records are separate. AI and the extension must not
parse Mermaid, images or diagram layout.

`extract evidence` reads the same workflow IDs, source ranges and omissions as
`data/workflows.json`. Source text is deduplicated into citations; flow steps
reference citation IDs instead of copying source. The query enforces node, flow,
depth and final encoded-byte limits.
- Evidence rejects invalid targets and budgets that cannot fit a whole flow or metadata. Node truncation retains a source-bound continuation cursor and prunes unused citations. Baseline provenance includes graph and runtime omissions/truncation, plus the bundled solast-go parser version so parser upgrades cannot be mistaken for unchanged scans.

The optional audit HTML also renders a human-only contract call-graph section;
machine `data/workflows.json` remains diagram-free. Workflow flow sections show
conditions, ordered steps, result, state reads/writes, and explicit limits.

## Change checklist

The documentation gate in docs_layout_test.go checks the CLI version and the full-report contract.
workflow_baseline_test.go keeps the safe workflow fixture finding-free and
checks write/view overview roots before numbered workflow output is added.

Update docs/workflows.md, docs/extension-output.md, README artifact lists, and
relevant package/type indexes for output changes. Add round-trip, determinism,
source/cache, SARIF, and offline HTML tests as needed.
