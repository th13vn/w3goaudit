# cmd/w3goaudit – CLI

Cobra entry point. w3goaudit path is the scan; there is no scan subcommand.
The command composes Reader, Builder, Database, Engine, and Report.

## Key files

| File | Responsibility |
|---|---|
| root.go | Root flags, version, config |
| scan_options.go | Immutable scan options and execution |
| output_safety.go | Source/output boundary and symlink checks |
| scan_console.go | Progress and console output |
| helpers.go | Source/cache loading, logger, warnings |
| build.go | Database-only build command |
| extract*.go | Canonical overview, source, evidence and diff commands |
| config_cli.go | Config and template update handling |
| scan_filters.go | Template and severity filters |
| completion.go | Shell completion |
| update.go | Self-update |

## Invariants

- RunE errors reach exit code 1, including report-write failures.
- --stdout/-q writes only the summary and creates no result folder.
- `--review` requires an explicit new output directory. Use a path that does not exist.
  It cannot overwrite a report, imported source or input database, and has no run.log or HTML.
- Warnings go to stderr; machine-readable stdout stays clean.
- Source and database scans share strict-import, strict-parse, diagnostics, and location behavior.
- Output cannot overlap the source scope, including symlink aliases. Managed paths are reset before exclusive creation.
- Matched-node location is the only location contract. Entry context is carried in entryPoint and reachability.
- Extract exposes only overview/source/evidence/diff. Removed command names fail as unknown commands. Evidence supports function, contract, state, flow, finding and occurrence targets, plus source-bound pagination cursors.
- Fully qualified function IDs match the complete canonical identity only. Bare selectors, four-byte signatures and duplicate declarations cannot resolve in the exact-ID branch.
- `--baseline` and `--fail-on-new` are opt-in DevSecOps policy controls. Default scans retain existing exit behavior.
- Version in root.go is the single version source; v0.9.0 is paired with the rule definitions of pack v3.0.1 and W3Solidity v0.2.0.

## Change checklist

Update README.md, docs/usage.md, and this file for CLI changes. Update docs/workflows.md and docs/extension-output.md when output changes. Add focused command tests and run the root verification gates.
