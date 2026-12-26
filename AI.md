# w3goaudit
Go CLI and SDK for static analysis of Solidity. It builds a deterministic contract database, runs WQL
templates, and writes findings plus evidence for humans and editor tools. A change is done when focused
tests cover the new behavior, the gates below pass, the touched package AI.md and canonical docs are
updated, and the root `w3goaudit` binary is rebuilt (it is gitignored, so it is never committed).

## Distribution boundaries

- The version in `cmd/w3goaudit/root.go` is the release version. v0.8.1 and v0.8.2 were never published; their changes ship in v0.9.0.
- Only `templates/official/` ships as rules. It is a copy of `official/` in w3goaudit-templates and must match its published main byte for byte. Push the pack first, then the core.
- Never include non-official rules, private targets, generated reports, execution logs or workspace records in a release. Check history and file contents, not just extensions.
- The optional benchmark harness is maintained separately. A source checkout can run unit tests without it.

## Run and verify
- Run: `./w3goaudit <path>`
- Verify: `gofmt`, `go mod tidy -diff`, `go test -count=1 ./...`, `go test -race -count=1 ./...`,
  `go test -shuffle=on -count=3 ./...`, `go vet ./...`, `staticcheck ./...`,
  `test -z "$(gocyclo -over 35 cmd pkg)"`, `go build -trimpath -o w3goaudit ./cmd/w3goaudit`, `./w3goaudit --version`.
- Release or report changes also need the official fixture scan and the separate maintainer-local quality gate (`CONTRIBUTING.md`).

## Invariants
- Core v0.9.0 uses the rule definitions of official pack v3.0.1 and W3Solidity v0.2.0. Output schema stays 2.0.0,
  because W3Solidity accepts schema major 2 only. Beta CLI/SDK compatibility is not retained.
- Database `cacheFormatVersion` is `beta-20261223`. Old or incomplete caches are rejected and must be rebuilt,
  because reinterpreting them could silently reduce detector coverage (`docs/upgrade-0.8.md`).
- The root command is the scan: `w3goaudit <path>`. There is no scan subcommand.
- Use the Go version declared in `go.mod` and do not copy it into scripts or docs, because `go.mod` declares the Go security floor.
- `Function.Selector` is canonical text such as `transfer(address,uint256)`; `Function.Signature` is the four-byte Keccak value.
- Source columns are one-based Unicode code points and byte offsets are zero-based UTF-8 ranges. Both ends are
  half-open and neither is an LSP position, because SARIF declares `columnKind: unicodeCodePoints` and
  W3Solidity does its own conversion to editor positions.
- Exact contract identity is `absPath#Contract`, and function identity includes the canonical selector. Duplicate
  names are never resolved by map order, because scan output must be deterministic. Ambiguous queries fail with
  sorted candidates.
- Keep source/cache parity, deterministic ordering, and exact identities in every change.
- Parse loss is loud: `parse.recovered` and `parse.skipped` appear on stderr and in report output, and
  `--strict-parse` fails before report generation. Parse loss removes declarations from every detector, so a
  confident finding count could otherwise hide a file the analyzer never read.
- Output cannot overlap the selected source scope, including symlink aliases. Reports render into a sibling stage
  and publish with a rollback backup, so a write failure keeps the previous report generation. Managed paths are
  created exclusively inside that stage.
- WQL is canonical select/from/where, or one-level and/or composition. Unknown keys, merge keys, malformed required
  values, and unsupported aliases fail closed, and template loading is fail-closed unless lenient loading is
  explicitly enabled, because a typo would otherwise produce a silent zero-finding scan.
- The scanner has no model transport, credentials, AI callback, or model-generated verdict. It emits deterministic
  evidence for external consumers, which must not change official scan results.
- A normal scan writes `README.md`, `audit.md`, `results.sarif`, `run.log`, data JSON, and one Markdown deep dive
  per main contract. `--html` adds `audit.html`.
- `--review` requires a fresh output directory and never replaces an existing
  report. It shares findings and diagnostics with full output, and writes one
  copy of each analyzed source, not a cache or an editor report.
- Versioned fact surfaces include authorization, transaction context, and external boundaries
  (`docs/extension-output.md`, `docs/internals.md`).
- Workflow audit facts are versioned and include numbered per-function flow pages with conditions, steps, and
  observed state reads/writes. Runtime coverage is still limited. Human call graphs stay in Markdown/HTML, and AI and
  extension consumers use structured workflow records, because W3Solidity does not parse Markdown or Mermaid.
- Workflows bind direct scalar calls/returns and expand zero/one loop iterations, Yul branches, and source-unit
  functions. Bounded routes are structural evidence, not an exhaustive EVM feasibility proof. Evidence joins
  external boundaries by exact source spans.
- CI baseline comparisons record rule, filter, source-scope, and version provenance. Coverage regression or missing
  metadata cannot imply a resolved finding.
- Contract function sequences follow exact resolved internal helpers. Contract joins do not prove guard dominance,
  same-pool identity, or economic exploitability.
- Mutex suppression requires bounded exact-storage admission replay at every modeled callback in the entry/runtime
  context, because unknown effects or limits never prove safety. The labeled mutex release matrix and EVM controls
  live in `test-data/core/semantic-hardening/mutex/`.
- Builder call graphs resolve exact storage-struct `using` library receivers through mappings, arrays, nested struct
  members, and direct internal `struct storage` returns, keeping library function IDs through JSON caches.
  Ambiguous imports, external helpers, and dynamic roots stay unresolved.

## Read when
Use these maintained references for changes to the scanner.
| When you need | Read |
|---|---|
| Quick start and command overview | `README.md` |
| CLI usage, artifacts, troubleshooting, and release gates | `docs/usage.md` |
| Scan/build/report pipeline | `docs/workflows.md` |
| Architecture and design decisions | `docs/project-overview.md` |
| Implementation and precision details | `docs/internals.md` |
| Go SDK/API reference | `docs/sdk.md` |
| WQL authoring | `docs/wql-syntax.md` |
| Editor-facing JSON artifacts | `docs/extension-output.md` |
| Security and core fixtures | `test-data/README.md` |
