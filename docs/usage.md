# W3GoAudit Usage Guide

Complete guide for using W3GoAudit as a CLI tool and Go SDK.

---

## Table of Contents

- [Installation](#installation)
- [Competitive Benchmark](#competitive-benchmark)
- [CLI Usage](#cli-usage)
  - [Default Scan (No Subcommand)](#default-scan)
  - [Result Folder Layout](#result-folder-layout)
  - [Build Command](#build-command)
  - [Extract Commands](#extract-commands)
  - [Completion Command](#completion-command)
  - [Version and Help](#version-and-help)
- [SDK Usage](#sdk-usage)
- [Result Folder & Artifacts](#result-folder--artifacts)
- [Configuration](#configuration)
- [Templates & Updates](#templates--updates)
- [Troubleshooting](#troubleshooting)

---

## Installation

### Prerequisites

- The Go security floor declared by `go.mod`, also required for `--update`.
  Use that version or a newer security-patched toolchain.
- **Git** only if building from a clone

### Install via Go (recommended)

```bash
# Install directly from the module
go install github.com/th13vn/w3goaudit/cmd/w3goaudit@latest

# Verify installation (ensure $GOPATH/bin is on your PATH)
w3goaudit version
```

On first run, w3goaudit creates `~/.w3goaudit/` (config + template home) and
attempts to download the published template pack — see
[Templates & Updates](#templates--updates). It falls back to the embedded
official pack when offline, so it always works out of the box.

### Build from Source

```bash
# Clone the repository
git clone https://github.com/th13vn/w3goaudit
cd w3goaudit

# Build the binary
go build -o w3goaudit ./cmd/w3goaudit

# Optionally, move to PATH
sudo mv w3goaudit /usr/local/bin/

# Verify installation
w3goaudit version
```

For source contributors, use the Go version from `go.mod` and run formatting,
`go mod tidy -diff`, vet, staticcheck v0.6.1/gocyclo v0.6.0, Markdown link
checks, normal/race/shuffled tests, host and Linux ARM64 builds, govulncheck
v1.1.4, an official-template scan with manifest/JSON/SARIF/offline-HTML
validation, and the Docker Compose competitive benchmark (precision >= 0.65,
recall >= 0.95, zero failed cases) locally or in user-owned external
automation.

### Self-Update

```bash
# Re-runs `go install …@latest` to upgrade w3goaudit in place
w3goaudit --update      # or -u
```

`--update` uses your local Go toolchain (no platform binaries are shipped). If
`go` is not on your PATH it reports a clear message instead of failing opaquely.

---

## Competitive Benchmark

The w3goaudit-only quality gate runs via the local CLI — no Docker required:

```bash
go build -o /tmp/w3goaudit ./cmd/w3goaudit
python3 scripts/benchmark/run_benchmark.py --suite competitive --tools w3goaudit \
  --w3goaudit-bin /tmp/w3goaudit --out benchmarks/results/latest
python3 scripts/benchmark/assert_thresholds.py benchmarks/results/latest/benchmark.json
```

Docker Compose is the supported host entry point for the **multi-tool
comparison** against the pinned scanners (Slither/Semgrep/4naly3er); its
Dockerfile derives and verifies the Go version directly from the repository's
`go.mod`.

```bash
docker compose -f scripts/benchmark/compose.yaml run --rm benchmark
```

Both lanes own only `benchmarks/results/<RUN_NAME>/` at run time; durable
results are stored as tracked dated reports in `benchmarks/`
(`yyyy-mm-dd-<commit-slug>.md`). The image verifies the reviewed generated-lock
hash for the pinned 4naly3er commit. See
[`scripts/benchmark/README.md`](../scripts/benchmark/README.md) for suites and tool selection.

---

## CLI Usage

### Default Scan

**Scan Solidity contracts and write a result folder.**

When no subcommand is given, w3goaudit runs the default scan. It is the scan —
there is no `scan` subcommand. The terminal shows staged progress and a summary;
the full results are written to a **result folder** (see
[Result Folder Layout](#result-folder-layout)):

1. **Progress** — `▶ Reading sources`, `▶ Building database`, `▶ Scanning`, `▶ Writing report`
2. **Summary header** — severity counts, elapsed time, contract count
3. **Findings** — grouped by severity. The console shows **titles only** (one
   line per finding) to stay within terminal width; full per-finding detail
   (location, reachability trace, related matched sites, message,
   recommendation) is written to the result folder (`audit.md`,
   `data/findings.json`). Re-run with
   `--verbose` to tee the full detail to the terminal as well.
4. **⚠ Unresolved references** — bases/imports the builder could not resolve (when any)
5. **Result location** — where the folder landed

The resolved result folder must be separate from the selected source scope.
W3GoAudit rejects an output that equals, contains, or is contained by the scan
scope after resolving symlink aliases. The rejection occurs before `run.log`
or any report file is created. A `--db` scan uses the cached `scanTarget`, with
`projectRoot` as the fallback for older databases.

#### Basic Syntax

```bash
w3goaudit <path> [flags]
w3goaudit --db <data/database.json> [flags]
```

#### Flags

Every flag has a long and short form.

| Flag                         | Short | Type   | Description                                                                                                                                                      |
| ---------------------------- | ----- | ------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--output`                   | `-o`  | string | Result folder path. It must not equal, contain, or be contained by the source scope. Default: a folder named after the scanned project dir (or `.sol` file stem); `-audit` is appended if needed |
| `--template`                 | `-t`  | string | Template file or directory. Precedence: `--template` > `~/.w3goaudit/templates/` (when populated) > embedded official pack                                       |
| `--db`                       | `-d`  | string | Load a pre-built database JSON (e.g. `data/database.json`) instead of parsing source                                                                           |
| `--verbose`                  | `-v`  | bool   | Show detailed progress on the terminal. Full detail is **always** written to `run.log` regardless of this flag                                                   |
| `--severity`                 | `-s`  | string | Report **exactly** these severities, comma-separated (e.g. `high,critical`)                                                                                      |
| `--min-severity`             | `-m`  | string | Report findings at or above this threshold (`critical`/`high`/`medium`/`low`/`info`)                                                                             |
| `--include`                  | `-i`  | string | Comma-separated template-ID glob(s); only matching findings are reported                                                                                         |
| `--exclude`                  | `-e`  | string | Comma-separated template-ID glob(s); matching findings are suppressed                                                                                            |
| `--list-templates`           | `-l`  | bool   | List the templates that would run (id, severity, confidence, title) and exit — **no path needed**                                                                |
| `--html`                     | `-H`  | bool   | Also emit audit.html into the result folder                                                                                                                      |
| `--stdout`                   | `-q`  | bool   | Print the summary to the terminal only; write **no** files                                                                                                       |
| `--no-color`                 |       | bool   | Disable ANSI color in console output; `NO_COLOR` env always wins                                                                                                 |
| `--ignore-invalid-templates` |       | bool   | Skip invalid templates in a directory instead of failing the scan                                                                                                |
| `--strict-imports`           |       | bool   | Fail when any Solidity import is unresolved; applies identically to source builds and persisted `--db` diagnostics                                               |
| `--strict-parse`             |       | bool   | Fail when any Solidity source could not be fully parsed (`parse.recovered`/`parse.skipped`); same source/`--db` parity                                            |
| `--update-templates`         | `-T`  | bool   | Refresh `~/.w3goaudit/templates` from the latest published release and exit                                                                                      |
| `--update`                   | `-u`  | bool   | Update w3goaudit itself via `go install …@latest` and exit                                                                                                       |

> `--severity` (exact set) and `--min-severity` (threshold) are **mutually
> exclusive** — setting both is an error.

**Behavior notes:**

- **Markdown is the human format and JSON lives in `data/`** — there are no
  scan-format flags. SARIF (`results.sarif`) and the verbose
  `run.log` are always written.
- The result folder is **overwritten in place** on a re-scan; the `contracts/`
  tree is regenerated wholesale, so no stale per-contract folders survive.
- `--template README.md` is rejected before YAML parsing — only `.yaml` /
  `.yml` files or directories are accepted.
- Template directories fail closed by default. A malformed template, missing
  `meta.id`, missing `meta.severity`, or a directory with zero valid templates
  returns an error. Use `--ignore-invalid-templates` only for mixed/ad-hoc
  directories where skipping bad files is intentional.
- Import resolution is tolerant by default, but every unresolved import is
  persisted as a database diagnostic and warned on stderr. `--strict-imports`
  converts that same diagnostic into an error for both source scans and
  `--db` cache scans, so cache reuse cannot silently weaken the policy.
- Parse coverage is tolerant by default too, but it is never silent. Any
  `parse.recovered`/`parse.skipped` diagnostic is summarized on stderr during the
  build and again in the console result, naming the affected files. This is a
  stronger failure than an unresolved import: an unresolved reference leaves the
  AST intact and only imprecise, whereas parse loss means the affected
  declarations do not exist for **any** detector, so a confident-looking finding
  count can hide a file the analyzer never read. `--strict-parse` converts it to
  an error, with the same source/`--db` parity as `--strict-imports`.
- `NO_COLOR` (https://no-color.org) is honored everywhere — the summary header,
  per-section emoji, and severity icons all suppress.
- **Location attribution points at the dangerous statement.** Every
  `Location` field — file, line, columns, bytes, contract, function — describes the
  matched node. The entry point is not lost: it is carried by `entryPoint` (the
  auditor-actionable "fix here" hop) and `reachability`.
  Entry point and reachability carry caller context separately.
- Columns are one-based, half-open Unicode code points. Bytes are zero-based,
  half-open UTF-8 offsets. These fields are not LSP positions.

> The scan writes Markdown, SARIF, JSON, and `run.log` by default. Extract
> commands retain their separate `--format=md|json` option.

#### Examples

**Scan a directory → `./contracts/` result folder (default name):**
```bash
w3goaudit ./contracts/
```

**Scan one file into a named folder:**
```bash
w3goaudit Token.sol -o audit/
```

**Use a custom template directory:**
```bash
w3goaudit ./contracts/ -t ./my-templates/
```

**Only high + critical findings (exact set):**
```bash
w3goaudit ./contracts/ -s high,critical
```

**Threshold instead of exact set:**
```bash
w3goaudit ./contracts/ -m medium -e 'HIGH-WEAK-PRNG'
```

**Also emit the HTML mirror:**
```bash
w3goaudit ./contracts/ -H
```

**Print summary only, write nothing:**
```bash
w3goaudit ./contracts/ -q
```

**Re-scan a pre-built database (faster, no rebuild):**
```bash
# Build once
w3goaudit build ./contracts/ -o db.json

# …or reuse the DB (data/database.json) from a previous scan
w3goaudit -d ./contracts/data/database.json
```

**Fail closed on unresolved imports (source or cache):**
```bash
w3goaudit ./contracts/ --strict-imports
w3goaudit -d ./contracts/data/database.json --strict-imports

# Fail when any source could not be fully parsed.
w3goaudit ./contracts/ --strict-parse
```

**List the active template set (no path required):**
```bash
w3goaudit -l
```

**Verbose terminal output (full detail is always in run.log):**
```bash
w3goaudit ./contracts/ -v
```

#### Console Output Example

```
▶ Reading sources: ./contracts/
▶ Building database: 5 files, 8 contracts, 45 functions
▶ Scanning: 20 official templates (~/.w3goaudit/templates)
▶ Writing report: ./contracts-audit

2 findings: 2 HIGH · scanned 3 contracts in 131ms

── Findings ────────────────────────────────────────────────────

  🟠 HIGH (2 findings)
  ────────────────────────────────────────────────────────
  1. Potential Reentrancy
  2. Unchecked ERC20 transfer return value

  ════════════════════════════════════════════════════════
  Scan Complete. Total Issues: 2
  (full detail in the result folder; re-run with --verbose for console detail)

📂 Results written to: ./contracts-audit
   README.md · audit.md · results.sarif · run.log
   data/ (manifest.json, findings.json, overview.json, diagnostics.json, database.json, nav.json, explorer.json, xref.json)
   contracts/<source-path>__<Contract>.md
```

---

### Result Folder Layout

Every scan (unless `--stdout/-q`) writes an opinionated result folder for a
human auditor and stable machine consumers:

```
<output>/
├── README.md              # bounded landing page and priority links
├── audit.md               # consolidated project audit and full findings
├── audit.html             # only with --html
├── results.sarif          # SARIF 2.1.0 (always)
├── run.log                # full verbose detail (always; replaces --log)
├── data/                  # machine-readable output
│   ├── manifest.json      # machine discovery index, written last
│   ├── database.json      # canonical DB — reuse via --db data/database.json
│   ├── findings.json
│   ├── overview.json
│   ├── diagnostics.json    # analysis-quality diagnostics; [] when complete
│   ├── interactions.json   # deterministic external-boundary evidence
│   ├── workflows.json      # numbered per-function flow audit inventory
│   ├── hunter.json         # ranked entry-point reading order
│   ├── authorization.json  # versioned authorization evidence
│   ├── nav.json           # extension navigation index (symbols, callers, interfaceImpl)
│   ├── explorer.json      # extension explorer model (per-contract constants/storage/entries/getters)
│   └── xref.json          # extension cross-reference index (declarations[] + references[])
└── contracts/<source-path>__<Contract>.md
                            # findings, architecture, state, interactions, workflows
```

**Naming and artifact discovery:**

- The default folder name is the scanned project directory name (or the `.sol`
  file stem). `-o/--output` overrides the full path. If the default would equal
  the scanned directory, `-audit` is appended so source is never overwritten.
  `config.yml: output.base_dir` redirects where default-named folders are created.
- Contract reports use `contracts/<source-path>__<Contract>.md`. Portable
  sanitation, component length limits, and deterministic SHA-256 suffixes
  prevent collisions after path sanitation.
- The `contracts/` tree is regenerated wholesale on every run, so a re-scan is
  idempotent and cannot retain the old fragmented contract layout.
- `data/database.json` is the **only** copy of the database; reuse it with
  `--db data/database.json`.
- `data/diagnostics.json` is always present. It distinguishes analyzer coverage
  loss (unresolved imports/bases, parser recovery/skips, invalid locations,
  unresolved identity) from security findings and is identical for source and
  equivalent `--db` scans.
- `data/manifest.json` is written last. `projectRoot` is the detected
  project root; `scanTarget` is the selected file/directory represented by the
  database. It exposes
  `analysisComplete`, diagnostic counts, separate declaration-category counts,
  and only those optional HTML paths that were actually emitted. Canonical
  discovery uses `files.audit`, optional `files.auditHtml`, and
  `contracts[].report` is the canonical contract-report reference.

Each `contracts/<source-path>__<Contract>.md` deep dive combines:

- **Signature** — selector, 4-byte hash, `payable`, pragma version of the file
- **Auth / Access Control** — modifiers, inline `msg.sender` checks, an explicit
  **⚠ Unprotected** marker when neither is present, and a **⚠ tx.origin** warning
- **Guards / Checks** — every `require` / `assert` / `revert` condition
- **Branch Conditions** — `if` conditions that gate logic
- **State Effects** — state variables written transitively, the functions that
  write them, and the entries that reach a writer
- **Call Workflow** — a Mermaid call-graph diagram (internal → external/library/ETH calls)
- **External Interactions** — exact entry-reachable external and low-level call
  edges, with unresolved targets labeled instead of guessed

---

### Build Command

**Build contract database without running security scans.**

```bash
w3goaudit build <path> -o <output.json> [flags]
```

#### Flags

| Flag                  | Type   | Required | Description                                  |
| --------------------- | ------ | -------- | -------------------------------------------- |
| `-o, --output <file>` | string | **Yes**  | Output JSON file path                        |
| `--db <file>`         | string | No       | Load existing database instead of rebuilding |
| `--verbose[=<file>]`  | string | No       | Enable verbose logging; omit the value for stdout or provide a log-file path |
| `--strict-imports`    | bool   | No       | Fail before writing JSON when an import diagnostic is unresolved |
| `--strict-parse`      | bool   | No       | Fail before writing JSON when any source could not be fully parsed |

#### Examples

```bash
w3goaudit build ./contracts/ -o database.json
w3goaudit build ./contracts/ -o database.json --verbose
w3goaudit build ./contracts/ -o database.json --verbose=/tmp/build.log
w3goaudit build ./contracts/ -o database.json --strict-imports
w3goaudit build ./contracts/ -o database.json --strict-parse
```

The resulting `database.json` can later be re-scanned with
`w3goaudit --db database.json`.

---

### Extract commands

The supported extract commands are overview, source, evidence, and diff. JSON is the default output and every JSON document carries schemaVersion 2.0.0. Pass --format=md for a human-readable projection. Removed command names fail as unknown commands.

```bash
w3goaudit extract overview ./contracts/ --format=json
w3goaudit extract source withdraw --db database.json --format=json
w3goaudit extract evidence --function "/abs/Vault.sol#Vault.withdraw(uint256)" --db database.json --format=json
w3goaudit extract diff --db1 old.json --db2 new.json --format=json
```

### Completion Command

**Generate shell completion scripts.**

```bash
w3goaudit completion [bash|zsh|fish|powershell]
```

#### Setup

**Bash:**
```bash
source <(w3goaudit completion bash)
# Or add to .bashrc:
echo 'source <(w3goaudit completion bash)' >> ~/.bashrc
```

**Zsh:**
```bash
w3goaudit completion zsh > "${fpath[1]}/_w3goaudit"
```

**Fish:**
```bash
w3goaudit completion fish | source
```

---

### Version and Help

```bash
w3goaudit version
w3goaudit --help
w3goaudit build --help
w3goaudit extract --help
w3goaudit extract evidence --help
```

---

## SDK Usage

Use W3GoAudit as a Go library in your projects.

### Installation

```bash
go get github.com/th13vn/w3goaudit
```

### Basic Example

```go
package main

import (
    "fmt"
    "log"

    "github.com/th13vn/w3goaudit/pkg/builder"
    "github.com/th13vn/w3goaudit/pkg/engine"
    "github.com/th13vn/w3goaudit/pkg/reader"
)

func main() {
    r := reader.NewWithOptions(reader.Options{})
    sources, err := r.Read("./contracts/")
    if err != nil { log.Fatal(err) }

    b := builder.NewWithOptions(builder.Options{})
    db, err := b.Build(sources)
    if err != nil { log.Fatal(err) }

    e := engine.NewWithOptions(db, engine.Options{})
    tmpl, err := engine.LoadTemplate("./template.yaml")
    if err != nil { log.Fatal(err) }

    findings := e.Execute(tmpl)
    fmt.Printf("Found %d issues\n", len(findings))
}
```

### API Reference

See [SDK Documentation](./sdk.md) for full API reference.

---

## Result Folder & Artifacts

A scan writes one result folder (see [Result Folder Layout](#result-folder-layout)).
`results.sarif`, `run.log`, and the `data/` JSON are always produced; the HTML
mirror is opt-in via `--html/-H`.

Finding ordering and generated content are deterministic, but real
`generatedAt` timestamps vary between runs. SDK callers that need a byte-stable
bundle can inject a fixed clock through `report.GeneratorOptions.Now` and
`report.BundleOptions.Now`; the bundle uses that one UTC instant consistently.

### Console (Terminal)

Staged progress lines, then a one-line summary header:

```
2 findings: 2 HIGH · scanned 3 contracts in 131ms
```

ANSI color is auto-disabled when stdout isn't a TTY (so piped output stays clean).
`--no-color` and the `NO_COLOR` env var also disable color. When a rule matched in
an internal helper the entrypoint reaches, each finding carries a reachability
continuation under its `Location:` line:

```
Location: …/Vault.sol:352 in _commit()
↳ via VulnerableSwappedArgsForward.depositFrom() ⇒ …_stage() ⇒ …_commit()
↳ fix-here: VulnerableSwappedArgsForward.depositFrom
```

By default the console lists **finding titles only** (one line each) so output
fits the terminal; the `Location:`/`Confidence:`/`Details:` block and the
reachability continuation shown above are printed to the terminal only under
`--verbose`. The full detail is always written to `audit.md` and
`data/findings.json` in the result folder.

### Markdown – consolidated audit and contract deep dives

| File | Content |
| ---- | ------- |
| `README.md` | Bounded headline counts, analysis status, priority groups, and navigation |
| `audit.md` | Complete findings and evidence, metrics, rules hit, contract surface, state/interaction summary, and machine links |
| `contracts/<source-path>__<Contract>.md` | Exact contract findings, architecture, state matrix, external interactions, and collapsible entry workflows |

### JSON — `data/`

Machine-readable mirror; each carries `schemaVersion: "2.0.0"`.

| File                   | Content                                                           |
| ---------------------- | ----------------------------------------------------------------- |
| `data/database.json` | Canonical database (reusable via `--db`); carries scan target, source snapshots, exact MRO IDs, and diagnostics |
| `data/overview.json` | `{ schemaVersion, tool, generatedAt, projectRoot, scanTarget, analysisComplete, diagnosticCounts, stats, overview }` |
| `data/findings.json` | `{ schemaVersion, tool, generatedAt, counts, findings[] }`        |
| `data/diagnostics.json` | `{ schemaVersion, generatedAt, analysisComplete, counts, diagnostics[] }`; always emitted |
| `data/interactions.json` | Timestamp-free external-boundary evidence; unavailable in-memory fact families are labeled instead of guessed |
| `data/workflows.json` | Numbered function flows with conditions, ordered steps, state reads/writes, results and explicit limits; diagram-free machine data |
| `data/hunter.json` | Timestamp-free entry-point reading order projected from boundary and authorization facts |
| `data/authorization.json` | Versioned authorization facts for exact function/scope consumers |
| `data/nav.json` | `{ schemaVersion, symbols[], callers[], interfaceImpl[] }` — navigation index for the VSCode extension |
| `data/explorer.json` | `{ schemaVersion, contracts[] }` — per-deployable-contract constants/storage/entryFunctions/getters, for the extension's explorer tab |
| `data/xref.json` | `{ schemaVersion, declarations[], references[] }` — precise, type-resolved cross-reference index: jump targets plus every bound occurrence (`refId` + `refKind`), for regex-free go-to-definition and find-references |

See [`docs/extension-output.md`](./extension-output.md) for the full `nav.json` / `explorer.json` / `xref.json` schema.

Each finding includes optional `references[]`, `fix`, and `recommendation`.
Findings can also carry structured context fields:

```jsonc
{
  "location": { "file": "...", "contract": "...", "function": "...", "line": 352 },
  "primaryAst": { "kind": "call.external", "name": "transferFrom", "startLine": 0 },
  "reachability": {
    "steps": [
      { "contract": "VulnerableSwappedArgsForward", "function": "depositFrom", "visibility": "external", "line": 344 },
      { "contract": "VulnerableSwappedArgsForward", "function": "_stage",      "visibility": "internal", "line": 348 },
      { "contract": "VulnerableSwappedArgsForward", "function": "_commit",     "visibility": "internal", "line": 352 }
    ]
  },
  "entryPoint": { "contract": "VulnerableSwappedArgsForward", "function": "depositFrom" },
  "related": [
    {
      "label": "payable msg.value entrypoint",
      "file": ".../Vault.sol",
      "contract": "Vault",
      "function": "depositETH",
      "line": 120,
      "kind": "decl.function",
      "name": "depositETH"
    }
  ]
}
```

`reachability.steps[0]` is the externally-callable entry; the last step hosts the
dangerous statement. `entryPoint` is the auditor-actionable fix-here pointer.
`related[]` lists every source site that contributed to a multi-condition
finding, such as each payable `msg.value` function and the inherited multicall
function in a contract-scope combination rule. Each entry's `label` is taken
from the matched `where`-level `and:` branch's `label:` field in the template
(falling back to `condition N` when the branch has none).

### HTML (`--html/-H`) – accessible and offline

| File | Content |
| ---- | ------- |
| `audit.html` | One self-contained project audit with full escaped finding evidence, metrics, limitations, human call-graph diagrams, numbered workflow details, contract/state indexes, and machine links |

The document uses semantic landmarks, severity labels, focus rings, a
skip-to-findings link, and print styling. The graph asset is embedded, so
opening the report makes no CDN request.

### SARIF — `results.sarif`

Always written (single file — schema requirement).

- SARIF 2.1.0, portable relative URIs + `originalUriBaseIds.srcRoot`
- Severity → SARIF level: `CRITICAL`/`HIGH` → `error`, `MEDIUM` → `warning`, `LOW`/`INFO` → `note`
- `properties.security-severity` carries a CVSS-style 0–10 score (GitHub Code Scanning)
- One rule entry per unique TemplateID; one result entry per finding
- Every run declares `columnKind: unicodeCodePoints`. `startColumn`/`endColumn`
  are one-based, half-open Unicode-code-point columns. W3GoAudit's byte offsets
  are zero-based, half-open UTF-8 bytes and are deliberately not emitted as
  SARIF `charOffset`/`charLength`.
- For findings that traversed an internal call chain, `result.relatedLocations[]`
  lists every hop from entry to host; `result.properties.entryPoint` and
  `result.properties.primaryAst` carry the fix-here pointer and matched AST node

---

## Configuration

### `~/.w3goaudit/config.yml`

On first run, w3goaudit creates `~/.w3goaudit/` and writes a default `config.yml`.
Every key is a default that any CLI flag overrides.

```yaml
templates:
  dir: ""                          # template home ("" = ~/.w3goaudit/templates)
  repo: th13vn/w3goaudit-templates # releases source for --update-templates
output:
  base_dir: ""                     # "" = current dir; else write result folders here
  html: false                      # also emit audit.html
scan:
  min_severity: ""                 # default --min-severity threshold
  strict_imports: false            # fail when any source/cache import is unresolved
  strict_parse: false              # fail when any source could not be fully parsed
  exclude_paths:                   # reserved: paths skipped during discovery
    - node_modules
    - lib
    - out
    - "**/test/**"
    - "**/mocks/**"
  workers: 0                       # reserved: 0 = auto
report:
  repo_base: ""                    # reserved: "" = relative source links; else a repo base URL
color: auto                        # auto | never
```

The keys consumed today are `templates.dir`, `templates.repo`, `output.base_dir`,
`output.html`, `scan.min_severity`, `scan.strict_imports`, `scan.strict_parse`,
and `color`. The removed scanner-side AI review config is rejected explicitly;
model configuration belongs to a future external Assistant workflow.
`scan.exclude_paths`,
`scan.workers`, and `report.repo_base` are reserved for future use.

### Project Detection

W3GoAudit automatically detects:
- **Foundry:** `foundry.toml`
- **Hardhat:** `hardhat.config.js` or `.ts`
- **Truffle:** `truffle-config.js`

### Excluded Directories

Automatically skipped: `node_modules/`, `out/`, `artifacts/`, `cache/`, `test/`, `lib/`, `mocks/`, `broadcast/`, `certora/`

Directory scans also skip Foundry test and script files by name (`*.t.sol`,
`*.s.sol`) wherever they sit. A file passed explicitly is still scanned.

### Environment Variables

| Variable     | Effect                                                            |
| ------------ | ----------------------------------------------------------------- |
| `NO_COLOR=1` | Disable ANSI color in the console output (also via `--no-color`). |

---

## Templates & Updates

w3goaudit provisions templates nuclei-style — from the latest GitHub Release of
the templates repo, **not** via `git clone`.

### Precedence

`--template <path>` > `~/.w3goaudit/templates/` (when populated) > the embedded
official pack (always available, offline fallback).

### First-run download

On first run, if `~/.w3goaudit/templates/` is empty, w3goaudit downloads the
`zipball` of the latest release of `th13vn/w3goaudit-templates`
(https://github.com/th13vn/w3goaudit-templates — release `v2.0.0+`, released pack
inventory may differ from the embedded 20-template fallback),
extracts the `.yaml`/`.yml`/`.md` files into the home, and records the tag in
`templates/.version`. If the download fails (offline, repo/release unreachable),
it falls back to the embedded pack — no hard failure, just a notice.

> **Compatibility:** w3goaudit v0.4 uses canonical WQL (`select`/`from`/`where`).
> Fetch **w3goaudit-templates v2.0.0+**, which is authored in that syntax; the
> older `v1.0.x` pack (`scope`/`filter`/`match`) will not load on v0.4. The
> embedded fallback pack always matches the engine.

Archive handling is resource-limited: 64 MiB compressed, 8 MiB per extracted
file, 128 MiB total decompressed, 4,096 accepted files, and 8,192 total ZIP
entries. Extraction is staged beside the destination and swapped into place;
the prior directory is restored if installation fails. GitHub source zipballs
are authenticated by TLS but do not provide a digest/signature, so the managed
pack is not independently content-authenticated.

### `--update-templates / -T`

```bash
w3goaudit --update-templates    # or -T
```

Queries the latest release tag; if newer than the local `.version` it downloads
and replaces the home, otherwise reports "already up to date". If no published
release is reachable, it prints a graceful notice (using the embedded pack) and
exits 0 — not an error.

---

## Troubleshooting

### Common Issues

| Problem                               | Solution                                                                                          |
| ------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `No Solidity files found`             | Check path, ensure `.sol` files aren't in excluded dirs                                           |
| `Template not found`                  | Use absolute path or relative from current directory                                              |
| `Parse errors`                        | Ensure valid Solidity syntax                                                                      |
| `No findings`                         | Use `--verbose` to verify templates loaded and matched, or inspect `run.log` in the result folder |
| `Permission denied`                   | Check file permissions                                                                            |
| `Out of memory`                       | Scan subdirectories separately, use `build` to cache                                              |
| `extract evidence` returns no flows | Inspect call-graph diagnostics and exact target metadata. Rebuild the database when required canonical fields are missing. |

### Verbose Debugging

```bash
w3goaudit ./contracts/ --verbose   # tee detail to the terminal
# Full detail is always captured in <output>/run.log, regardless of --verbose.
```
