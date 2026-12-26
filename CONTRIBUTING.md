# Contributing to w3goaudit

Thanks for your interest! w3goaudit is a Go static-analysis engine for Solidity
with a YAML-based detection language (WQL). The most valuable contributions are
**new detectors** — and you can write one without touching Go.

## Ground rules

Use only self-contained synthetic fixtures. Never include credentials, audit
records, generated output, machine paths or non-official rule files in a patch.
Check the staged content, comments, commit message and exported tree. A clean
working directory does not clear sensitive data from history.

- Discuss non-trivial changes in an issue first.
- Every code change must keep `go build ./...`, `go test ./...`, `go vet ./...`,
  and `gofmt -l ./cmd ./pkg ./templates` (empty output) green.
- Update the relevant guides in `docs/` and the CLI examples when behavior changes.
- New detectors **and** engine changes need tests (vulnerable + safe fixtures).

## Dev setup

Use the Go security floor declared by `go.mod`; local and
external automation should read the same file rather than maintaining a second
version string. Use that version or a newer patched toolchain and rerun govulncheck.

```bash
git clone https://github.com/th13vn/w3goaudit
cd w3goaudit
go build -o w3goaudit ./cmd/w3goaudit
go test ./...
```

## Release gates

Run formatting, `go mod tidy -diff`, vet, staticcheck, and gocyclo (no
functions over 35 in `cmd` or `pkg`). Check Markdown links and run the normal,
race and shuffled Go tests. Build for the host and Linux ARM64 and run
govulncheck. Scan the public fixtures with the official pack and validate the
manifest, JSON, SARIF and offline HTML. Maintainers run the separate local
quality gate before release.

Do not commit audit packets, raw scan output, work notes or release checksums.

## Write your first detector in 5 minutes

A WQL document is meta plus one query: block. Example: flag
`block.timestamp` used inside a `require` (a weak time guard).

1. **Write the template** — `templates/official/medium/timestamp-guard.yaml`
   (official templates live under a `critical/`, `high/`, or `medium/` severity
   subdirectory), in
   **WQL** (`query:` containing `select`/`from`/`where`):

   ```yaml
   meta:
     id: SEC-TIME-001
     title: block.timestamp used in a require guard
     severity: MEDIUM
     confidence: MEDIUM
     description: >
       block.timestamp is miner-influenceable; using it directly in a guard can
       be gamed within a ~15s window.
     recommendation: Avoid timestamp-based guards for security-critical checks.

   query:
     select: member        # expr.member_access
     from: function
     where:
       - name: "block\\.timestamp"
       - in: { block: require }   # nested inside a require(...) guard
   ```

   See `docs/wql-syntax.md` for the full `select`/`from`/`where` reference
   (block-kind, attribute, and preset catalogs, plus query-level `and:`/`or:`
   composition), and the existing `templates/official/` tree for idiomatic
   examples. WQL (`meta` plus one `query:` block) is the only accepted public YAML
   schema; unknown keys are rejected at load.

2. **Write fixtures** — `test-data/security/timestamp-guard.sol` with a
   `Vulnerable*` contract that should match and a `Safe*` contract that must
   not (to prove you didn't introduce a false positive).

3. **Run it:**

   ```bash
   go build -o w3goaudit ./cmd/w3goaudit
   ./w3goaudit test-data/security/timestamp-guard.sol \
     --template templates/official/medium/timestamp-guard.yaml
   ```

   Confirm only the `Vulnerable*` contract is flagged. Bad templates fail fast
   at load with an actionable message (unknown block kind/preset/attribute,
   `select` omitted with no AST-level matcher in `where`, invalid regex, etc.).

4. Document the proposed behavior and its limits using synthetic examples.

5. After review, keep approved official files and their documented inventory in sync with the companion pack. Do not distribute draft rules.

## Engine / Go changes

Common entry points:

- AST kinds / parsing — `pkg/builder/ast_builder.go`, `pkg/types/ast.go`
- WQL operators / matchers — `pkg/engine/template.go`, `pkg/engine/verify.go`
- Report formats — `pkg/report/`
- CLI flags — `cmd/w3goaudit/`

Public template YAML contains `meta` plus one `query:` block. Internally,
lowering compiles that WQL into evaluator `Template`/`QueryBlock`/`Rule` IR;
when changing that IR, keep its context `filter` and AST `match` layers cleanly
separated because validation and execution depend on the distinction.

## Reporting bugs

False positives / negatives: open an issue with the minimal Solidity input, the
template/command, what you expected, and what you got. For vulnerabilities in
the tool itself, see [SECURITY.md](./SECURITY.md).
