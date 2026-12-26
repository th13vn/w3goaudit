# Upgrading from W3GoAudit 0.8 to 0.9

v0.8.0 introduced numbered workflows with W3Solidity v0.2.0.
v0.9.0 retains full-report schema 2.0.0 and pack v3.0.1. Its
`--review` profile is a separate source packet, not an editor input or cache.

1. Install v0.9.0 or build it from source. Check the executable on PATH and the
   editor setting `w3solidity.binaryPath` separately.
2. Rescan original source, not a pre-patch database. v0.9.0 pins
   solast-go v0.1.16, which preserves call options and return bindings inside
   `try`. Older databases cannot recover omitted syntax by reloading JSON.
3. Use a full scan for the editor. Use `--review -o <new-directory>` for a
   separate packet with source snapshots. Neither profile installs dependencies.

Reentrancy guard decisions now use bounded storage-transition and callback
proofs, not modifier names or read/write coincidence. Rebuild cached results.
Unsupported proof can add incomplete semantic diagnostics; this may change
`analysisComplete` and opt-in CI outcomes. Known sibling lock resets or unguarded
shared callbacks can prevent suppression even when one entry has a valid lock.

## Install the engine, then rebuild cached results

Use the Go security floor in go.mod or a newer patched toolchain. Rebuild or
reinstall the binary and verify the executable selected by your PATH. The
extension's configured binaryPath overrides PATH. Updating templates alone
cannot install workflow, evidence or baseline changes. No rule update is needed to enable the new parser or report profile.

```sh
go build -trimpath -o w3goaudit ./cmd/w3goaudit
./w3goaudit --version
./w3goaudit ./contracts -o ./contracts-audit --html
```

A fresh full scan
creates data/workflows.json and updates the canonical manifest and data files.
Data files are the consumer contract; human
Markdown, Mermaid and HTML are not machine input.

## Workflows and evidence

Functions have numbered structural routes with conditions, code steps, state
accesses, result and omissions. Read each route's exact/bounded status. Loops
use bounded expansion, dynamic calls and unsupported constructs retain limits,
and a listed route is not a solver proof of EVM feasibility. Reverted routes
must not be read as committed state effects. General storage aliases,
cross-callback order and economic exploitability remain outside this proof.

Use extract evidence for bounded structured packets and source-bound paging.
Run extract evidence --help for function, contract, state, flow, finding and
occurrence targets and budget flags. Human diagrams stay in reports.

Rebuild database caches with the new binary. The current `cacheFormatVersion`
is `beta-20261223`. Caches missing required canonical
fields are rejected instead of being reinterpreted.
Current semantic/workflow capability versions and exact source, owner, MRO and
entry references are required before analysis. Corrupt caches return a rebuild
error rather than silently reducing detector coverage.
Main and entry inventories must equal the declaration-derived inventory, and
resolved call edges must point to existing scopes. Missing records are rejected,
not silently reconstructed.
Only `overview`, `source`, `evidence`, and `diff` are supported extract commands. Repeated evidence queries
must use the returned cursor without changing the source or query.

## CI baselines

```sh
./w3goaudit ./contracts -o ./contracts-audit
./w3goaudit ./contracts -o ./next-audit \
  --baseline ./contracts-audit/data/findings.json --fail-on-new
```

Baseline policy is opt-in. Default scans retain their previous exit behavior.
New finding and occurrence identities are based on exact declaration/source
operations rather than absolute checkout paths or line numbers alone. Keep
the provenance in findings.json. Rebaseline after upgrading: mismatched core,
parser, rule, filter or scope metadata cannot prove a disappearance resolved.
Missing legacy provenance and incomplete coverage leave disappearances
unverified. Coverage loss can fail CI even when raw finding counts match.

## W3Solidity

Use W3Solidity v0.2.0 with a compatible full-report binary. Select your local
build for the v0.9.0 changes. Automatic scanning is on by default;
results live under ~/.w3goaudit/results per workspace unless configured
otherwise. Workflow Audit uses stored routes and source ranges, not report
diagrams. Restricted Mode disables the extension because its scanner,
installer and formatter execute external processes.

An exit-zero scan without a new manifest or required artifacts now fails.
Failures, invalid schemas and cancellation retain the previous generation and
index. They do not make those previous results fresh. Refresh From Last Scan
reloads saved output; it does not analyze changed source.
