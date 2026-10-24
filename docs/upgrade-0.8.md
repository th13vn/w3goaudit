# Upgrading to W3GoAudit 0.8

The beta-dev W3GoAudit 0.8.0 uses output schema 2.0.0 and the root scan command.
SDK and CLI compatibility are intentionally not preserved during beta.
It pairs with official pack 3.0.1 and W3Solidity 0.2.0. The companion VSIX is
distributed with the core GitHub release; no Marketplace publication is implied.

Reentrancy guard decisions now use bounded storage-transition and callback
proofs, not modifier names or read/write coincidence. Rebuild cached results.
Unsupported proof can add incomplete semantic diagnostics; this may change
`analysisComplete` and opt-in CI outcomes. Known sibling lock resets or unguarded
shared callbacks can prevent suppression even when one entry has a valid lock.

## Install the engine, then rebuild cached results

Use the Go security floor in go.mod or a newer patched toolchain. Rebuild or
reinstall the binary and verify the executable selected by your PATH. The
extension's configured binaryPath overrides PATH. Updating templates alone
cannot install workflow, evidence or baseline changes. The official 20-rule
pack is unchanged and needs no new pack release.

```sh
go build -trimpath -o w3goaudit ./cmd/w3goaudit
./w3goaudit --version
./w3goaudit ./contracts -o ./contracts-audit --html
```

Use go install with the 0.8.0 tag only after that tag is published. A fresh scan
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

Rebuild database caches with the beta binary. The current `cacheFormatVersion`
is `beta-20261022`. Caches missing required canonical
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

Install the new VSIX and select the 0.8.0 core binary. Auto-scan is on by default;
results live under ~/.w3goaudit/results per workspace unless configured
otherwise. Workflow Audit uses stored routes and source ranges, not report
diagrams. Restricted Mode disables the extension because its scanner,
installer and formatter execute external processes.

An exit-zero scan without a new manifest or required artifacts now fails.
Failures, invalid schemas and cancellation retain the previous generation and
index. They do not make those previous results fresh. Refresh From Last Scan
reloads saved output; it does not analyze changed source.
