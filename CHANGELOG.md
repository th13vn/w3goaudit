# Changelog

All notable changes to w3goaudit are documented here. This project adheres to
[Semantic Versioning](https://semver.org/). Output changes note the `data/*.json`
`schemaVersion`.

## v0.9.0 - 2026-12-26

Includes the v0.8.1 and v0.8.2 changes below. Use `--review -o <new-directory>`
for a compact source packet. It preserves findings and diagnostics and indexes
source snapshots by original path, with spans for helpers and modifiers. For
editor navigation, workflows, SARIF or database reuse, keep the default full
report. Full-report schema 2.0.0 and the 20 rule definitions from pack v3.0.1 are
unchanged. Two rule comments were shortened.

## v0.8.2 - 2026-12-23

Not published separately; included in v0.9.0. The binary uses solast-go v0.1.16 and
records the parser producer in the database. It preserves try call options,
creation calls and typed bindings inside their own arms. Rebuild pre-patch
caches from source. Declarative compiler and framework mappings can resolve
installed packages without running project code or installing dependencies.

## v0.8.1 - 2026-11-18

Not published separately; included in v0.9.0. The parser dependency moved to v0.1.15 to preserve contextual names in named
arguments and call options. These changes require the binary, not a rule update.

## v0.8.0 - 2026-10-24

Published with official pack v3.0.1 and W3Solidity v0.2.0. The original cache
format was `beta-20261022`. See [upgrade instructions](docs/upgrade-0.8.md)
for moving to v0.9.0.

### Breaking changes

- Extract exposes only overview, source, evidence and diff. JSON is the default
  and uses the report schema constant; unsupported formats are errors.
- Package-global logging, compatibility constructors, verifier location mode,
  evaluator aliases and split report renderers are removed. Use option-based
  constructors and the canonical audit renderers.
- Manifest output contains only canonical artifact fields. W3Solidity requires
  manifest-declared nav, explorer, findings, xref and workflows artifacts.
- Database caches require cacheFormatVersion beta-20261022 and embedded source
  snapshots. Missing function source identities, argument counts and exact MRO
  metadata require rebuilding. Source reads never fall back to live disk.
- Name collisions and call-graph lookup fail closed instead of lexicographic or
  name-prefix compatibility selection.

### Added

- Versioned workflow facts and data/workflows.json with numbered function
  routes, conditions, ordered source steps, state accesses, results and explicit
  omissions. Markdown and optional offline HTML retain contract/function call
  graphs and display flow audits. Machine consumers use typed records.
- Bounded extract evidence packets for function, contract, state, flow, finding
  and occurrence targets, with deduplicated source citations, exact external
  boundary references and source/query-bound continuation cursors.
- Relocatable finding/occurrence fingerprints and SARIF partial identities.
  --baseline and --fail-on-new compare provenance and coverage before calling
  disappeared occurrences resolved. Incomplete analysis fails closed for the
  opt-in CI policy. Default scan exit behavior is unchanged.
- W3Solidity's Workflow Audit view uses stored flow IDs and source navigation.
  Exact per-flow finding links do not assign every root finding to all routes.

### Changed

- Reentrancy guard suppression now checks exact lock transitions, callback lock
  duration, body/helper/transient guards and known cross-entry lock resets.
  Unknown proof records incomplete semantic diagnostics instead of proving
  safety. A labeled mutex matrix pairs static source/cache results with EVM
  attacker controls. These bounded controls are not a universal accuracy claim.

- Direct scalar/helper bindings, named/tuple returns, exact runtime overrides,
  source-unit functions, bounded loops and Yul control contribute structural
  workflow evidence. These are not exhaustive EVM path or exploit proofs.
- Extract commands are exactly overview, source, evidence and diff. Removed
  commands fail as unknown commands. Rebuild old caches from source. See
  [upgrade notes](docs/upgrade-0.8.md).
- The Go security build floor is raised in go.mod to the patched release
  toolchain. User-facing docs refer to go.mod rather than copying the version.

### Fixed

- Mutex literal constants preserve Solidity time/currency denominations.
  Equivalent-unit safe and differing-unit vulnerable controls are verified
  against attacker balance assertions and source/cache classification.
- Solidity state mutations invalidate potentially aliased assembly lock values,
  matching the conservative handling of ordinary state assignments.
- Mutex proof preserves modifier-local scopes, runtime modifier dispatch and
  aggregate replacement semantics. Address casts truncate exact numeric values
  to their storage width. Sibling reset sequences are explored within shared
  state/work budgets, dead sibling writes do not invalidate a proof, and
  effectful branch predicates remain explicitly unknown.

- Cache loading rejects missing semantic/workflow capabilities and dangling
  source, owner, MRO and entry references before analysis.
- Empty or unresolved modifiers never prove a mutex solely from their names.
- Fully qualified extract function IDs require exact canonical selectors and
  reject duplicate declarations instead of choosing by declaration order.
- Go security floor includes the crypto/x509 fix for GO-2026-6809.

- Staged report publication preserves the previous generation and caller-owned
  run.log if replacement fails.
- Workflow evidence retains Yul call effects, deployment initializers/base
  constructors, runtime truncation provenance and bounded paging metadata.
- Contract-scope sequences on exact function declarations now follow resolved
  internal helpers with the correct owning file, spans and argument taint.
- W3Solidity rejects exit-zero scans without a new manifest or required data,
  malformed/incompatible output, missing declared files and data paths outside
  the new generation. Cancellation and spawn failures retain old output; an
  already-cancelled request never spawns. Restricted Mode is explicitly
  unsupported. These fixes require the new VSIX.

## v0.7.0 - 2026-10-13

Added library-aware call-result checks, helper-level taint and authorization
handling, and the entry-point reading index. Pack v3.0.1 requires this version
or newer for the intentional division-rounding matcher.

## v0.6.0 - 2026-09-07

Introduced structured external boundaries and transaction context, direct
authorization and initializer presets, and automatic inheritance dispatch.
The v3.0.0 pack reduced the inventory to 20 rules. Check include and exclude
lists when upgrading from earlier versions.

## v0.5.0 - 2026-09-01

Consolidated the project report and per-contract reports. Machine consumers
should follow manifest paths rather than parsing human documents.

## v0.4.3 - 2026-07-31

Separated delegate calls from ordinary reentrancy checks and improved
recognition of storage-slot initialization guards.

## v0.4.2 - 2026-07-29

Added visible parse-loss diagnostics and `--strict-parse`. Improved pragma-range
handling, cached call graphs, location attribution and import ambiguity checks.

## v0.4.1 - 2026-07-27

Added declaration and reference indexes and conservative fallback resolution
for dependencies with missing remappings.

## v0.4.0 - 2026-07-20

Adopted canonical WQL queries and schema 2.0.0 with Unicode columns, half-open
source spans, structured finding evidence and a manifest-indexed result folder.

## v0.3.1 - 2026-06-22

Maintenance changes to the v0.3 line.

## v0.3.0 - 2026-06-22

Introduced the result workspace, managed template updates and SARIF output.
