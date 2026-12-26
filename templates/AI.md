# templates – WQL detector pack

Only `official/` is distributed and embedded by `embed.go`. This v0.9.0 source
build uses the 20 rules from v3.0.1. Both local trees include the same comment edits. The pack requires at least core v0.7.0 for
`intentional_divide_rounding`. Updating the rules cannot update the parser.

## Authoring contract

Use canonical WQL: metadata plus one query block with select/from/where, or
one-level and/or composition. Do not add detector-specific engine syntax.
Prefer semantic, type, taint, reachability, and authorization evidence over
names or raw regex. Regex can refine AST evidence but cannot replace it.

The official `delegatecall` rule matches a `delegatecall` whose target flows from a parameter or caller identity, so both direct user input and caller-derived targets remain covered.

Severity is part of a detector ID and only changes with a renamed ID.
Confidence must reflect the evidence that the rule establishes. Check a positive and a negative control for each change.

Official pack loading is fail-closed. Every detector needs vulnerable, safe,
structural, ambiguous, and unresolved controls where relevant. Validate source-
built and cached-database scans and inspect deterministic evidence.
Contract function sequences expand exact internal helper bodies; broad contract
joins still do not prove guard dominance, pool identity or economic exploitability.

Transaction-context templates match only proven loop-scoped msg.value effects;
unknown or conditional provenance stays silent. External-boundary templates
consume versioned evidence and do not declare vulnerabilities by themselves.
Authorization presets remain fail-closed on unknown.

## Change checklist

Run focused template tests, official-pack parity, source/cache parity, and the
competitive gate. Update README, WQL docs, package indexes, and CHANGELOG.md for
shipped detector changes. Do not distribute non-official rules or private fixtures.
