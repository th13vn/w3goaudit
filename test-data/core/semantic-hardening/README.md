# Semantic hardening fixtures

This directory is the canonical fixture lane for the internal program-point
semantic analyzer in `pkg/engine`. Future stages place focused Solidity cases
here for access-path construction, exact value provenance, control-state
merges, operation ordering, and CFG-sensitive behavior.

`mutex/` contains the 33 labeled reentrancy controls and executable
Forge attacker controls. Go tests validate exact guard evidence and source/cache
parity without Forge. Run the EVM controls separately with `forge test --root
test-data/core/semantic-hardening/mutex --out <temp>/out --cache-path <temp>/cache`.
The evidence proves these traces, not arbitrary contract safety.

`access-paths.sol` covers exact nested struct fields, tuple positions and holes,
fixed and dynamic array indexes, mapping keys, persistent storage members,
casts, calls, delete/increment/decrement, Yul lexical shadowing, sload/sstore
slot identity, generic Yul memory operations, and nested Solidity local
shadowing. The local-shadow case pins reads before, inside, and after the nested
scope plus dynamic indexes under both declaration identities. The engine tests
also verify that serialized AST metadata produces identical lowering after a
database JSON round-trip.

The tuple cases include repeated identical call sites, reversed target names,
holes, single populated destructuring lanes at every position, and an exact
tuple-literal lane source. Package-level fix regressions additionally cover
inherited runtime contracts, cross-function persistent slots, nested-effect
postorder, malformed legacy facts and nested tuple consumers, Solidity numeric
units, path ownership, terminal classification, and deterministic unsupported
diagnostics.

Changes to these fixtures must preserve existing schema-2 consumers. A new
serialized fact or field requires a separate review of the data contract.

## Choosing an output

Use the default full report for boundary and workflow documents. A review
packet provides source snapshots and resolved links, not a copy of all semantic
facts. Rebuild the database from source when testing a different parser.
