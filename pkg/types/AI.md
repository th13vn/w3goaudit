# pkg/types – serialized data model

Defines the database, contracts, functions, AST, identities, diagnostics,
call graph, semantic facts, and bounded queries consumed by builder, engine,
reporter, SDK, and extension.

## Key files

| File | Responsibility |
|---|---|
| database.go | Database, source files, stats, cache metadata |
| cache_validation.go | Current capability versions, workflow inventory and exact source/declaration/reference validation before cache use |
| contract.go | Contract declarations and inheritance IDs |
| function.go | Functions, modifiers, selectors, effects, auth |
| reentrancy*.go | Bounded exact-storage, value-transition and fresh-entry replay analysis, separate from initializer heuristics |
| ast.go | Simplified AST nodes and source spans |
| source.go | Source identity and file content |
| callgraph.go | Calls, edges, and exact references |
| semantic.go | Type and effect semantic facts |
| authorization.go | Authorization and initializer facts |
| transaction_context.go | Versioned loop-scoped value facts |
| diagnostic.go | Parse, import, and location diagnostics |
| workflow.go, workflow_validation.go | Versioned workflow bodies, numbered flow pages and exact reference validation |

## Invariants

- Contract IDs are absPath#Contract; function IDs include the canonical
  selector. Exact IDs prevent duplicate names from cross-wiring.
- Selectors are canonical text. Signatures are four-byte Keccak values.
- Columns are one-based Unicode code points. Byte offsets are zero-based,
  half-open UTF-8 ranges. Synthetic nodes omit spans.
- AST and declaration copies are deterministic and safe to serialize.
- Versioned fact slices return normalized deep copies. Serialized caches require
  the current cacheFormatVersion; old caches must be rebuilt.
- The current cache format is `beta-20261223`. The database records its parser producer at build time. A reader must not
  rewrite that version as the version bundled with the reader.
- Cache loads require current semantic/workflow versions, per-function effects and authorization facts, exact owners/MRO/entry references and non-null declarations. Invalid caches fail before analysis.
- Main/entry inventory is re-derived on a temporary database copy and compared, never repaired. Resolved call edges require existing exact function/modifier targets.
- Reentrancy protection uses ordered modifier/body/helper analysis and fresh-entry replay at every callback. Modifier names and unavailable bodies never prove safety.
- AnalyzeReentrancyGuard returns proven/unproven/unknown with callback obligations. Exact keys distinguish mapping indexes and transient/persistent slots; unknown or exhausted traversal never proves safety. This is a callback-entry proof, not whole-contract exploitability.
- Literal constants use the same typed, time/currency-denomination evaluator as direct literals; unsupported constant expressions do not become exact scalar evidence.
- Cross-entry replay checks exact runtime siblings for held-lock resets. Disjoint writes do not imply economic safety; unknown sibling effects remain unknown.
- Sibling storage states compose through a bounded visited-state queue; state/work exhaustion is unknown. Modifier scopes restore their local bindings and unqualified modifier applications follow runtime MRO. Effectful branch predicates are unknown until expression results can be preserved.
- Bounded queries require caller limits and exact identities.
- Unknown or ambiguous semantic evidence remains unknown.
- `TypeInfo.StructID` is optional additive evidence for exact storage-struct declarations and aggregate receivers. Old cache formats are rejected instead of backfilled.
- Workflow facts keep body graph references separate from runtime flow pages. Missing in-memory capabilities are unavailable, not empty complete results.
- Runtime flows carry ordered `stateReads` and `stateWrites` reference IDs. These are observed accesses on the listed route, not a proof of commit; revert and unknown routes retain their status and omissions.
- `FreeFunctions` inventories source-unit declarations separately from contracts. Workflow binding scratch state is not serialized; bound conditions and stored flow IDs survive cache round-trips.
- `Contract.Initializers` retains deployment-time state assignments independently of runtime function bodies.

## Change checklist

Any serialized field, identity, span, or fact-version change needs mutation and
round-trip tests, root/package AI updates, SDK/output docs, and source/cache
parity verification.
