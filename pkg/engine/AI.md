# pkg/engine – WQL execution

Loads, validates, lowers, and executes canonical WQL templates against a
Database, then creates deterministic findings with locations, evidence, and
reachability.

## Key files

| File | Responsibility |
|---|---|
| engine.go | Lifecycle, execution, logger, location mode |
| template.go | Template loading and metadata |
| wql.go | Strict YAML decoding and lowering |
| wql_catalog.go | Supported scopes, attributes, and matchers |
| verify.go | Query verification and matching |
| semantic_model.go | Evaluator model and evidence |
| semantic_analysis.go | Taint, reachability, semantic checks |
| semantic_lower.go | Rule lowering and composition |
| reentrancy_context.go | Entry/runtime-scoped mutex proof cache and durable unsupported diagnostics |
| presets.go | Public parameterized presets |

## WQL contract

A document is metadata plus one query block. A block uses select/from/where or
one-level and/or composition. Unknown keys, YAML merge keys, empty required
values, malformed matcher graphs, repeated structural relations, and unsupported
aliases fail closed before execution. Templates author from and where; filter
and match are internal evaluator concepts.

and joins labeled branches at one scope and requires a positive reportable anchor.
or executes branches as a union and deduplicates only the same precise site.
Contract scopes match a synthetic contract declaration with resolved functions.
Sequences on an exact contract function declaration use that declaration's real
function, owner, call edges and taint environment to expand internal helpers.
Inherited bodies retain the runtime main-contract MRO for virtual dispatch,
separately from the exact declaration owner used to identify the clone.
Contract-wide descendant searches do not imply same-path execution or dominance.
Resolved storage-library calls are static dispatch evidence. They do not prove storage alias equivalence, callback order or exploitability.
Regex can refine AST evidence but cannot be its only provenance.

## Finding contract

Matched-node location is the default. entryPoint and reachability carry the
external entry hop. Related sites retain additional evidence. Resolved library
matches promote the outer protocol call while retaining inner AST evidence.
SARIF uses Unicode-code-point columns and exact hop files.

## Invariants

- Loading is fail-closed unless IgnoreInvalid is explicit.
- Canonical WQL and canonical evaluator fields are the only supported template surface.
- Caller-owned maps and slices are never mutated.
- Deterministic ordering and precise-site identity do not depend on provenance
  entry path.
- Unknown authorization, taint, reachability, and fact evidence does not become
  a positive finding by accident.
- Finding IDs and fingerprints are assigned by the report boundary from exact rule, identity and source context. Absolute checkout paths and line movement are not primary group keys.
- The engine sends nothing to a model. The review profile changes only the writer, not rule execution.
- reentrancy_guarded uses the originating entry/runtime across internal helper matching. Proof cache resets each Execute. Unsupported proof records incomplete semantic diagnostics and cannot suppress findings.

## Change checklist

Add vulnerable, safe, ambiguous, and unresolved fixtures for detector behavior.
The inventory test pins permitted official IDs. Do not put a list of private rule IDs in public tests.
Official detector regressions must not require the ignored maintainer benchmark
harness. Keep their minimal source fixtures inline or in tracked fixture lanes.
Run focused WQL tests, official-pack parity, source/cache parity, and full gates.
Update docs/wql-syntax.md, templates/AI.md, and output docs when language or
evidence changes.
