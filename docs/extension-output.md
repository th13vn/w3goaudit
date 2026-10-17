# Extension Output — `nav.json` + `explorer.json` + `xref.json`

Every scan's result folder (see [Result Folder Layout](./usage.md#result-folder-layout))
writes navigation and semantic evidence files under `data/` alongside `manifest.json`,
`database.json`, `findings.json`, `overview.json`, `diagnostics.json`, the
Agent-facing `interactions.json`, hunter-facing `hunter.json`, and authorization
evidence `authorization.json`:

- **`data/nav.json`** — a flat, symbol-level navigation index: every
  declaration in the database, the reverse call graph, and
  interface→implementation edges. Built by `report.BuildNavJSON` (`pkg/report/nav.go`).
- **`data/explorer.json`** — a per-deployable-contract model: ordered
  constants/storage variables and entry/getter functions. Built by
  `report.BuildExplorerJSON` (`pkg/report/explorer.go`).
- **`data/xref.json`** — a precise, type-resolved cross-reference index
  (`declarations[]` + `references[]`) for regex-free go-to-definition and
  find-references. Built by `report.BuildXrefJSON` (`pkg/report/xref.go`).

All three are written by `report.WriteBundle` in the same step as
`manifest.json`, and are indexed in `manifest.json` under `files.data.nav` /
`files.data.explorer` / `files.data.xref`. They exist to let a **static
consumer** — the w3goaudit VSCode extension, an LSP-like navigation panel, or
any other downstream tool — build jump-to-definition, find-references,
"who calls this", and a per-contract explorer tree **without re-parsing
Solidity**. They are read directly off disk; nothing here requires the CLI to
run a server.

`data/workflows.json` is the mandatory numbered workflow audit inventory,
discovered through `files.data.workflows`. Its `schemaVersion` stays `2.0.0`
and `factsVersion` is `1.0.0`. Shared `graphs` hold nodes, edges, conditions
and observed accesses. Runtime `roots` hold `flows`: a stable ID, a stored
number, ordered step IDs, accumulated condition decisions, result/status,
`stateReads`, `stateWrites`, and explicit omissions. Conditions contain their
expression and source range. Source text is preferred; missing source spans
use a reconstructed expression and retain a location omission.

`count.kind` is `exact`, `bounded`, `unknown` or `summary`. `count.value` is
the number of listed model routes, never a proof of feasible EVM executions.
Limits and unsupported constructs keep `analysisComplete: false`. State access
IDs describe observed operations, not committed effects. Revert rolls back
the call; unknown external behavior is not a successful route.

Legacy caches emit `available: false` and a rebuild limitation. Consumers
must not interpret this as an empty complete inventory. Machine records do
not contain Mermaid, images, or diagram layout. Human call graphs remain in
This artifact is emitted by the core now. The current W3Solidity release does
not load workflow records yet. The extension integration must use structured
workflow data, not Mermaid or Markdown.

AI and CLI consumers can request the same bounded records with `extract evidence`.
The packet uses typed function or contract targets, shared flow IDs, deduplicated
source citations, and explicit node, flow, depth and byte limits. It does not
contain Mermaid or copied source per step.

`data/authorization.json` is the versioned authorization evidence artifact
projected from exact database facts for downstream consumers.

`data/interactions.json` is a separate protocol-neutral semantic boundary
index discovered through `files.data.interactions`. It is additive and does not
change the current editor dependency set: W3Solidity may ignore it until an
interaction view is implemented. The document is timestamp-free, reports its
independent fact version and availability, and always uses arrays for facts and
limitations.

Its `schemaVersion` remains `"2.0.0"` and `factsVersion` is `"1.1.0"` when
`ExternalBoundaryFactsVersion` is available. Each fact carries an exact
function-or-modifier `scopeId` plus `scopeKind`; modifier facts leave the
function-only `functionId` absent. A legacy cache emits `available: false`, an
empty `interactions` array, and a rebuild limitation rather than a guessed
index. Agent code needing filters and pagination should use the bounded
`Database.QueryExternalBoundaries` SDK surface, whose maximum limit is 200.

Minimal available-artifact shape:

```jsonc
{
  "schemaVersion": "2.0.0",
  "factsVersion": "1.1.0",
  "available": true,
  "analysisComplete": true,
  "diagnosticCounts": {
    "info": 0, "warning": 0, "error": 0
  },
  "count": 1,
  "limitations": [],
  "interactions": [{
    "id": "/abs/Vault.sol#Vault.guard@interaction:120:137:call.lowlevel.call:0.0",
    "contractId": "/abs/Vault.sol#Vault",
    "scopeId": "/abs/Vault.sol#Vault.guard",
    "scopeKind": "modifier",
    "kind": "call.lowlevel.call",
    "reachableFrom": ["/abs/Vault.sol#Vault.withdraw(uint256)"],
    "arguments": [],
    "stateEffects": [],
    "limitations": []
  }]
}
```

The complete fact also contains its exact source range, target, optional
receiver/value/gas evidence, result handling, reentry class, and direct
host-scope state relations. Consumers should preserve incomplete evidence and
its limitations rather than treating a missing field as proof of safety.

## `data/hunter.json`

`data/hunter.json` is the **entry-point reading order**, discovered through
`files.data.hunter`. It answers one question for an auditor or bug-bounty
hunter opening an unfamiliar codebase: which entry point should I read first?

> `hunter.json` is a reading order, not a finding list. A high rank means "read
> this entry point first", never "this entry point is vulnerable". Do not render
> tiers as severities.

It runs no analysis of its own. Every value in it is a projection of the
external-boundary and authorization facts already published in
`data/interactions.json` and `data/authorization.json`, joined onto entry
points and ordered. Nothing here affects `findings.json`, `results.sarif`, or
the console output. Built by `report.BuildHunterJSON` (`pkg/report/hunter.go`),
with the ranking model in `pkg/report/hunter_model.go`.

### Row unit

A row is one **(main contract, entry function)** pair. The pair is the unit,
not the entry ID alone: an entry ID names the contract that *declares* the
function, so one base function inherited by three main contracts produces three
rows with three distinct `contractId` values and one shared
`declaredContractId`. Both fields are always emitted, even when they are equal,
so a consumer never has to infer inheritance from a missing field.

Rows come from `MainContractEntry.EntryFunctions`, which admits only
state-modifying `public`/`external` functions. **`view` and `pure` functions are
not rows**, so read-only reentrancy cannot be surfaced through this artifact.

### Signals

Six dimensions, each carrying the underlying evidence enum verbatim in `value`,
an `ordinal` used only for ordering, and the `factIds` that prove it. Ordinals
are never summed, weighted, or averaged.

| Signal | Source | Ordinals, highest first |
|---|---|---|
| `authorization` | `AuthorizationFact.Verdict` | `unprotected` 3, `unknown` 2, `self_scoped` 1, `protected` 0 |
| `valueReach` | strongest `ExternalBoundaryFact.value.control` reached | `caller_controlled` 4, `state_derived` 3, `unknown` 2, `fixed` 1, `none` 0 |
| `reentry` | strongest `reentryClass` reached | `delegate_context` 4, `possible` 3, `read_only_possible` 2, `unknown` 1, everything else 0 |
| `stateAfterCall` | strongest `stateEffects[].relation` | `after` 2, (`unordered`, `unknown`, `incompatible`) 1, (`before`, `none`) 0 |
| `targetResolution` | any `target.resolution` of `unresolved` | 1, else 0 |
| `resultHandling` | any available result `discarded` or `none` | 1, else 0 |

`authorization` additionally carries `dominance` and `principalKind`, which
distinguish an owner guard from a role guard or a self scope.

**An unproven state ranks high, not low.** `authorization: unknown` outranks
both `self_scoped` and `protected`, and `reentry: unknown` outranks the classes
that prove a bounded reentry. An unknown state is unproven, not safe, and an
unexamined entry point is exactly what should be read first. A signal value of
`none` means no observation raised that dimension; it is not a claim of safety.

### Tiers and order

`tier` comes from a decision table evaluated top to bottom, first match wins.
A lower tier is read earlier.

| tier | `tierName` | Condition |
|---|---|---|
| 0 | `open-value-surface` | `authorization >= 2` and (`valueReach >= 2` or the entry is `payable`) |
| 1 | `open-reentry-or-arbitrary` | `authorization >= 2` and (`reentry >= 2` or an unresolved target) |
| 2 | `open-external-surface` | `authorization >= 2` and at least one reachable boundary |
| 3 | `guarded-external-surface` | `authorization <= 1` and at least one reachable boundary |
| 4 | `no-boundary-surface` | no reachable boundary |

Rows are ordered by `tier` ascending, then by the tuple (`authorization`,
`valueReach`, `reentry`, `stateAfterCall`, `targetResolution`,
`resultHandling`) descending compared lexicographically, then by `entryId` and
`contractId` ascending. That is a total order, so the document is byte-stable
across runs on an unchanged database. `rank` is the 1-based position in it.

### Versions and availability

`schemaVersion` is `"2.0.0"`, the shared result-folder version. `modelVersion`
is separate and versions the ranking model itself, because later semantic-fact
work changes how entries are ranked without moving the schema consumers pin.
`factsVersions` reports the version of each input fact family.

The document is timestamp-free and fail-closed. When either fact family is
unavailable — a legacy cache, for instance — it emits `available: false`,
`count: 0`, an empty `entries` array, and a rebuild limitation, rather than a
ranking derived from partial evidence.

Minimal available-artifact shape:

```jsonc
{
  "schemaVersion": "2.0.0",
  "modelVersion": "1.0.0",
  "factsVersions": { "externalBoundary": "1.1.0", "authorization": "1.1.0" },
  "available": true,
  "analysisComplete": true,
  "diagnosticCounts": { "info": 0, "warning": 0, "error": 0 },
  "count": 1,
  "limitations": [],
  "entries": [{
    "rank": 1,
    "tier": 0,
    "tierName": "open-value-surface",
    "entryId": "/abs/Base.sol#BaseVault.withdraw(uint256)",
    "contractId": "/abs/Vault.sol#Vault",
    "contractName": "Vault",
    "declaredContractId": "/abs/Base.sol#BaseVault",
    "functionSelector": "withdraw(uint256)",
    "range": { "file": "/abs/Base.sol", "startLine": 12, "startCol": 5, "endLine": 18, "endCol": 6 },
    "payable": false,
    "signals": {
      "authorization": { "value": "unprotected", "ordinal": 3, "factIds": ["auth:..."], "dominance": "unknown", "principalKind": "unknown" },
      "valueReach": { "value": "caller_controlled", "ordinal": 4, "factIds": ["eb:..."] },
      "reentry": { "value": "possible", "ordinal": 3, "factIds": ["eb:..."] },
      "stateAfterCall": { "value": "after", "ordinal": 2, "factIds": ["eb:..."] },
      "targetResolution": { "value": "none", "ordinal": 0, "factIds": [] },
      "resultHandling": { "value": "none", "ordinal": 0, "factIds": [] }
    },
    "boundaryIds": ["eb:..."],
    "evidenceComplete": true,
    "limitations": []
  }]
}
```

### Known limitations

A row records these in its own `limitations` and clears `evidenceComplete`.
Consumers should show them rather than treat a quiet row as a clean one.

- **`view` and `pure` functions are not rows** (above), so read-only reentrancy
  is out of reach here.
- **A tier-4 row has no state-write signal.** Deriving state writes for an entry
  that reaches no boundary would require analysis this artifact deliberately
  does not perform; it is ranked by authorization and `payable` alone.
- **Reachability is an under-approximation.** It is built only from resolved
  call-graph edges, so a boundary may exist beyond the recorded reach. Rows in
  files carrying parse-loss or unresolved-call diagnostics are flagged.
- **A missing or ambiguous authorization binding becomes `unknown`**, recorded
  as `hunter.authorization.missing` or `hunter.authorization.ambiguous`. It is
  never silently treated as protected. A declaration inherited by several
  deployed contracts has no single runtime; its fact is used for every row only
  when all runtimes reached the same result (`runtime.alternatives.agree`,
  empty `runtimeContractId`).
- **Ranking is judgement over proven facts.** Each individual signal is
  evidence, but "read this one first" is a heuristic. That is why this is a
  separate document and not a field on `findings.json`.

The three editor-navigation documents share a `schemaVersion` field, currently
`"2.0.0"` (`report.SchemaVersion`), the same version used by `overview.json` /
`findings.json`. Consumers should refuse to parse on a major-version mismatch,
per the general JSON versioning policy (see [`docs/usage.md`](./usage.md)).

## Shared: `SrcRange`

Every location in all three files uses the same shape:

```jsonc
{
  "file": "/abs/or/project-relative/path/Token.sol",
  "startLine": 12,   // 1-based
  "startCol": 5,     // 1-based
  "endLine": 12,
  "endCol": 42,
  "startByte": 301,  // 0-based byte offset into the file
  "endByte": 338
}
```

- Line and column are **1-based Unicode-code-point positions** (line 1, col 1 is the
  first character of the file). The range is **half-open**: `startCol` is the
  column of the first character, `endCol` is the column just *past* the last
  character (so `endCol - startCol` is the code-point width on a single line).
  This matches SARIF when the run declares `columnKind: unicodeCodePoints`.
  It does **not** directly match LSP: LSP lines/characters are zero-based and
  default to UTF-16 code units unless a negotiated position encoding says
  otherwise.
- `startByte`/`endByte` are **0-based**, half-open **UTF-8 byte** offsets into
  the source file — raw byte offsets, **not** character/code-point offsets (they
  differ once non-ASCII appears). Useful for exact substring extraction or
  diffing across edits without re-tokenizing. Do not feed them to a consumer
  expecting character offsets (e.g. SARIF `charOffset`) without converting.
- Fields are `omitempty`: a synthetic or location-less declaration (e.g. a
  compiler-injected node) may emit a partial or empty range rather than
  zeros that look like "line 0, col 0".

## `data/nav.json`

```jsonc
{
  "schemaVersion": "2.0.0",
  "symbols": [ /* NavSymbol[] */ ],
  "callers": [ /* NavCaller[], omitempty */ ],
  "interfaceImpl": [ /* NavInterfaceImpl[], omitempty */ ]
}
```

### `symbols[]`

One entry per navigable declaration in the database — **every** contract in
scope, not just deployable/main contracts (contrast with `explorer.json`
below, which is main-contracts-only).

```jsonc
{
  "id": "/src/Token.sol#Token.transfer(address,uint256)",
  "kind": "function",       // "contract" | "function" | "stateVar"
  "name": "transfer",
  "selector": "transfer(address,uint256)",  // functions only, omitempty
  "range": { "...": "SrcRange" }
}
```

- **`kind: "contract"`** — one per `Contract` in the database (main
  contracts, libraries, interfaces, abstract contracts all included).
- **`kind: "function"`** — one per function declared directly on a
  contract (not flattened across inheritance; a derived contract's nav
  entries are its own declared functions only — use `interfaceImpl` or the
  database's `LinearizedBases` to resolve overrides).
- **`kind: "stateVar"`** — one per state variable declared directly on a
  contract.

### ID formats

| Symbol kind | ID shape | Example |
| --- | --- | --- |
| Contract | `file#Contract` | `/src/Token.sol#Token` |
| Function | `file#Contract.selector` | `/src/Token.sol#Token.transfer(address,uint256)` |
| State variable | `contractID.varName` | `/src/Token.sol#Token.balances` |

Function IDs are produced by `types.MakeFunctionID(file, contract, selector)`
and are the same IDs used throughout the database (call graph, effects,
findings), so `nav.json` IDs can be cross-referenced against
`data/database.json` and `data/findings.json` directly.

### `callers[]`

The reverse call graph – one entry per resolved edge whose fully qualified
callee ID maps to an existing exact contract function. Unresolved bare names,
malformed IDs, missing contracts, and missing selectors are omitted rather than
published as navigable targets:

```jsonc
{
  "callee": "/src/Token.sol#Token._burn(address,uint256)",
  "caller": "/src/Token.sol#Token.burn(uint256)",
  "site": { "...": "SrcRange (call-site location, no end/byte guarantee beyond start)" }
}
```

`callee`/`caller` are function IDs in the same `file#Contract.selector`
shape as `symbols[].id`. `site` is the location of the **call expression**
itself (where the call happens), not the callee's declaration — use it to
jump to "show me where this is called from" at the exact call site.

### `interfaceImpl[]`

Maps each interface method to the concrete implementation an extension
would jump to on "go to implementation":

```jsonc
{
  "interface": "/src/IToken.sol#IToken",
  "method": "transfer(address,uint256)",
  "implementation": "/src/Token.sol#Token.transfer(address,uint256)"
}
```

For each interface method, the implementing contract is found by walking
its exact `LinearizedBaseIDs` (C3 MRO) derived-first and taking the first function
with a matching selector and a real body — i.e. the most-derived override,
matching Solidity's own dispatch semantics.

### Determinism

`symbols`, `callers`, and `interfaceImpl` are each sorted before the file is
written (by ID, then by callee/caller/site-line/site-column/site-byte, then by
interface/method respectively), so re-running a scan on unchanged sources
produces a byte-identical `nav.json` — safe to diff across runs.

## `data/explorer.json`

```jsonc
{
  "schemaVersion": "2.0.0",
  "contracts": [ /* ExplorerContract[] */ ]
}
```

One `ExplorerContract` per **deployable (main) contract** — the same scope
as `summary.MainContracts` / `contracts/` folders, not every contract in the
database. This is the model for an extension's "Explorer" tab: pick a
deployed contract, see its state and its callable surface, in a sensible
order.

```jsonc
{
  "id": "/src/Token.sol#Token",
  "name": "Token",
  "kind": "contract",
  "range": { "...": "SrcRange" },
  "constants": [ /* ExplorerStateVar[], omitempty */ ],
  "storage": [ /* ExplorerStateVar[], omitempty */ ],
  "entryFunctions": [ /* ExplorerFunc[], omitempty */ ],
  "getters": [ /* ExplorerFunc[], omitempty */ ]
}
```

`id` is the same `file#Contract` shape used by `nav.json`'s contract
symbols, so the two files cross-reference directly.

### `constants` / `storage`

State variables inherited from every base in the MRO, walked **most-base-
first** (i.e. `LinearizedBases` reversed, since that list is derived-first)
so the order matches real EVM storage-slot layout: base-contract slots
first, then the contract's own declarations, each in source declaration
order.

`constant`/`immutable` variables (no storage slot) go into `constants`;
everything else goes into `storage`.

```jsonc
{
  "name": "owner",
  "typeName": "address",
  "visibility": "public",
  "constant": false,
  "immutable": true,       // omitempty
  "range": { "...": "SrcRange" }
}
```

ID convention for a state variable in this context (matching `nav.json`):
`contractID.varName`, e.g. `/src/Token.sol#Token.owner` — not embedded as a
field here (the object nests under its owning `ExplorerContract.id`), but
constructible the same way if a flat ID is needed.

### `entryFunctions` / `getters`

Functions walked **derived-first** along the MRO — first selector wins, so
an override in a derived contract shadows the base declaration, matching
real dispatch. Constructors and functions without a selector are skipped.

- **`entryFunctions`** — state-mutating public/external functions
  (`fn.IsEntrypoint()`): the callable surface that changes state.
- **`getters`** — public/external `view`/`pure` functions: read-only
  callable surface, separated out so an extension can render them
  differently (e.g. collapsed by default, or grouped as "read" vs "write").

```jsonc
{
  "name": "transfer",
  "selector": "transfer(address,uint256)",
  "signature": "a9059cbb",
  "visibility": "external",
  "mutability": "nonpayable",
  "modifiers": ["whenNotPaused"],   // omitempty
  "range": { "...": "SrcRange" }
}
```

`selector` is the canonical `Function.Selector` text. `signature` is the
four-byte Keccak `Function.Signature` value.

### Determinism

`contracts[]` is sorted by `id`. Within a contract, `constants`/`storage`
preserve base-to-derived, declaration order (deterministic by
construction — no secondary sort needed since `LinearizedBaseIDs` is itself
a deterministic MRO). `entryFunctions`/`getters` likewise follow the
deterministic MRO walk order.

## `data/xref.json`

A third data-layer artifact (`report.BuildXrefJSON`, `pkg/report/xref.go`),
indexed by `manifest.json` under `files.data.xref` and sharing the same
`schemaVersion`. It gives the extension **precise, type-resolved**
go-to-definition and find-references without any regex fallback: two flat,
deterministic tables.

```jsonc
{
  "schemaVersion": "2.0.0",
  "declarations": [
    { "id": "<canonical decl id>", "kind": "stateVar", "name": "POOL_MANAGER",
      "range": { "file": "...", "startLine": 72, "startCol": 5, "endLine": 72, "endCol": 48, "startByte": 2201, "endByte": 2244 } }
  ],
  "references": [
    { "file": "...", "range": { "startLine": 359, "startCol": 9, "endLine": 359, "endCol": 21, "startByte": 15975, "endByte": 15987 },
      "refId": "...#SatoHook.POOL_MANAGER", "refKind": "state_var" }
  ]
}
```

- `declarations[]` (`XrefDecl`) — every jump target, keyed by its canonical
  `id`, with `kind` ∈ `contract|interface|library|function|modifier|event|error|struct|enum|stateVar|parameter|local|udvt`,
  the `name`, and the name/decl `range` (`SrcRange`). IDs: `file#Contract`
  (contract), `file#Contract.selector` (function, `types.MakeFunctionID`,
  selector-or-name fallback), `contractID.member` (stateVar/event/error/struct/
  enum/modifier), `functionID.paramName` (parameter), `file#TypeName` (a
  user-defined value type), and the AST node's own `refId` for a `local`.
  Deduplicated by `id` (first wins).
- `references[]` (`XrefRef`) — one entry per resolved occurrence: the `file`,
  the occurrence `range` (its own `file` omitted — the entry's `file` is
  authoritative), the `refId` (a declaration id), and `refKind` ∈
  `state_var|parameter|local_var|function|library|event|error|modifier|type|udvt`.

**Go-to-definition:** find the reference whose `range` covers the cursor →
`refId` → `declarations[refId].range`. **Find-references:** group `references`
by `refId`. This subsumes the call-graph "who-calls" and, where a reference is
present, replaces the regex fallbacks entirely.

**Coverage / precision (v0.4):** occurrence ranges point at the exact
identifier/name token or the call expression. Resolved reference kinds:

- **identifiers** — state vars, parameters, locals, emitted when the builder can
  pin an exact position (member/call receivers, array-index bases, assignment
  lvalues; see `pkg/builder/AI.md`, "Identifier position backfill").
- **calls** — internal/external/self/super and library `using` calls
  (`x.toUint128()`, `Lib.foo()`) bind to the resolved function via the call graph
  (`function` / `library`).
- **UDVT `wrap`/`unwrap`** — bind to the user-defined value type decl (`udvt`).
- **type casts** — `IToken(x)` binds to the type decl (`type`).
- **errors / events / modifiers** — `revert X()`, `emit E()`, and applied
  modifiers bind to their declarations.

Interior operands and struct/enum member positions that solast does not provide
are omitted rather than approximated; a consumer may keep a textual last resort
only for those. Both tables are sorted with total-order tiebreakers
(declarations by `id`→`kind`→`name`→line; references by
`file`→`startLine`→`startCol`→`startByte`→`refId`) so the artifact is byte-stable
across runs.

## Consumption model

The human reports are not an editor data dependency. W3Solidity and other
editor consumers discover only `files.data.nav`, `files.data.explorer`,
`files.data.findings`, and `files.data.xref`. Consolidating Markdown and HTML
therefore does not require an editor schema change. The additive
`files.data.interactions` path is likewise optional for current editor
consumers.

All three files are plain, static JSON — no server, no long-lived process, no
schema negotiation beyond checking `schemaVersion`. A consumer:

1. Reads `data/manifest.json` to discover the relative paths
   (`files.data.nav`, `files.data.explorer`, `files.data.xref`, and optionally
   `files.data.interactions`) alongside every
   other artifact.
2. Loads `nav.json` once per scan to build a symbol table + reverse-call
   index in memory (ID → `SrcRange`, ID → `[]NavCaller`).
3. Loads `explorer.json` once per scan to populate an explorer tree keyed
   by main-contract ID.
4. Loads `xref.json` once per scan to build a declaration table
   (`refId` → `SrcRange`) plus an occurrence index for go-to-definition and
   find-references; a cursor position maps to the reference whose `range`
   covers it.
5. Uses `SrcRange.file` + 1-based line/col (or the byte offsets, for exact
   substring extraction) to open the source file and jump to or highlight
   the exact span — no re-parsing of Solidity required.

Because all three are regenerated on every `WriteBundle` call, re-scanning after
an edit simply produces a fresh, self-consistent set of files; there is no
incremental-update protocol to implement on the consumer side.
### Evidence and continuous scanning

Workflow roots include `flowFindings`, a map from exact flow ID to indexes in the accompanying findings array. These links use the matched source range on each route. Consumers must not infer that every root-level finding appears on every branch. State-access IDs can resolve through xref declarations for source jumps.

Evidence steps may carry `boundaryId`, `sinkKind` and `sources`, joined from external-boundary facts by exact source file and byte range. This is value provenance, not an exploit verdict. A decision's `expression` is the runtime-bound expression and takes precedence over its shared graph condition text. `nextCursor` continues the current stored flow page and rejects source/query changes.

`findings.json.provenance` records identity/core/parser versions, rule and filter digests, source-scope and content digests, and diagnostic/workflow-loss counters. CI comparison leaves disappeared occurrences `unverified` when versions, rules, scope or coverage are not comparable. Legacy findings files remain readable but cannot prove resolution.
