# W3GoAudit – workflow, kiến trúc và giới thiệu

> W3GoAudit là CLI và SDK viết bằng Go để phân tích tĩnh smart contract Solidity bằng AST,
> call graph, semantic facts và WQL templates. Công cụ chạy offline, sinh bằng chứng
> xác định và xuất kết quả cho auditor, CI/CD, SDK và editor extension.

Tài liệu này là bản đồ nhanh cho người mới vào codebase. Nó tập trung vào luồng chạy thật
và các điểm vào chính; chi tiết thuật toán và schema nằm trong các tài liệu được liên kết ở
cuối trang.

## 1. Giới thiệu ngắn

W3GoAudit biến một thư mục Solidity thành một database có cấu trúc, sau đó chạy các detector
được viết bằng **WQL (W3 Query Language)**. Kết quả không chỉ là danh sách finding: mỗi finding
có vị trí nguồn chính xác, entry point, reachability, related locations và evidence để con người
hoặc công cụ downstream kiểm tra lại.

Điểm khác biệt cốt lõi:

- **Phân tích theo AST và identity chính xác**: contract dùng `absPath#Contract`, function dùng
  selector chuẩn, tránh nối nhầm các declaration trùng tên.
- **Hiểu Solidity thực tế**: C3 inheritance, internal/external/self/super calls, `using for`,
  state effects, authorization, transaction context và external boundaries.
- **Fail closed khi chưa đủ bằng chứng**: import, parse, overload, taint hoặc semantic fact mơ hồ
  được ghi thành diagnostic hoặc unknown thay vì đoán.
- **Một pipeline, nhiều consumer**: Markdown/HTML cho người đọc, SARIF cho CI, JSON cho SDK/AI
  consumer và các index `nav`, `explorer`, `xref` cho editor.
- **Offline và deterministic**: core không gọi model, không cần API key và không có AI review path;
  cùng input, template và version sẽ cho cùng ordering, identity và evidence.

## 2. Workflow tổng thể

Luồng chuẩn của một lần scan là:

```mermaid
flowchart LR
    A[Solidity path] --> B[CLI / SDK]
    B --> C[Reader<br/>discovery + imports]
    C --> D[Builder<br/>parse + semantic facts]
    D --> E[(Database)]
    T[WQL templates] --> F[Engine
    validate + match]
    E --> F
    F --> G[Findings + diagnostics]
    G --> H[Report generator]
    H --> I[Result folder]
    I --> J[Human: Markdown / HTML]
    I --> K[CI: SARIF / baseline]
    I --> L[Tools: JSON / SDK / editor]
```

### 2.1. Reader – đọc và chuẩn hoá source

`pkg/reader` nhận file hoặc directory, rồi:

1. Phát hiện project root và framework Foundry, Hardhat hoặc Truffle.
2. Discover các file `.sol`, bỏ qua dependency/build/test directories theo policy.
3. Đọc source bytes và giữ lại path, import occurrence, alias và git metadata.
4. Resolve import bằng remapping, `node_modules`, `lib`, root search và suffix fallback duy nhất.
5. Ghi import không resolve được thành diagnostic; `--strict-imports` chuyển thành lỗi fail-closed.

Kết quả của bước này là tập source có provenance đủ để builder và report dùng chung.

### 2.2. Builder – dựng database và semantic facts

`pkg/builder` chạy các pass theo thứ tự để tạo database deterministic:

```mermaid
flowchart TD
    S[Source files] --> P1[Parse Solidity<br/>contracts, funcs, vars, structs]
    P1 --> P2[AST + type facts<br/>locations, aliases, expressions]
    P2 --> P3[Selectors / signatures]
    P3 --> P4[C3 inheritance<br/>exact base IDs]
    P4 --> P5[Call graph<br/>internal, external, self, super, library]
    P5 --> P6[Entry points<br/>main contracts + overrides]
    P6 --> P7[Effects +<br/>authorization]
    P7 --> P8[Transaction<br/>context]
    P8 --> P9[External<br/>boundaries]
    P9 --> DB[(Complete Database)]
```

Các fact quan trọng gồm:

- AST statement/expression với line, Unicode column và UTF-8 byte range.
- Function selector canonical như `transfer(address,uint256)` và bốn byte Keccak signature.
- C3 linearization và identity tuyệt đối cho inheritance/virtual dispatch.
- Call graph có target resolution, call site và reachability.
- State writes, guards, authorization, initializer lifecycle và transaction-level `msg.value`.
- External boundary evidence cho call, send, create, delegate context, value provenance, result
  handling và state-effect order. Đây là evidence, không tự động là vulnerability verdict.
- Numbered workflow flows với conditions, ordered steps, state reads/writes, limits và omissions.

### 2.3. Engine – nạp WQL và tìm pattern

`pkg/engine` nhận database và template pack, sau đó:

1. Chọn template theo precedence: `--template`, user home `~/.w3goaudit/templates/`, rồi embedded
   official pack.
2. Decode và validate schema WQL: `meta` cộng một `query`, với `select`/`from`/`where` hoặc
   composition một tầng bằng `and`/`or`. Unknown key, YAML merge key, matcher sai scope, alias
   không hỗ trợ và giá trị bắt buộc rỗng đều bị reject.
3. Lower query thành evaluator rule.
4. Match AST, context, taint, authorization, inheritance và reachability.
5. Sinh finding deterministic với severity, confidence, precise location, entry hop và evidence.

`and` dùng để join nhiều site trong cùng scope; `or` là union của các query branch. Unknown hoặc
ambiguous evidence không được biến thành positive finding một cách ngẫu nhiên.

### 2.4. Report – xuất kết quả cho nhiều đối tượng

`pkg/report` dựng một result folder bằng staged publish và rollback-safe replacement. Một scan
bình thường tạo:

```text
<output>/
├── README.md              # landing page và ưu tiên đọc
├── audit.md               # audit tổng hợp
├── audit.html             # tuỳ chọn: mirror offline
├── results.sarif          # luôn có, SARIF 2.1.0
├── run.log                # log chi tiết
├── data/
│   ├── manifest.json      # canonical index của bundle
│   ├── database.json      # database để cache/reuse
│   ├── findings.json      # findings có evidence
│   ├── overview.json      # summary và counts
│   ├── diagnostics.json   # chất lượng phân tích
│   ├── workflows.json     # numbered workflow inventory
│   ├── interactions.json  # external-boundary evidence
│   ├── authorization.json # authorization evidence
│   ├── hunter.json        # reading order cho auditor
│   ├── nav.json           # symbol/caller/interface index
│   ├── explorer.json      # contract explorer model
│   └── xref.json          # declaration/reference index
└── contracts/             # deep dive theo main contract
```

Markdown và HTML có Mermaid call graph cho người đọc. Consumer máy phải dùng JSON có schema,
không parse Mermaid hoặc layout của report.

## 3. Workflow theo mục đích sử dụng

### Scan mặc định

```bash
w3goaudit ./contracts/ -o contracts-audit
```

Đây là root command, không có subcommand `scan`. CLI chạy Reader → Builder → Engine → Report và
in summary ngắn, còn chi tiết nằm trong result folder.

### Build database để tái sử dụng

```bash
w3goaudit build ./contracts/ -o database.json
w3goaudit ./contracts/ --db database.json
```

Build một lần hữu ích cho project lớn, SDK integration và các extract query lặp lại. Source scan
và database scan được thiết kế để giữ parity về diagnostics, locations và identity.

### Extract evidence

Các lệnh `extract` lấy contract, entry point, call graph, workflow, source/context hoặc bounded
evidence packet. Packet dùng flow ID và source citation deduplication, có limit node, flow, depth
và encoded bytes để an toàn khi đưa vào pipeline hoặc external AI assistant.

### CI/CD và benchmark

`results.sarif` tích hợp với GitHub Code Scanning và các SARIF consumer. `--baseline` và
`--fail-on-new` là policy opt-in cho regression gate. Competitive benchmark là maintainer workflow,
không phải dependency runtime của scanner.

## 4. Bản đồ codebase

| Thành phần | Vai trò | Điểm bắt đầu nên đọc |
|---|---|---|
| `cmd/w3goaudit/` | Cobra CLI, options, output safety, build/extract commands | `root.go`, `scan_options.go` |
| `pkg/reader/` | Discover source, project root, import/remapping resolution | `reader.go`, `imports.go` |
| `pkg/builder/` | Parse, AST, identity, inheritance, call graph, semantic facts | `builder.go`, `callgraph.go` |
| `pkg/types/` | Database, AST, identities, diagnostics, versioned fact schemas | `database.go`, `workflow.go` |
| `pkg/engine/` | WQL parser/validator/lowering/evaluator | `wql.go`, `verify.go` |
| `pkg/report/` | Bundle, findings, Markdown/HTML/SARIF/JSON, manifest | `generator.go`, `bundle.go` |
| `pkg/home/` | `~/.w3goaudit`, config và template update | `home.go`, template update code |
| `templates/` | Embedded official WQL detector pack | `templates/AI.md` |
| `benchmarks/` | Maintainer-local quality and release evidence | benchmark docs |
| `test-data/` | Security/core fixtures và regression cases | `test-data/README.md` |

Luồng phụ thuộc chính:

```mermaid
graph LR
    cmd[cmd/w3goaudit] --> reader[pkg/reader]
    cmd --> engine[pkg/engine]
    cmd --> report[pkg/report]
    reader --> builder[pkg/builder]
    builder --> types[pkg/types]
    engine --> types
    report --> types
    home[pkg/home] --> cmd
    templates[templates] --> engine
```

## 5. Giới thiệu và quảng bá

### Elevator pitch

**W3GoAudit là static analyzer Solidity deterministic cho auditor và CI.** Nó đọc source một lần,
giải inheritance và call graph chính xác, chạy detector WQL có thể review, rồi xuất finding kèm
reachability và evidence vào Markdown, SARIF và JSON. Không cần model, không cần API key, dễ cache
database và sẵn sàng cho editor tooling.

### Mô tả ngắn cho README hoặc landing page

Audit smart contract Solidity bằng dữ liệu có thể kiểm chứng, không phải magic. W3GoAudit kết hợp
AST parsing, C3 inheritance, interprocedural call graph, taint và semantic facts để phát hiện các
pattern nguy hiểm. Mỗi kết quả dẫn ngược về source, entry point và đường gọi; mỗi unknown được giữ
lại như unknown. Dùng CLI để scan ngay, SDK để nhúng vào pipeline, hoặc đọc JSON bundle trong editor
và hệ thống tự động.

### Vì sao đội ngũ nên dùng

- **Auditor**: mở `audit.md` hoặc contract deep dive, đi từ entry point đến sink bằng reachability.
- **Security engineering**: viết detector bằng WQL có schema validation và regression fixtures.
- **DevSecOps**: dùng SARIF, baseline và exit policy trong CI.
- **Tool builders**: dùng `database.json`, `workflows.json`, `interactions.json`, `nav.json` và
  `xref.json` thay vì tự parse Solidity lần nữa.
- **AI-assisted review**: lấy bounded evidence packet từ CLI/SDK; core vẫn offline và không tự gửi
  source hay credential tới model.

### Call to action

```bash
go install github.com/th13vn/w3goaudit/cmd/w3goaudit@latest
w3goaudit ./contracts/ --html
```

Bắt đầu bằng `audit.md`, kiểm tra `data/manifest.json`, rồi mở deep dive của main contract cần
review trước. Với codebase lớn, build `database.json` một lần và dùng `extract` cho các câu hỏi
điều tra tiếp theo.

## 6. Documentation cần đọc

- [README.md](../README.md) – quick start, feature summary và result-folder overview.
- [Usage Guide](usage.md) – CLI flags, build/extract, output, config, troubleshooting và CI.
- [Workflows](workflows.md) – workflow scan/build/report, Mermaid diagrams và error handling.
- [Project Overview](project-overview.md) – kiến trúc, package structure, design decisions và test.
- [Internals](internals.md) – thuật toán C3, AST, taint, access control, call graph và precision limits.
- [SDK Documentation](sdk.md) – API Go, custom pipeline, bounded queries và integration examples.
- [WQL Syntax](wql-syntax.md) – grammar, scopes, matchers, presets, taint và worked examples.
- [Extension Output](extension-output.md) – schema và consumption model của các artifact JSON cho editor.
- [Upgrade 0.8](upgrade-0.8.md) – migration notes cho workflow, evidence và CI baselines.
- [CLI map](../cmd/w3goaudit/AI.md), [builder map](../pkg/builder/AI.md), [engine map](../pkg/engine/AI.md),
  [report map](../pkg/report/AI.md) – invariants và file-level entry points cho contributor.

## 7. Giới hạn cần nói rõ

W3GoAudit là static analysis. Numbered workflows là bounded structural evidence, không phải proof
đầy đủ về mọi execution path trên EVM. External behavior, dynamic dispatch, alias mơ hồ và parser
loss vẫn có thể để lại limitation hoặc unknown. Finding cần được xác nhận trong context protocol và
test/PoC phù hợp; không nên diễn giải “không có finding” thành “an toàn tuyệt đối”.

