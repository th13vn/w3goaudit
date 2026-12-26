package builder

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/th13vn/solast-go/pkg/ast"
	"github.com/th13vn/w3goaudit/pkg/types"
)

// ASTBuilder builds w3goaudit AST from Solidity AST
type ASTBuilder struct {
	contract        *types.Contract
	function        *types.Function
	scopeID         string
	rawFunction     *ast.FunctionDefinition
	db              *types.Database
	locator         *sourceLocator
	symbolTable     map[string]string // variable name -> RefKind (parameter, state_var, local_var)
	symbolTypes     map[string]types.TypeInfo
	symbolLocations map[string]string
	symbolRefIDs    map[string]string
	symbolScopes    []astSymbolScope
	taintTable      map[string][]string // variable name -> list of taints
	paramNames      map[string]bool     // quick lookup for parameter names
	stateVarNames   map[string]bool     // quick lookup for state variable names
	assemblyScopes  []map[string]assemblySymbol
	assemblyFlow    map[*types.ASTNode]assemblyControlFlow
	assemblyLHS     map[*types.ASTNode]int
	assemblyTypes   map[*types.ASTNode]assemblyObservedType
}

type astSymbolSnapshot struct {
	kind        string
	kindExists  bool
	typeInfo    types.TypeInfo
	typeExists  bool
	location    string
	locExists   bool
	taint       []string
	taintExists bool
	refID       string
	refExists   bool
}

type astSymbolScope map[string]astSymbolSnapshot

type assemblySymbol struct {
	taintSources []string
	typeInfo     types.TypeInfo
	refID        string
}

type assemblyFlowState struct {
	taintTable     map[string][]string
	symbolTypes    map[string]types.TypeInfo
	assemblyScopes []map[string]assemblySymbol
}

type assemblyControlFlow struct {
	kind       string
	condition  *types.ASTNode
	pre        []*types.ASTNode
	body       []*types.ASTNode
	post       []*types.ASTNode
	cases      [][]*types.ASTNode
	hasDefault bool
}

type assemblyObservedType struct {
	initialized bool
	unknown     bool
	typeInfo    types.TypeInfo
}

const maxAssemblyLoopFixpointPasses = 16

// BuildFunctionAST builds an AST tree for a function body
func BuildFunctionAST(fndef *ast.FunctionDefinition, fn *types.Function, contract *types.Contract, db *types.Database) *types.ASTNode {
	file := ""
	if fn != nil {
		file = fn.SourceFile
	}
	if file == "" && contract != nil {
		file = contract.SourceFile
	}
	return buildFunctionASTWithLocator(fndef, fn, contract, db, sourceLocatorFromDatabase(db, file))
}

func buildFunctionASTWithLocator(fndef *ast.FunctionDefinition, fn *types.Function, contract *types.Contract, db *types.Database, locator *sourceLocator) *types.ASTNode {
	builder := &ASTBuilder{
		contract:        contract,
		function:        fn,
		rawFunction:     fndef,
		db:              db,
		locator:         locator,
		symbolTable:     make(map[string]string),
		symbolTypes:     make(map[string]types.TypeInfo),
		symbolLocations: make(map[string]string),
		symbolRefIDs:    make(map[string]string),
		taintTable:      make(map[string][]string),
		paramNames:      make(map[string]bool),
		stateVarNames:   make(map[string]bool),
	}
	if fn != nil && fn.Selector != "" && fn.SourceFile != "" && fn.ContractName != "" {
		builder.scopeID = types.MakeFunctionID(fn.SourceFile, fn.ContractName, fn.Selector)
	}

	// Build symbol table
	builder.buildSymbolTable()

	// Create function root node
	root := types.NewASTNode(types.KindDeclFunction)
	builder.locator.apply(root, fndef)
	root.Name = fn.Name
	root.SetAttribute("visibility", string(fn.Visibility))
	root.SetAttribute("mutability", string(fn.StateMutability))

	// Build AST from function body
	if fndef.Body != nil {
		builder.buildBlock(root, fndef.Body)
	}

	builder.backfillIdentifierPositions(root)
	return root
}

// buildDetachedExpressionAST builds a call-site expression without mutating
// the function's persisted AST. It is used for modifier invocation arguments,
// whose bindings are semantically relevant to the modifier body.
func buildDetachedExpressionAST(expr ast.Node, fn *types.Function, contract *types.Contract, db *types.Database, locator *sourceLocator, symbolDataLocations map[string]string) *types.ASTNode {
	builder := &ASTBuilder{
		contract:        contract,
		function:        fn,
		db:              db,
		locator:         locator,
		symbolTable:     make(map[string]string),
		symbolTypes:     make(map[string]types.TypeInfo),
		symbolLocations: make(map[string]string),
		symbolRefIDs:    make(map[string]string),
		taintTable:      make(map[string][]string),
		paramNames:      make(map[string]bool),
		stateVarNames:   make(map[string]bool),
	}
	if fn != nil && fn.Selector != "" && fn.SourceFile != "" && fn.ContractName != "" {
		builder.scopeID = types.MakeFunctionID(fn.SourceFile, fn.ContractName, fn.Selector)
	}
	// Seed contract storage first. Function parameters are added afterward so
	// their active RefKind/type wins when Solidity permits declaration shadowing.
	if contract != nil {
		for _, binding := range exactStateVariablesForAST(db, contract) {
			stateVar := binding.variable
			if stateVar == nil || stateVar.Name == "" {
				continue
			}
			builder.symbolTable[stateVar.Name] = "state_var"
			builder.stateVarNames[stateVar.Name] = true
			builder.symbolTypes[stateVar.Name] = builder.typeInfoFromTypeName(stateVar.TypeName, "state_var")
			builder.symbolLocations[stateVar.Name] = "storage"
			builder.symbolRefIDs[stateVar.Name] = binding.owner.ID + "." + stateVar.Name
		}
	}
	if fn != nil {
		for _, param := range fn.Parameters {
			if param == nil || param.Name == "" {
				continue
			}
			builder.symbolTable[param.Name] = "parameter"
			builder.paramNames[param.Name] = true
			builder.symbolTypes[param.Name] = builder.typeInfoFromTypeName(param.TypeName, "parameter")
			builder.symbolRefIDs[param.Name] = builder.parameterRefID(param.Name)
			if inherited, ok := symbolDataLocations[param.Name]; ok {
				builder.symbolLocations[param.Name] = inherited
			}
		}
	}
	return builder.buildExpression(expr)
}

// BuildModifierAST preserves the original one-argument SDK API. Without owning
// contract context it cannot classify state-variable references; new callers
// should prefer BuildModifierASTWithContext.
func BuildModifierAST(moddef *ast.ModifierDefinition) *types.ASTNode {
	return buildModifierASTWithLocator(moddef, nil, nil, nil)
}

// BuildModifierASTWithContext builds a modifier AST with its owning contract
// and database so state-variable references and source locations are resolved.
func BuildModifierASTWithContext(moddef *ast.ModifierDefinition, contract *types.Contract, db *types.Database) *types.ASTNode {
	file := ""
	if contract != nil {
		file = contract.SourceFile
	}
	return buildModifierASTWithLocator(moddef, contract, db, sourceLocatorFromDatabase(db, file))
}

func buildModifierASTWithLocator(moddef *ast.ModifierDefinition, contract *types.Contract, db *types.Database, locator *sourceLocator) *types.ASTNode {
	builder := &ASTBuilder{
		contract:        contract,
		db:              db,
		locator:         locator,
		symbolTable:     make(map[string]string),
		symbolTypes:     make(map[string]types.TypeInfo),
		symbolLocations: make(map[string]string),
		symbolRefIDs:    make(map[string]string),
		taintTable:      make(map[string][]string),
		paramNames:      make(map[string]bool),
		stateVarNames:   make(map[string]bool),
	}
	if moddef != nil && contract != nil {
		builder.scopeID = types.MakeModifierID(contract.SourceFile, contract.Name, moddef.Name)
	}

	// Add the owning contract's state variables so writes/reads of them inside
	if contract != nil {
		for _, binding := range exactStateVariablesForAST(db, contract) {
			sv := binding.variable
			builder.symbolTable[sv.Name] = "state_var"
			ti := builder.typeInfoFromTypeName(sv.TypeName, "state_var")
			builder.symbolTypes[sv.Name] = ti
			builder.stateVarNames[sv.Name] = true
			builder.symbolLocations[sv.Name] = "storage"
			builder.symbolRefIDs[sv.Name] = binding.owner.ID + "." + sv.Name
		}
	}

	// Modifier parameters are active locals and must shadow same-named state
	// variables in RefKind, type facts, taint, and state-write classification.
	for _, param := range moddef.Parameters {
		if param.Name != "" {
			builder.symbolTable[param.Name] = "parameter"
			builder.paramNames[param.Name] = true
			builder.symbolTypes[param.Name] = builder.typeInfoFromTypeName(getTypeName(param.TypeName), "modifier_parameter")
			builder.symbolLocations[param.Name] = param.StorageLocation
			builder.symbolRefIDs[param.Name] = builder.parameterRefID(param.Name)
		}
	}

	// Create modifier root node
	root := types.NewASTNode(types.KindDeclModifier)
	builder.locator.apply(root, moddef)
	root.Name = moddef.Name

	// Build AST from modifier body
	if moddef.Body != nil {
		builder.buildBlock(root, moddef.Body)
	}

	builder.backfillIdentifierPositions(root)
	return root
}

// backfillIdentifierPositions stamps precise source spans onto bare identifier
// occurrences that solast leaves unlocated. solast v0.1.7 only ranges postfix
// (member/index/call) expressions and statement nodes — its parsePrimary never
// calls setLocation — so every plain identifier arrives with no line/col/byte.
//
// Each identifier stamped here is structurally anchored to a located parent
// whose grammar pins the identifier to a known edge of the parent's span, so the
// derived range is exact, never a text search:
//   - a member-access / call receiver and an array-index base begin at the
//     parent's first byte;
//   - an assignment target (lvalue) begins at the assignment node's first byte.
//
// Interior operands (arithmetic operands, plain call arguments) have no such
// grammatical anchor and are deliberately left unlocated; xref omits those
// occurrences rather than emit an approximate range. A complete fix would be a
// solast change ranging primary expressions upstream.
func (b *ASTBuilder) backfillIdentifierPositions(root *types.ASTNode) {
	if root == nil || b.locator == nil {
		return
	}
	var walk func(n *types.ASTNode)
	walk = func(n *types.ASTNode) {
		if n == nil {
			return
		}
		switch {
		case n.Kind == types.KindExprMemberAccess, n.Kind == types.KindExprIndexAccess,
			n.Kind == types.KindStmtAssign:
			if len(n.Children) > 0 {
				b.stampLeadingIdentifier(n, n.Children[0])
			}
		case strings.HasPrefix(n.Kind, "call."):
			for _, c := range n.Children {
				if c != nil && c.GetAttributeBool("call_receiver") {
					b.stampLeadingIdentifier(n, c)
					break
				}
			}
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(root)
}

// stampLeadingIdentifier positions a bare, unlocated identifier that begins at
// parent.StartByte (on parent.StartLine). A Solidity identifier is a single
// contiguous ASCII token, so its half-open byte span is [start, start+len(name)]
// and both columns come from the shared source locator.
func (b *ASTBuilder) stampLeadingIdentifier(parent, child *types.ASTNode) {
	if child == nil || child.Kind != types.KindExprIdentifier || child.Name == "" {
		return
	}
	if child.StartLine != 0 || child.StartByte != 0 { // already located
		return
	}
	if parent.StartLine == 0 { // no usable anchor on the parent
		return
	}
	startByte := parent.StartByte
	endByte := startByte + len(child.Name)
	child.StartLine, child.EndLine = parent.StartLine, parent.StartLine
	child.StartByte, child.EndByte = startByte, endByte
	if col, ok := b.locator.column(parent.StartLine, startByte); ok {
		child.StartCol = col
	}
	if col, ok := b.locator.column(parent.StartLine, endByte); ok {
		child.EndCol = col
	}
}

// buildSymbolTable builds a symbol table for variable lookups.
//
// Contract and inherited state are seeded first, then parameters and named
// returns. Declaration-aware block/for scopes temporarily overlay these maps
// and restore only names declared in the exited scope.
func (b *ASTBuilder) buildSymbolTable() {
	// Seed contract state first. Function parameters, named returns, and later
	// local declarations are active locals and overwrite same-named state facts.
	for _, binding := range exactStateVariablesForAST(b.db, b.contract) {
		sv := binding.variable
		b.symbolTable[sv.Name] = "state_var"
		ti := b.typeInfoFromTypeName(sv.TypeName, "state_var")
		b.symbolTypes[sv.Name] = ti
		b.addSemanticStateSymbol(sv.Name, binding.owner, ti)
		b.stateVarNames[sv.Name] = true
		b.symbolLocations[sv.Name] = "storage"
		b.symbolRefIDs[sv.Name] = binding.owner.ID + "." + sv.Name
	}

	// Add function parameters after storage so Solidity shadowing is reflected
	// consistently in RefKind, type facts, taint, and mutation classification.
	for i, param := range b.function.Parameters {
		if param.Name != "" {
			b.symbolTable[param.Name] = "parameter"
			ti := b.typeInfoFromTypeName(param.TypeName, "parameter")
			b.symbolTypes[param.Name] = ti
			b.paramNames[param.Name] = true
			b.symbolRefIDs[param.Name] = b.parameterRefID(param.Name)
			b.addSemanticSymbol(param.Name, "parameter", ti)
			if b.rawFunction != nil && i < len(b.rawFunction.Parameters) && b.rawFunction.Parameters[i] != nil {
				b.symbolLocations[param.Name] = b.rawFunction.Parameters[i].StorageLocation
			}
		}
	}

	// Named return parameters are Solidity locals: inline assembly may read and
	// assign them directly (for example `result := value`). Keep them in the
	// surrounding symbol state so Yul writes are visible after the assignment.
	// Add them after parameters so the named local wins if it shadows either a
	// state variable or an input parameter.
	for i, result := range b.function.Returns {
		if result.Name != "" {
			b.symbolTable[result.Name] = "local_var"
			ti := b.typeInfoFromTypeName(result.TypeName, "return_parameter")
			b.symbolTypes[result.Name] = ti
			delete(b.symbolRefIDs, result.Name)
			if b.rawFunction != nil && i < len(b.rawFunction.ReturnParameters) && b.rawFunction.ReturnParameters[i] != nil {
				b.symbolRefIDs[result.Name] = b.solidityLocalDeclarationRefID(result.Name, b.rawFunction.ReturnParameters[i])
			}
			b.addSemanticSymbol(result.Name, "local_var", ti)
			if b.rawFunction != nil && i < len(b.rawFunction.ReturnParameters) && b.rawFunction.ReturnParameters[i] != nil {
				b.symbolLocations[result.Name] = b.rawFunction.ReturnParameters[i].StorageLocation
			}
		}
	}

	// Note: Local variables are added during traversal
}

func (b *ASTBuilder) pushSymbolScope() {
	b.symbolScopes = append(b.symbolScopes, make(astSymbolScope))
}

func (b *ASTBuilder) popSymbolScope() {
	if len(b.symbolScopes) == 0 {
		return
	}
	scope := b.symbolScopes[len(b.symbolScopes)-1]
	b.symbolScopes = b.symbolScopes[:len(b.symbolScopes)-1]
	for name, snapshot := range scope {
		if snapshot.kindExists {
			b.symbolTable[name] = snapshot.kind
		} else {
			delete(b.symbolTable, name)
		}
		if snapshot.typeExists {
			b.symbolTypes[name] = snapshot.typeInfo
		} else {
			delete(b.symbolTypes, name)
		}
		if snapshot.locExists {
			b.symbolLocations[name] = snapshot.location
		} else {
			delete(b.symbolLocations, name)
		}
		if snapshot.taintExists {
			b.taintTable[name] = append([]string(nil), snapshot.taint...)
		} else {
			delete(b.taintTable, name)
		}
		if snapshot.refExists {
			b.symbolRefIDs[name] = snapshot.refID
		} else {
			delete(b.symbolRefIDs, name)
		}
	}
}

func (b *ASTBuilder) declareSymbol(name, kind string, typeInfo types.TypeInfo, dataLocation string) {
	if name == "" {
		return
	}
	if len(b.symbolScopes) > 0 {
		scope := b.symbolScopes[len(b.symbolScopes)-1]
		if _, recorded := scope[name]; !recorded {
			oldKind, kindExists := b.symbolTable[name]
			oldType, typeExists := b.symbolTypes[name]
			oldLocation, locExists := b.symbolLocations[name]
			oldTaint, taintExists := b.taintTable[name]
			oldRefID, refExists := b.symbolRefIDs[name]
			scope[name] = astSymbolSnapshot{
				kind:        oldKind,
				kindExists:  kindExists,
				typeInfo:    oldType,
				typeExists:  typeExists,
				location:    oldLocation,
				locExists:   locExists,
				taint:       append([]string(nil), oldTaint...),
				taintExists: taintExists,
				refID:       oldRefID,
				refExists:   refExists,
			}
		}
	}
	b.symbolTable[name] = kind
	b.symbolTypes[name] = typeInfo
	b.symbolLocations[name] = dataLocation
	if kind != "state_var" {
		delete(b.symbolRefIDs, name)
	}
}

// buildBlock builds AST nodes for a block statement
func (b *ASTBuilder) buildBlock(parent *types.ASTNode, block *ast.Block) {
	b.pushSymbolScope()
	defer b.popSymbolScope()
	for _, stmt := range block.Statements {
		node := b.buildStatement(stmt)
		if node != nil {
			parent.AddChild(node)
		}
	}
}

// buildStatement dispatches to buildStatementInner and stamps source location
// onto the produced node. Central chokepoint so every statement node is located.
func (b *ASTBuilder) buildStatement(stmt ast.Node) *types.ASTNode {
	node := b.buildStatementInner(stmt)
	if _, ok := stmt.(*ast.ExpressionStatement); ok && node != nil &&
		(node.StartLine > 0 || node.EndLine > 0 || node.StartByte > 0 || node.EndByte > 0) {
		// ExpressionStatement reuses the semantic expression node returned by
		// buildExpression. Keep that expression-owned span instead of replacing
		// it with the enclosing semicolon-inclusive statement range.
		return node
	}
	b.locator.apply(node, stmt)
	return node
}

// buildStatementInner builds AST node for a statement
func (b *ASTBuilder) buildStatementInner(stmt ast.Node) *types.ASTNode {
	if stmt == nil {
		return nil
	}

	switch s := stmt.(type) {
	case *ast.ExpressionStatement:
		return b.buildExpression(s.Expression)

	case *ast.VariableDeclarationStatement:
		return b.buildVariableDeclaration(s)

	case *ast.IfStatement:
		return b.buildIfStatement(s)

	case *ast.WhileStatement:
		return b.buildWhileStatement(s)

	case *ast.ForStatement:
		return b.buildForStatement(s)

	case *ast.BreakStatement:
		return types.NewASTNode("stmt.break")

	case *ast.ContinueStatement:
		return types.NewASTNode("stmt.continue")

	case *ast.ReturnStatement:
		return b.buildReturn(s)

	case *ast.EmitStatement:
		return b.buildEmit(s)

	case *ast.RevertStatement:
		return b.buildRevertStatement(s)

	case *ast.DoWhileStatement:
		return b.buildDoWhileStatement(s)

	case *ast.TryStatement:
		return b.buildTryStatement(s)

	case *ast.Block:
		blockNode := types.NewASTNode(types.KindStmtBlock)
		b.buildBlock(blockNode, s)
		return blockNode

	case *ast.UncheckedBlock:
		uncheckedNode := types.NewASTNode(types.KindStmtUnchecked)
		if s.Body != nil {
			b.buildBlock(uncheckedNode, s.Body)
		}
		return uncheckedNode

	case *ast.InlineAssembly:
		return b.buildInlineAssembly(s)

	default:
		// Unknown statement type - create a generic node
		node := types.NewASTNode("statement")
		return node
	}
}

// buildInlineAssembly builds AST for inline assembly block
func (b *ASTBuilder) buildInlineAssembly(asm *ast.InlineAssembly) *types.ASTNode {
	node := types.NewASTNode(types.KindAsmBlock)
	b.locator.apply(node, asm)

	if asm.Language != "" {
		node.SetAttribute("language", asm.Language)
	}

	// Process assembly body
	if asm.Body != nil {
		b.buildAssemblyBlock(node, asm.Body)
	}

	return node
}

// buildAssemblyBlock processes assembly operations
func (b *ASTBuilder) buildAssemblyBlock(parent *types.ASTNode, block *ast.AssemblyBlock) {
	if block == nil {
		return
	}
	b.pushAssemblyScope()
	defer b.popAssemblyScope()
	b.buildAssemblyBlockOperations(parent, block)
}

func (b *ASTBuilder) buildAssemblyBlockOperations(parent *types.ASTNode, block *ast.AssemblyBlock) {
	for _, op := range block.Operations {
		opNode := b.buildAssemblyOperation(op)
		if opNode != nil {
			parent.AddChild(opNode)
		}
	}
}

// buildAssemblyOperation dispatches to buildAssemblyOperationInner and stamps
// source location onto the produced node.
func (b *ASTBuilder) buildAssemblyOperation(op ast.Node) *types.ASTNode {
	node := b.buildAssemblyOperationInner(op)
	b.locator.apply(node, op)
	return node
}

// buildAssemblyOperationInner builds AST node for an assembly operation
func (b *ASTBuilder) buildAssemblyOperationInner(op ast.Node) *types.ASTNode {
	if op == nil {
		return nil
	}

	switch o := op.(type) {
	case *ast.AssemblyCall:
		return b.buildAssemblyCall(o)
	case *ast.AssemblyIdentifier:
		if o.Name == "break" || o.Name == "continue" || o.Name == "leave" {
			return types.NewASTNode("stmt." + o.Name)
		}
		return b.buildAssemblyIdentifier(o.Name)
	case *ast.Identifier:
		if o.Name == "break" || o.Name == "continue" || o.Name == "leave" {
			return types.NewASTNode("stmt." + o.Name)
		}
		return b.buildAssemblyIdentifier(o.Name)
	case *ast.AssemblyFunctionDefinition:
		node := types.NewASTNode("decl.yul_function")
		node.Name = o.Name
		for _, arg := range o.Arguments {
			p := types.NewASTNode(types.KindDeclParameter)
			p.Name = arg.Name
			node.AddChild(p)
		}
		if o.Body != nil {
			body := b.buildAssemblyBlockNode(o.Body)
			node.AddChild(body)
		}
		return node
	case *ast.AssemblyLiteral:
		return buildAssemblyLiteral(o)
	case *ast.AssemblyLocalDefinition:
		return b.buildAssemblyLocalDefinition(o)
	case *ast.AssemblyAssignment:
		return b.buildAssemblyAssignment(o)
	case *ast.AssemblyBlock:
		return b.buildAssemblyBlockNode(o)
	case *ast.AssemblyIf:
		return b.buildAssemblyIf(o)
	case *ast.AssemblySwitch:
		return b.buildAssemblySwitch(o)
	case *ast.AssemblyFor:
		return b.buildAssemblyFor(o)
	default:
		// Generic assembly operation
		return types.NewASTNode("assembly_operation")
	}
}

func buildAssemblyLiteral(literal *ast.AssemblyLiteral) *types.ASTNode {
	node := types.NewASTNode(types.KindExprLiteral)
	node.Value = literal.Value
	if literal.Kind == "number" {
		if strings.HasPrefix(literal.Value, "0x") || strings.HasPrefix(literal.Value, "0X") {
			node.SetAttribute("subtype", "hex")
			node.SetAttribute("literal_class", "numeric_hex")
		} else {
			node.SetAttribute("subtype", "number")
			node.SetAttribute("literal_class", "numeric_decimal")
		}
	} else {
		node.SetAttribute("subtype", literal.Kind)
	}
	node.SetAttribute("assembly", true)
	return node
}

func (b *ASTBuilder) buildAssemblyLocalDefinition(definition *ast.AssemblyLocalDefinition) *types.ASTNode {
	node := types.NewASTNode(types.KindDeclVariable)
	node.SetAttribute("assembly", true)
	var expression *types.ASTNode
	if definition.Expression != nil {
		expression = b.buildAssemblyOperation(definition.Expression)
	}
	taintSources := b.computeTaint(expression)
	typeInfo := b.typeFromNode(expression)
	lhsCount := 0
	for position, name := range definition.Names {
		if name == nil || name.Name == "" {
			continue
		}
		lhsCount++
		b.declareAssemblySymbol(name.Name, assemblySymbol{
			taintSources: append([]string(nil), taintSources...),
			typeInfo:     typeInfo,
			refID:        b.assemblyDeclarationRefID(name.Name, position, name, definition),
		})
		identifier := b.buildAssemblyIdentifier(name.Name)
		identifier.SetAttribute("tuple_index", strconv.Itoa(position))
		node.AddChild(identifier)
	}
	node.SetAttribute("tuple_arity", strconv.Itoa(len(definition.Names)))
	b.setAssemblyLHSCount(node, lhsCount)
	if expression != nil {
		node.AddChild(expression)
	}
	return node
}

func (b *ASTBuilder) buildAssemblyAssignment(assignment *ast.AssemblyAssignment) *types.ASTNode {
	// Yul assignment without `let` updates an existing Yul or Solidity symbol.
	node := types.NewASTNode(types.KindStmtAssign)
	node.SetAttribute("assembly", true)
	var expression *types.ASTNode
	if assignment.Expression != nil {
		expression = b.buildAssemblyOperation(assignment.Expression)
	}
	taintSources := b.computeTaint(expression)
	typeInfo := b.typeFromNode(expression)
	lhsCount := 0
	for position, name := range assignment.Names {
		if name == nil || name.Name == "" {
			continue
		}
		lhsCount++
		b.assignAssemblySymbol(name.Name, taintSources, typeInfo)
		identifier := b.buildAssemblyIdentifier(name.Name)
		identifier.SetAttribute("tuple_index", strconv.Itoa(position))
		node.AddChild(identifier)
	}
	node.SetAttribute("tuple_arity", strconv.Itoa(len(assignment.Names)))
	b.setAssemblyLHSCount(node, lhsCount)
	if expression != nil {
		node.AddChild(expression)
	}
	return node
}

func (b *ASTBuilder) buildAssemblyBlockNode(block *ast.AssemblyBlock) *types.ASTNode {
	node := types.NewASTNode(types.KindStmtBlock)
	node.SetAttribute("assembly", true)
	b.buildAssemblyBlock(node, block)
	return node
}

func (b *ASTBuilder) buildAssemblyIf(statement *ast.AssemblyIf) *types.ASTNode {
	node := types.NewASTNode(types.KindStmtIf)
	node.SetAttribute("assembly", true)
	condition := b.buildAssemblyCondition(statement.Condition, "if")
	if condition != nil {
		node.AddChild(condition)
	}
	inputState := b.snapshotAssemblyFlowState()
	bodyStart := len(node.Children)
	if statement.Body != nil {
		b.restoreAssemblyFlowState(inputState)
		b.buildAssemblyBlock(node, statement.Body)
		bodyState := b.snapshotAssemblyFlowState()
		b.restoreAssemblyFlowState(b.mergeAssemblyFlowStates(inputState, bodyState))
	}
	b.setAssemblyControlFlow(node, assemblyControlFlow{
		kind:      "if",
		condition: condition,
		body:      assemblyChildSlice(node, bodyStart),
	})
	return node
}

func (b *ASTBuilder) buildAssemblySwitch(statement *ast.AssemblySwitch) *types.ASTNode {
	node := types.NewASTNode(types.KindStmtIf)
	node.SetAttribute("assembly", true)
	node.SetAttribute("switch", true)
	condition := b.buildAssemblyCondition(statement.Expression, "")
	if condition != nil {
		node.AddChild(condition)
	}
	inputState := b.snapshotAssemblyFlowState()
	pathStates, caseNodes, hasDefault := b.buildAssemblySwitchCases(node, statement, inputState)
	if !hasDefault || len(pathStates) == 0 {
		pathStates = append(pathStates, inputState)
	}
	b.restoreAssemblyFlowState(b.mergeAssemblyFlowStates(pathStates...))
	b.setAssemblyControlFlow(node, assemblyControlFlow{
		kind:       "switch",
		condition:  condition,
		cases:      caseNodes,
		hasDefault: hasDefault,
	})
	return node
}

func (b *ASTBuilder) buildAssemblySwitchCases(node *types.ASTNode, statement *ast.AssemblySwitch, inputState assemblyFlowState) ([]assemblyFlowState, [][]*types.ASTNode, bool) {
	pathStates := make([]assemblyFlowState, 0, len(statement.Cases)+1)
	caseNodes := make([][]*types.ASTNode, 0, len(statement.Cases))
	hasDefault := false
	for _, currentCase := range statement.Cases {
		if currentCase == nil {
			caseNodes = append(caseNodes, nil)
			continue
		}
		hasDefault = hasDefault || currentCase.Default
		if currentCase.Body == nil {
			caseNodes = append(caseNodes, nil)
			pathStates = append(pathStates, inputState)
			continue
		}
		b.restoreAssemblyFlowState(inputState)
		caseStart := len(node.Children)
		b.buildAssemblyBlock(node, currentCase.Body)
		if len(node.Children) == caseStart {
			empty := types.NewASTNode(types.KindStmtBlock)
			b.locator.apply(empty, currentCase.Body)
			node.AddChild(empty)
		}
		for _, child := range node.Children[caseStart:] {
			child.SetAttribute("workflow_case", strconv.Itoa(len(caseNodes)))
			if currentCase.Default {
				child.SetAttribute("workflow_case_value", "default")
			} else if currentCase.Value != nil {
				child.SetAttribute("workflow_case_value", workflowExpression(b.buildAssemblyOperation(currentCase.Value)))
			}
		}
		caseNodes = append(caseNodes, assemblyChildSlice(node, caseStart))
		pathStates = append(pathStates, b.snapshotAssemblyFlowState())
	}
	return pathStates, caseNodes, hasDefault
}

func (b *ASTBuilder) buildAssemblyFor(loop *ast.AssemblyFor) *types.ASTNode {
	node := types.NewASTNode(types.KindStmtLoop)
	node.SetAttribute("assembly", true)
	node.SetAttribute("loop_type", "asm_for")
	b.pushAssemblyScope()
	defer b.popAssemblyScope()

	preStart := len(node.Children)
	if loop.Pre != nil {
		b.buildAssemblyBlockOperations(node, loop.Pre)
	}
	preNodes := assemblyChildSlice(node, preStart)
	condition := b.buildAssemblyCondition(loop.Condition, "loop")
	if condition != nil {
		node.AddChild(condition)
	}
	loopInputState := b.snapshotAssemblyFlowState()
	b.restoreAssemblyFlowState(loopInputState)

	bodyStart := len(node.Children)
	if loop.Body != nil {
		b.buildAssemblyBlock(node, loop.Body)
	}
	bodyNodes := assemblyChildSlice(node, bodyStart)
	postStart := len(node.Children)
	if loop.Post != nil {
		b.buildAssemblyBlock(node, loop.Post)
	}
	flow := assemblyControlFlow{
		kind:      "for",
		condition: condition,
		pre:       preNodes,
		body:      bodyNodes,
		post:      assemblyChildSlice(node, postStart),
	}
	b.setAssemblyControlFlow(node, flow)
	for _, child := range preNodes {
		child.SetAttribute("workflow_loop_part", "init")
	}
	for _, child := range bodyNodes {
		child.SetAttribute("workflow_loop_part", "body")
	}
	for _, child := range flow.post {
		child.SetAttribute("workflow_loop_part", "post")
	}
	b.restoreAssemblyFlowState(b.runAssemblyLoopFixpoint(loopInputState, flow))
	return node
}

func (b *ASTBuilder) buildAssemblyCondition(operation ast.Node, role string) *types.ASTNode {
	if operation == nil {
		return nil
	}
	node := b.buildAssemblyOperation(operation)
	if node != nil && role != "" {
		node.SetAttribute("cond_role", role)
	}
	return node
}

// buildAssemblyCall dispatches to buildAssemblyCallInner and stamps source
// location onto the produced node.
func (b *ASTBuilder) buildAssemblyCall(call *ast.AssemblyCall) *types.ASTNode {
	node := b.buildAssemblyCallInner(call)
	b.locator.apply(node, call)
	return node
}

// buildAssemblyCallInner builds AST for an assembly function call (e.g., call, delegatecall, staticcall)
func (b *ASTBuilder) buildAssemblyCallInner(call *ast.AssemblyCall) *types.ASTNode {
	// Classify the assembly call based on the function name
	callType := b.classifyAssemblyCall(call.FunctionName)

	node := types.NewASTNode(callType)
	node.Name = call.FunctionName
	node.SetAttribute("assembly", true)

	// Add arguments as children
	for _, arg := range call.Arguments {
		argNode := b.buildAssemblyOperation(arg)
		if argNode != nil {
			node.AddChild(argNode)
		}
	}

	return node
}

// classifyAssemblyCall classifies an assembly call based on the opcode name
func (b *ASTBuilder) classifyAssemblyCall(opcode string) string {
	switch opcode {
	case "call":
		return types.KindAsmCall
	case "delegatecall":
		return types.KindAsmDelegatecall
	case "staticcall":
		return types.KindAsmStaticcall
	case "sstore":
		return types.KindAsmSstore
	case "sload":
		return types.KindAsmSload
	case "selfdestruct":
		return types.KindAsmSelfdestruct
	case "create":
		return types.KindAsmCreate
	case "create2":
		return types.KindAsmCreate2
	case "log0":
		return types.KindAsmLog0
	case "log1":
		return types.KindAsmLog1
	case "log2":
		return types.KindAsmLog2
	case "log3":
		return types.KindAsmLog3
	case "log4":
		return types.KindAsmLog4
	case "revert":
		return types.KindAsmRevert
	case "return":
		return types.KindAsmReturn
	default:
		return types.KindAsmOperation
	}
}

// build Variable declaration
func (b *ASTBuilder) buildVariableDeclaration(stmt *ast.VariableDeclarationStatement) *types.ASTNode {
	node := types.NewASTNode(types.KindDeclVariable)

	// Add variables to symbol table as local_var
	// Note: stmt.Variables may contain nil entries for tuple holes like (, uint b) = f()
	for _, decl := range stmt.Variables {
		if decl == nil {
			continue
		}
		if decl.Name != "" {
			ti := b.typeInfoFromTypeName(getTypeName(decl.TypeName), "local_var")
			b.declareSymbol(decl.Name, "local_var", ti, decl.StorageLocation)
			if refID := b.solidityLocalDeclarationRefID(decl.Name, decl); refID != "" {
				b.symbolRefIDs[decl.Name] = refID
			}
			b.addSemanticSymbol(decl.Name, "local_var", ti)
		}
	}

	// If there's an initial value, treat it as an assignment
	if stmt.InitialValue != nil {
		assignNode := types.NewASTNode(types.KindStmtAssign)
		lhsCount := 0
		assignNode.SetAttribute("tuple_arity", strconv.Itoa(len(stmt.Variables)))
		// Add variable identifiers
		for position, decl := range stmt.Variables {
			if decl == nil {
				continue
			}
			lhsCount++
			name := b.variableDeclarationIdentifierName(decl)
			ident := b.buildNamedIdentifier(name)
			if decl.Identifier != nil {
				b.locator.apply(ident, decl.Identifier)
			} else {
				b.locator.apply(ident, decl)
			}
			b.applyTypeAttributes(ident, b.symbolTypes[name])
			ident.SetAttribute("tuple_index", strconv.Itoa(position))
			assignNode.AddChild(ident)
		}
		assignNode.SetAttribute("assignment_lhs_count", strconv.Itoa(lhsCount))
		// Add initial value
		valueNode := b.buildExpression(stmt.InitialValue)
		if valueNode != nil {
			assignNode.AddChild(valueNode)
			for _, child := range assignNode.Children {
				if child != valueNode && child.Kind == types.KindExprIdentifier {
					b.promoteLegacyStorageAlias(child.Name, valueNode)
					if b.symbolLocations[child.Name] == "storage" {
						child.SetAttribute("data_location", "storage")
					}
				}
			}

			// Propagate data-flow taint
			rhsTaint := b.computeTaint(valueNode)
			if len(rhsTaint) > 0 {
				for _, child := range assignNode.Children {
					if child != valueNode && child.Kind == types.KindExprIdentifier {
						child.TaintSources = rhsTaint
						b.taintTable[child.Name] = rhsTaint

						// Add missing RefID for local var if not set
						// Attempt to extract from source identifier
						fromID := valueNode.RefID
						if fromID == "" {
							if valueNode.Kind == types.KindExprIdentifier {
								fromID = valueNode.RefID
							} else {
								src := valueNode.FindDescendant(func(n *types.ASTNode) bool { return n.Kind == types.KindExprIdentifier })
								if src != nil {
									fromID = src.RefID
								}
							}
						}

						if fromID != "" || child.RefID != "" {
							edge := &types.DataFlowEdge{
								FromID:   fromID,
								ToID:     child.RefID,
								FromNode: valueNode,
								ToNode:   child,
								Type:     "assignment",
							}
							if b.db != nil && b.db.DataFlow != nil {
								b.db.DataFlow.AddEdge(edge)
							}
						}
					}
				}
			}
			rhsType := b.typeFromNode(valueNode)
			if rhsType.IsKnown() {
				for _, child := range assignNode.Children {
					if child != valueNode && child.Kind == types.KindExprIdentifier && child.Name != "" {
						b.symbolTypes[child.Name] = rhsType
						b.applyTypeAttributes(child, rhsType)
						b.addSemanticSymbol(child.Name, child.RefKind, rhsType)
					}
				}
			}
		}
		return assignNode
	}

	return node
}

func (b *ASTBuilder) variableDeclarationIdentifierName(declaration *ast.VariableDeclaration) string {
	if declaration == nil {
		return ""
	}
	if declaration.Name != "" {
		return declaration.Name
	}
	var identifierNode ast.Node = declaration
	if declaration.Identifier != nil {
		if declaration.Identifier.Name != "" {
			return declaration.Identifier.Name
		}
		identifierNode = declaration.Identifier
	}
	if b != nil && b.db != nil && b.function != nil {
		if source := b.db.SourceFiles[b.function.SourceFile]; source != nil {
			if rng := identifierNode.GetRange(); rng != nil && rng[0] >= 0 && rng[1] <= len(source.Content) && rng[1] > rng[0] {
				candidate := source.Content[rng[0]:rng[1]]
				if candidate != "" && strings.IndexFunc(candidate, func(r rune) bool {
					return !(r == '_' || r == '$' || r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z')
				}) < 0 {
					return candidate
				}
			}
		}
	}
	return ""
}

// buildIfStatement builds AST for if statement
func (b *ASTBuilder) buildIfStatement(stmt *ast.IfStatement) *types.ASTNode {
	node := types.NewASTNode(types.KindStmtIf)

	// Condition. Tag it so templates can distinguish the test expression from
	// the then/else bodies (e.g. flagging `if (true)` without matching a
	// `return true` in the body). Mirrors the ternary's conditional_part tag.
	if stmt.Condition != nil {
		condNode := b.buildExpression(stmt.Condition)
		if condNode != nil {
			condNode.SetAttribute("cond_role", "if")
			node.AddChild(condNode)
		}
	}

	// Then branch
	if stmt.TrueBody != nil {
		thenNode := b.buildStatement(stmt.TrueBody)
		if thenNode != nil {
			node.AddChild(thenNode)
		}
	}

	// Else branch
	if stmt.FalseBody != nil {
		elseNode := b.buildStatement(stmt.FalseBody)
		if elseNode != nil {
			node.AddChild(elseNode)
		}
	}

	return node
}

// buildWhileStatement builds AST for while loop
func (b *ASTBuilder) buildWhileStatement(stmt *ast.WhileStatement) *types.ASTNode {
	node := types.NewASTNode(types.KindStmtLoop)
	node.SetAttribute("loop_type", "while")

	if stmt.Condition != nil {
		condNode := b.buildExpression(stmt.Condition)
		if condNode != nil {
			condNode.SetAttribute("cond_role", "loop")
			node.AddChild(condNode)
		}
	}

	if stmt.Body != nil {
		bodyNode := b.buildStatement(stmt.Body)
		if bodyNode != nil {
			node.AddChild(bodyNode)
		}
	}

	return node
}

// buildForStatement builds AST for for loop
func (b *ASTBuilder) buildForStatement(stmt *ast.ForStatement) *types.ASTNode {
	b.pushSymbolScope()
	defer b.popSymbolScope()
	node := types.NewASTNode(types.KindStmtLoop)
	node.SetAttribute("loop_type", "for")

	// Initialization
	if stmt.InitExpression != nil {
		initNode := b.buildStatement(stmt.InitExpression)
		if initNode != nil {
			initNode.SetAttribute("workflow_loop_part", "init")
			node.AddChild(initNode)
		}
	}

	// Condition
	if stmt.ConditionExpression != nil {
		condNode := b.buildExpression(stmt.ConditionExpression)
		if condNode != nil {
			condNode.SetAttribute("cond_role", "loop")
			node.AddChild(condNode)
		}
	}

	// The body executes before the post expression.
	if stmt.Body != nil {
		bodyNode := b.buildStatement(stmt.Body)
		if bodyNode != nil {
			bodyNode.SetAttribute("workflow_loop_part", "body")
			node.AddChild(bodyNode)
		}
	}

	// The post expression executes before the next condition. solast-go exposes
	// LoopExpression as a raw expression, not an ExpressionStatement.
	if stmt.LoopExpression != nil {
		loopNode := b.buildExpression(stmt.LoopExpression)
		if loopNode != nil {
			loopNode.SetAttribute("workflow_loop_part", "post")
			node.AddChild(loopNode)
		}
	}

	return node
}

// buildReturn builds AST for return statement
func (b *ASTBuilder) buildReturn(stmt *ast.ReturnStatement) *types.ASTNode {
	node := types.NewASTNode(types.KindStmtReturn)

	if stmt.Expression != nil {
		exprNode := b.buildExpression(stmt.Expression)
		if exprNode != nil {
			node.AddChild(exprNode)
		}
	}

	return node
}

// buildEmit builds AST for emit statement
func (b *ASTBuilder) buildEmit(stmt *ast.EmitStatement) *types.ASTNode {
	node := types.NewASTNode(types.KindStmtEmit)

	if stmt.EventCall != nil {
		callNode := b.buildExpression(stmt.EventCall)
		if callNode != nil {
			if callNode.Name != "" {
				if owner := b.scopedDeclOwner(func(c *types.Contract) bool { return contractHasEvent(c, callNode.Name) }); owner != nil {
					callNode.RefID = owner.ID + "." + callNode.Name
					callNode.RefKind = "event"
				}
			}
			node.AddChild(callNode)
		}
	}

	return node
}

// scopedDeclOwner returns the first contract along the current contract's C3
// linearization (itself first, then bases) whose predicate matches — the owner
// of a name-scoped declaration (error/event/modifier). Deterministic because
// LinearizedContracts is deterministic. Returns nil without contract/db context.
func (b *ASTBuilder) scopedDeclOwner(match func(*types.Contract) bool) *types.Contract {
	if b.db == nil || b.contract == nil {
		return nil
	}
	for _, c := range b.db.LinearizedContracts(b.contract) {
		if c != nil && match(c) {
			return c
		}
	}
	return nil
}

func contractHasError(c *types.Contract, name string) bool {
	for _, e := range c.Errors {
		if e != nil && e.Name == name {
			return true
		}
	}
	return false
}

func contractHasEvent(c *types.Contract, name string) bool {
	for _, e := range c.Events {
		if e != nil && e.Name == name {
			return true
		}
	}
	return false
}

// buildRevertStatement builds AST for a revert statement. The pinned parser
// emits `revert("reason")` and `revert CustomError(args)` as *ast.RevertStatement
// (NOT as a require/assert-style FunctionCall), so this is the only path that
// produces check.revert nodes. The revert arguments are attached as children so
// templates can match them via `args:` exactly like require/assert.
func (b *ASTBuilder) buildRevertStatement(stmt *ast.RevertStatement) *types.ASTNode {
	node := types.NewASTNode(types.KindCheckRevert)

	if stmt.RevertCall == nil {
		return node // bare `revert;` (rare)
	}

	switch rc := stmt.RevertCall.(type) {
	case *ast.FunctionCall:
		// `revert CustomError(args)` or `revert Lib.Error(args)` — record the
		// error name and expose each argument as a child for `args:` matching.
		switch e := rc.Expression.(type) {
		case *ast.Identifier:
			node.Name = e.Name
		case *ast.MemberAccess:
			node.Name = e.MemberName
		}
		if node.Name != "" {
			if owner := b.scopedDeclOwner(func(c *types.Contract) bool { return contractHasError(c, node.Name) }); owner != nil {
				node.RefID = owner.ID + "." + node.Name
				node.RefKind = "error"
			}
		}
		for _, arg := range rc.Arguments {
			if argNode := b.buildExpression(arg); argNode != nil {
				node.AddChild(argNode)
			}
		}
	default:
		// `revert("reason")` — RevertCall is the literal/expression directly.
		if argNode := b.buildExpression(stmt.RevertCall); argNode != nil {
			node.AddChild(argNode)
		}
	}

	return node
}

// buildDoWhileStatement builds AST for a do/while loop. Modeled as a generic
// loop (loop_type=do_while) with the body first and the condition last, so the
// shared `stmt.loop` matchers and `cond_role=loop` tagging apply uniformly.
func (b *ASTBuilder) buildDoWhileStatement(stmt *ast.DoWhileStatement) *types.ASTNode {
	node := types.NewASTNode(types.KindStmtLoop)
	node.SetAttribute("loop_type", "do_while")

	if stmt.Body != nil {
		if bodyNode := b.buildStatement(stmt.Body); bodyNode != nil {
			node.AddChild(bodyNode)
		}
	}

	if stmt.Condition != nil {
		if condNode := b.buildExpression(stmt.Condition); condNode != nil {
			condNode.SetAttribute("cond_role", "loop")
			node.AddChild(condNode)
		}
	}

	return node
}

// buildTryStatement builds AST for try/catch
func (b *ASTBuilder) buildTryStatement(stmt *ast.TryStatement) *types.ASTNode {
	node := types.NewASTNode(types.KindStmtTryCatch)

	// Try expression (the external call / contract creation). It executes on
	// every path; on success the body runs, on failure a catch clause runs.
	// Tagged "expr" so the engine knows it co-executes with whichever arm fires.
	if stmt.Expression != nil {
		exprNode := b.buildExpression(stmt.Expression)
		if exprNode != nil {
			exprNode.SetAttribute("try_part", "expr")
			node.AddChild(exprNode)
		}
	}

	// Success body. Previously the body and catch clauses were dropped entirely,
	// so any dangerous code inside try/catch was invisible to templates. We now
	// build them and tag each as an exclusive arm: a statement in the body and a
	// statement in a catch clause can never both execute, so a `sequence` must
	// not pair them (e.g. a CEI sequence that crosses the try/catch boundary).
	b.buildTryArm(node, stmt.Body, stmt.ReturnParameters, "body")

	// Catch clauses — each mutually exclusive with the body and the others.
	for i, clause := range stmt.CatchClauses {
		if clause == nil {
			continue
		}
		b.buildTryArm(node, clause.Body, clause.Parameters, fmt.Sprintf("catch:%d", i))
	}

	return node
}

func (b *ASTBuilder) buildTryArm(parent *types.ASTNode, body *ast.Block, parameters []*ast.VariableDeclaration, part string) {
	if body == nil {
		return
	}
	b.pushSymbolScope()
	defer b.popSymbolScope()
	arm := types.NewASTNode(types.KindStmtBlock)
	b.locator.apply(arm, body)
	arm.SetAttribute("try_part", part)
	for _, parameter := range parameters {
		if parameter != nil && parameter.Name != "" {
			info := b.typeInfoFromTypeName(getTypeName(parameter.TypeName), "local_var")
			b.declareSymbol(parameter.Name, "local_var", info, parameter.StorageLocation)
			delete(b.taintTable, parameter.Name)
		}
	}
	b.buildBlock(arm, body)
	parent.AddChild(arm)
}

// buildExpression dispatches to buildExpressionInner and stamps source
// location onto the produced node. Central chokepoint so every expression
// node is located.
func (b *ASTBuilder) buildExpression(expr ast.Node) *types.ASTNode {
	node := b.buildExpressionInner(expr)
	b.locator.apply(node, expr)
	return node
}

// buildExpressionInner builds AST node for an expression
func (b *ASTBuilder) buildExpressionInner(expr ast.Node) *types.ASTNode {
	if expr == nil {
		return nil
	}

	switch e := expr.(type) {
	case *ast.FunctionCall:
		return b.buildFunctionCall(e)

	case *ast.UnaryOperation:
		return b.buildUnaryOp(e)

	case *ast.MemberAccess:
		return b.buildMemberAccess(e)

	case *ast.IndexAccess:
		return b.buildIndexAccess(e)

	case *ast.Conditional:
		return b.buildConditional(e)

	case *ast.Identifier:
		return b.buildIdentifier(e)

	case *ast.NumberLiteral, *ast.StringLiteral, *ast.BooleanLiteral, *ast.HexLiteral:
		return b.buildLiteral(e)

	case *ast.NewExpression:
		// `new Contract(...)` deploys (and runs) code. The surrounding
		// FunctionCall normally routes here via buildFunctionCall, but a bare
		// `new C` expression reaches buildExpression directly.
		return b.buildNewExpression(e)

	case *ast.TupleExpression:
		// `(a, b)` — used as the LHS/RHS of tuple assignments and as grouping
		// parentheses. Preserve components so `(a, b) = (b, a)` keeps its
		// assignment targets and taint flows instead of collapsing to an
		// opaque node.
		return b.buildTupleExpression(e)

	// Handle assignment as part of expressions (like a = b)
	case *ast.BinaryOperation:
		if isAssignmentOperator(e.Operator) {
			return b.buildAssignmentFromBinary(e)
		}
		return b.buildBinaryOp(e)

	default:
		// Unknown expression - create generic node
		return types.NewASTNode("expression")
	}
}

// buildNewExpression builds a call.create node for `new Contract(...)`/`new T[]`.
// The deployed type name is recorded so `kind: call.create` templates can match
// and so the call graph can record a creation edge.
func (b *ASTBuilder) buildNewExpression(expr *ast.NewExpression) *types.ASTNode {
	node := types.NewASTNode(types.KindCallCreate)
	node.Name = getTypeName(expr.TypeName)
	return node
}

// buildTupleExpression builds an expression node holding each tuple component as
// a child, preserving identifier targets for tuple assignments.
func (b *ASTBuilder) buildTupleExpression(expr *ast.TupleExpression) *types.ASTNode {
	node := types.NewASTNode(types.KindExprTuple)
	node.SetAttribute("tuple_arity", strconv.Itoa(len(expr.Components)))
	for position, comp := range expr.Components {
		if comp == nil {
			continue // tuple hole, e.g. (, b) = f()
		}
		if compNode := b.buildExpression(comp); compNode != nil {
			compNode.SetAttribute("tuple_index", strconv.Itoa(position))
			node.AddChild(compNode)
		}
	}
	return node
}

// buildFunctionCall builds AST for function call
// callShape is buildFunctionCall's classification of a call expression,
// computed before the node is built.
type callShape struct {
	callType         string
	callName         string
	calledSignature  string
	userTypeCastName string // set for a user-defined-type cast, e.g. IERC20(token)
	receiverExpr     ast.Node
	receiverType     types.TypeInfo
	resultType       types.TypeInfo
	legacyOptions    []legacyCallOption
}

// classifyCallExpression determines a call's kind, name, receiver, and result
// type from the shape of its callee expression.
func (b *ASTBuilder) classifyCallExpression(call *ast.FunctionCall) callShape {
	shape := callShape{callType: types.KindCallExternal}
	switch expr := call.Expression.(type) {
	case *ast.Identifier:
		// Direct function call: foo()
		shape.callName = expr.Name
		b.classifyIdentifierCallee(call, &shape)

	case *ast.ElementaryTypeName:
		// Type conversion such as address(0), uint256(x), bytes32(y).
		// This is not an external call and must not satisfy `outgoing_call`.
		shape.callName = expr.Name
		shape.callType = types.KindCallInternal
		shape.resultType = b.typeInfoFromTypeName(expr.Name, "type_cast")

	case *ast.UserDefinedTypeName:
		// Interface/contract casts such as IERC20(token). They may be receivers
		// for later member calls, but the cast itself is not an external call.
		shape.callName = expr.NamePath
		shape.callType = types.KindCallInternal
		shape.resultType = b.typeInfoFromTypeName(expr.NamePath, "type_cast")
		shape.userTypeCastName = expr.NamePath

	case *ast.NewExpression:
		// `new Contract(args)` — deploys and runs code. Classified as call.create
		// so `kind: call.create` and the outgoing_call/any_call groups match it.
		b.classifyCreation(expr, &shape)

	case *ast.MemberAccess:
		// Member access call: token.transfer(), addr.call(), etc.
		b.classifyMemberCallee(call, expr, &shape)

	case *ast.FunctionCall:
		// Solidity 0.4.x encodes low-level call modifiers as nested calls,
		// for example `target.call.value(amount)(data)`. Normalize only the
		// outer legacy chain; the inner modifier call is traversed separately
		// by the call graph and is not itself a boundary.
		if receiver, options, ok := legacyLowLevelCallParts(expr); ok {
			shape.callName = "call"
			shape.receiverExpr = receiver
			shape.receiverType = b.expressionType(receiver)
			shape.legacyOptions = options
			shape.callType = types.KindCallLowlevelCall
			shape.calledSignature = b.extractCalledSignature(call.Arguments)
		}

	case *ast.FunctionCallOptions:
		switch callee := expr.Expression.(type) {
		case *ast.MemberAccess:
			b.classifyMemberCallee(call, callee, &shape)
		case *ast.NewExpression:
			b.classifyCreation(callee, &shape)
		}
	}
	return shape
}

func (b *ASTBuilder) classifyCreation(expr *ast.NewExpression, shape *callShape) {
	shape.callName = getTypeName(expr.TypeName)
	shape.callType = types.KindCallCreate
	shape.resultType = b.typeInfoFromTypeName(shape.callName, "new")
}

// classifyIdentifierCallee classifies a direct call `foo(...)`: the
// require/assert/revert checks, the builtin selfdestruct, and otherwise an
// internal call or a user-defined-type cast.
func (b *ASTBuilder) classifyIdentifierCallee(call *ast.FunctionCall, shape *callShape) {
	switch shape.callName {
	case "require":
		shape.callType = types.KindCheckRequire
	case "assert":
		shape.callType = types.KindCheckAssert
	case "revert":
		shape.callType = types.KindCheckRevert
	case "selfdestruct", "suicide":
		// Solidity-level builtin (NOT inline-asm). The `selfdestruct`
		// semantic group in matchKind unions this with asm.selfdestruct.
		shape.callType = types.KindCallBuiltinSelfdestruct
	default:
		shape.callType = types.KindCallInternal
		shape.resultType = b.expressionType(call)
		// A user-defined-type cast whose callee parses as a bare identifier,
		// e.g. IToken(owner). Only flagged when the name is a known
		// contract/interface/library so genuine internal calls are unaffected.
		if b.isKnownUserType(shape.callName) {
			shape.userTypeCastName = shape.callName
		}
	}
}

// classifyMemberCallee classifies `receiver.member(...)`, with or without call
// options.
func (b *ASTBuilder) classifyMemberCallee(call *ast.FunctionCall, member *ast.MemberAccess, shape *callShape) {
	shape.callName = member.MemberName
	shape.receiverExpr = member.Expression
	shape.receiverType = b.expressionType(member.Expression)
	shape.callType = b.classifyMemberAccessCall(shape.callName, len(call.Arguments), shape.receiverType)
	// `super.f()` jumps to the next implementation in the linearization; it
	// never leaves the contract, so it is not an external call even though it
	// is written as a member call.
	if ident, ok := member.Expression.(*ast.Identifier); ok && ident.Name == "super" && shape.callType == types.KindCallExternal {
		shape.callType = types.KindCallInternal
	}
	// Try to extract called signature for low-level calls
	if shape.callType == types.KindCallLowlevelCall {
		shape.calledSignature = b.extractCalledSignature(call.Arguments)
	}
}

func (b *ASTBuilder) buildFunctionCall(call *ast.FunctionCall) *types.ASTNode {
	shape := b.classifyCallExpression(call)
	callType, callName, calledSignature := shape.callType, shape.callName, shape.calledSignature
	userTypeCastName, receiverExpr, receiverType := shape.userTypeCastName, shape.receiverExpr, shape.receiverType
	resultType, legacyOptions := shape.resultType, shape.legacyOptions
	receiverLocation := b.expressionDataLocation(receiverExpr)
	if isBuiltinStorageArrayMutation(callName, len(call.Arguments), receiverType, receiverLocation) {
		callType = types.KindStmtStateMutation
	}

	node := types.NewASTNode(callType)
	node.Name = callName
	if callType == types.KindStmtStateMutation {
		node.SetAttribute("operator", callName)
		node.SetAttribute("is_state_var", b.isStateVariableReference(receiverExpr))
	}
	if resultType.IsKnown() {
		b.applyTypeAttributes(node, resultType)
	}
	if receiverType.IsKnown() {
		b.applyReceiverTypeAttributes(node, receiverType)
		node.SetAttribute("call_classification", "semantic")
	} else if receiverExpr != nil {
		node.SetAttribute("call_classification", "heuristic")
	}

	// Preserve the receiver for member calls (`target.delegatecall(data)`,
	// `to.transfer(amount)`, `token.transferFrom(...)`) as a tagged child. WQL
	// `args:` still indexes only Solidity arguments; matchArgs skips this
	// metadata child. Templates can match `attr: {call_receiver: true}` to
	// distinguish a tainted call receiver from tainted calldata.
	if receiverExpr != nil {
		if rn := b.buildExpression(receiverExpr); rn != nil {
			if rn.Name != "" {
				node.SetAttribute("receiver_name", rn.Name)
			}
			rn.SetAttribute("call_receiver", true)
			node.AddChild(rn)
		}
	}

	// Preserve the `{value: x, gas: y, salt: z}` modifier presence as boolean
	// attributes on the call node. Templates can use `attr: has_value: true`
	// to distinguish `addr.call{value: x}("")` (ETH-sending) from
	// `addr.call(data)` (plain external call). The value expression itself
	// is attached as the `value_expr` child so taint analysis can reach it.
	if fco, ok := call.Expression.(*ast.FunctionCallOptions); ok {
		for i, optName := range fco.Names {
			if i >= len(fco.Options) {
				break
			}
			switch optName {
			case "value":
				node.SetAttribute("has_value", true)
				if vn := b.buildExpression(fco.Options[i]); vn != nil {
					vn.SetAttribute("call_option", "value")
					node.AddChild(vn)
				}
			case "gas":
				node.SetAttribute("has_gas", true)
				if gn := b.buildExpression(fco.Options[i]); gn != nil {
					gn.SetAttribute("call_option", "gas")
					node.AddChild(gn)
				}
			case "salt":
				node.SetAttribute("has_salt", true)
				if sn := b.buildExpression(fco.Options[i]); sn != nil {
					sn.SetAttribute("call_option", "salt")
					node.AddChild(sn)
				}
			}
		}
	}
	for _, option := range legacyOptions {
		n := b.buildExpression(option.expression)
		if n == nil {
			continue
		}
		n.SetAttribute("call_option", option.name)
		node.AddChild(n)
		switch option.name {
		case "value":
			node.SetAttribute("has_value", true)
		case "gas":
			node.SetAttribute("has_gas", true)
		}
	}

	// Set called signature if extracted
	if calledSignature != "" {
		node.SetAttribute("called_signature", calledSignature)
	}

	// Add arguments as children
	for _, arg := range call.Arguments {
		argNode := b.buildExpression(arg)
		if argNode != nil {
			node.AddChild(argNode)
		}
	}

	b.bindUDVTWrapRef(node, callName, receiverExpr)
	b.bindTypeCastRef(node, userTypeCastName)
	return node
}

type legacyCallOption struct {
	name       string
	expression ast.Node
}

// legacyLowLevelCallParts unwraps Solidity 0.4.x chained low-level call
// syntax and returns the receiver plus options in source order.
func legacyLowLevelCallParts(node ast.Node) (ast.Node, []legacyCallOption, bool) {
	var options []legacyCallOption
	var unwrap func(ast.Node) (ast.Node, bool)
	unwrap = func(current ast.Node) (ast.Node, bool) {
		switch n := current.(type) {
		case *ast.MemberAccess:
			if n.MemberName == "call" {
				return n.Expression, n.Expression != nil
			}
		case *ast.FunctionCall:
			ma, ok := n.Expression.(*ast.MemberAccess)
			if !ok || (ma.MemberName != "value" && ma.MemberName != "gas") || len(n.Arguments) != 1 {
				return nil, false
			}
			options = append(options, legacyCallOption{name: ma.MemberName, expression: n.Arguments[0]})
			return unwrap(ma.Expression)
		}
		return nil, false
	}
	receiver, ok := unwrap(node)
	if !ok {
		return nil, nil, false
	}
	for i, j := 0, len(options)-1; i < j; i, j = i+1, j-1 {
		options[i], options[j] = options[j], options[i]
	}
	return receiver, options, true
}

// bindTypeCastRef binds a user-defined-type conversion (`IERC20(token)`,
// `PoolId(x)`) to the type's declaration: a contract/interface/library resolves
// to its contract id, a UDVT to its declaration id. RefKind is "type". Elementary
// casts (address/uint…) and unresolved/ambiguous names are left unbound.
func (b *ASTBuilder) bindTypeCastRef(node *types.ASTNode, typeName string) {
	if b.db == nil || node == nil || node.RefID != "" || typeName == "" {
		return
	}
	base := baseTypeName(types.CleanTypeName(typeName))
	if b.contract != nil {
		if resolved, exact := b.db.ResolveContractNameExact(base, b.contract.SourceFile); exact && resolved != nil {
			node.RefID = resolved.ID
			node.RefKind = "type"
			return
		}
	}
	if udvt := b.db.UniqueUDVTByName(base); udvt != nil {
		node.RefID = udvt.ID()
		node.RefKind = "type"
	}
}

// bindUDVTWrapRef binds a user-defined value type's built-in `T.wrap(x)` /
// `T.unwrap(x)` conversion to the UDVT declaration. The call graph never
// resolves these (they are language builtins, not library functions), so the
// reference is set here from the receiver type name. The receiver must be a
// bare type identifier — a variable of that name (a library `using` extension
// like `x.wrap()`) is left for the call graph to resolve as a "library" call.
func (b *ASTBuilder) bindUDVTWrapRef(node *types.ASTNode, callName string, receiverExpr ast.Node) {
	if b.db == nil || node == nil || node.RefID != "" {
		return
	}
	if callName != "wrap" && callName != "unwrap" {
		return
	}
	ident, ok := receiverExpr.(*ast.Identifier)
	if !ok {
		return
	}
	if _, isVar := b.symbolTable[ident.Name]; isVar {
		return
	}
	if udvt := b.db.UniqueUDVTByName(ident.Name); udvt != nil {
		node.RefID = udvt.ID()
		node.RefKind = "udvt"
	}
}

// classifyMemberAccessCall classifies a member access call using receiver type
// facts when available, then falls back to the historical method-name/arity
// heuristic. Type facts let us distinguish one-arg interface methods such as
// IOneArg(token).transfer(to) from address/payable ETH transfers.
//
// Classification rules:
//   - `.transfer(amt)`        (1 arg)  → call.builtin.transfer  (ETH)
//   - `.transfer(to, amt)`    (2 args) → call.external          (ERC20-shape)
//   - `.send(amt)`            (1 arg)  → call.builtin.send      (ETH)
//   - `.send(...)`            (other)  → call.external          (not a builtin)
//   - `.call(...)` / `.call{value:}(...)` → call.lowlevel.call
//   - `.delegatecall(...)`             → call.lowlevel.delegatecall
//   - `.staticcall(...)`               → call.lowlevel.staticcall
//   - everything else                  → call.external
func (b *ASTBuilder) classifyMemberAccessCall(methodName string, argCount int, receiverType types.TypeInfo) string {
	switch methodName {
	case "call":
		// Low-level .call() — could be ETH transfer or function call.
		// Always lowlevel; the FunctionCallOptions branch in buildCall tags
		// the `has_value:` attribute when a {value: ...} modifier is present.
		return types.KindCallLowlevelCall
	case "transfer":
		if receiverType.IsKnown() {
			if receiverType.IsPrimitiveAddress() && argCount == 1 {
				return types.KindCallBuiltinTransfer
			}
			if !receiverType.IsPrimitiveAddress() {
				return types.KindCallExternal
			}
		}
		// 1-arg .transfer(amount): ETH builtin (reverts on failure).
		// 2-arg .transfer(to, amount): ERC20-shape — treat as a regular
		// external call so templates can match it via `token_call` and
		// disambiguate cleanly from the ETH builtin.
		if argCount == 1 {
			return types.KindCallBuiltinTransfer
		}
		return types.KindCallExternal
	case "send":
		if receiverType.IsKnown() {
			if receiverType.IsPrimitiveAddress() && argCount == 1 {
				return types.KindCallBuiltinSend
			}
			if !receiverType.IsPrimitiveAddress() {
				return types.KindCallExternal
			}
		}
		// 1-arg .send(amount): ETH builtin (returns bool).
		// Any other arity is not the Solidity builtin — fall through to external.
		if argCount == 1 {
			return types.KindCallBuiltinSend
		}
		return types.KindCallExternal
	case "delegatecall":
		return types.KindCallLowlevelDelegate
	case "staticcall":
		return types.KindCallLowlevelStatic
	default:
		// Regular contract function call: token.approve(), pool.swap(), etc.
		return types.KindCallExternal
	}
}

// extractCalledSignature tries to extract the function signature from low-level call arguments
// Returns the signature string or empty if not determinable
func (b *ASTBuilder) extractCalledSignature(args []ast.Node) string {
	if len(args) == 0 {
		return ""
	}

	// Check first argument for signature patterns
	switch arg := args[0].(type) {
	case *ast.FunctionCall:
		// Check for abi.encodeWithSignature("funcName(args)", ...)
		if ma, ok := arg.Expression.(*ast.MemberAccess); ok {
			if ma.MemberName == "encodeWithSignature" && len(arg.Arguments) > 0 {
				if strLit, ok := arg.Arguments[0].(*ast.StringLiteral); ok {
					return strLit.Value
				}
			}
			// Check for abi.encodeWithSelector(selector, ...)
			if ma.MemberName == "encodeWithSelector" && len(arg.Arguments) > 0 {
				if hexLit, ok := arg.Arguments[0].(*ast.HexLiteral); ok {
					return hexLit.Value
				}
				if numLit, ok := arg.Arguments[0].(*ast.NumberLiteral); ok {
					return numLit.Number
				}
			}
		}
	case *ast.HexLiteral:
		// Direct hex data - first 4 bytes would be the selector
		if len(arg.Value) >= 10 { // "0x" + 8 hex chars
			return arg.Value[:10]
		}
	case *ast.StringLiteral:
		// Empty string means no function call (just ETH transfer)
		if arg.Value == "" {
			return ""
		}
	}

	return ""
}

// buildAssignmentFromBinary builds AST for assignment from binary operation
func (b *ASTBuilder) buildAssignmentFromBinary(op *ast.BinaryOperation) *types.ASTNode {
	node := types.NewASTNode(types.KindStmtAssign)
	node.SetAttribute("operator", op.Operator)
	node.SetAttribute("assignment_lhs_count", "1")

	// Check if this is a state variable assignment
	isStateVarAssignment := b.isStateVariableReference(op.Left)
	if !isStateVarAssignment {
		isStateVarAssignment = b.isLegacyStorageAliasReference(op.Left)
	}
	node.SetAttribute("is_state_var", isStateVarAssignment)

	var leftNode *types.ASTNode
	var rightNode *types.ASTNode

	// Left side (target)
	if op.Left != nil {
		leftNode = b.buildExpression(op.Left)
		if leftNode != nil {
			node.AddChild(leftNode)
		}
	}

	// Right side (value)
	if op.Right != nil {
		rightNode = b.buildExpression(op.Right)
		if rightNode != nil {
			node.AddChild(rightNode)
		}
	}

	// Data-flow propagation
	if leftNode != nil && rightNode != nil {
		rhsTaint := b.computeTaint(rightNode)

		// Extract base identifier targets for assignment
		var targetIdent *types.ASTNode
		if leftNode.Kind == types.KindExprIdentifier {
			targetIdent = leftNode
		} else {
			targetIdent = leftNode.FindDescendant(func(n *types.ASTNode) bool {
				return n.Kind == types.KindExprIdentifier
			})
		}

		if targetIdent != nil {
			if len(rhsTaint) > 0 {
				targetIdent.TaintSources = rhsTaint
				b.taintTable[targetIdent.Name] = rhsTaint
			}
			rhsType := b.typeFromNode(rightNode)
			if rhsType.IsKnown() {
				b.symbolTypes[targetIdent.Name] = rhsType
				b.applyTypeAttributes(targetIdent, rhsType)
				b.addSemanticSymbol(targetIdent.Name, targetIdent.RefKind, rhsType)
			}

			// Extract source identifier for edge
			var sourceIdent *types.ASTNode
			if rightNode.Kind == types.KindExprIdentifier {
				sourceIdent = rightNode
			} else {
				sourceIdent = rightNode.FindDescendant(func(n *types.ASTNode) bool {
					return n.Kind == types.KindExprIdentifier
				})
			}

			edgeFrom := ""
			if sourceIdent != nil {
				edgeFrom = sourceIdent.RefID
			}

			if edgeFrom != "" || targetIdent.RefID != "" {
				edge := &types.DataFlowEdge{
					FromID:   edgeFrom,
					ToID:     targetIdent.RefID,
					FromNode: rightNode,
					ToNode:   leftNode,
					Type:     "assignment",
				}
				if b.db != nil && b.db.DataFlow != nil {
					b.db.DataFlow.AddEdge(edge)
				}
			}
		}
	}

	return node
}

func (b *ASTBuilder) isLegacyStorageAliasReference(expr ast.Node) bool {
	if expr == nil || !b.legacySoliditySource() {
		return false
	}
	var root ast.Node = expr
	for {
		switch n := root.(type) {
		case *ast.MemberAccess:
			root = n.Expression
		case *ast.IndexAccess:
			root = n.Base
		default:
			if id, ok := root.(*ast.Identifier); ok {
				return b.symbolLocations[id.Name] == "storage" && b.symbolTable[id.Name] == "local_var"
			}
			return false
		}
	}
}

func (b *ASTBuilder) legacySoliditySource() bool {
	if b == nil || b.db == nil || b.function == nil {
		return false
	}
	sf := b.db.SourceFiles[b.function.SourceFile]
	return sf != nil && legacyPragmaInSource(sf.Content)
}

// isStateVariableReference checks if an expression references a state variable
// Returns true if the expression is or contains a state variable reference
func (b *ASTBuilder) isStateVariableReference(expr ast.Node) bool {
	if expr == nil {
		return false
	}

	switch e := expr.(type) {
	case *ast.Identifier:
		// Use the active symbol classification so parameters and locals that
		// shadow a state declaration win over the declaration-name cache.
		return b.symbolTable[e.Name] == "state_var" || (b.symbolTable[e.Name] == "local_var" && b.symbolLocations[e.Name] == "storage" && b.legacySoliditySource())

	case *ast.IndexAccess:
		// Array/mapping access: arr[index] or mapping[key]
		// Check if the base is a state variable
		return b.isStateVariableReference(e.Base)

	case *ast.MemberAccess:
		// Member access: obj.field
		// Check if this is a state variable access
		return b.isStateVariableReference(e.Expression)

	default:
		return false
	}
}

func (b *ASTBuilder) expressionDataLocation(expr ast.Node) string {
	if expr == nil {
		return ""
	}
	switch e := expr.(type) {
	case *ast.Identifier:
		return b.symbolLocations[e.Name]
	case *ast.IndexAccess:
		return b.expressionDataLocation(e.Base)
	case *ast.MemberAccess:
		return b.expressionDataLocation(e.Expression)
	default:
		return ""
	}
}

// buildBinaryOp builds AST for binary operation
func (b *ASTBuilder) buildBinaryOp(op *ast.BinaryOperation) *types.ASTNode {
	node := types.NewASTNode(types.KindExprBinaryOp)
	node.SetAttribute("operator", op.Operator)

	if op.Left != nil {
		leftNode := b.buildExpression(op.Left)
		if leftNode != nil {
			node.AddChild(leftNode)
		}
	}

	if op.Right != nil {
		rightNode := b.buildExpression(op.Right)
		if rightNode != nil {
			node.AddChild(rightNode)
		}
	}

	return node
}

// buildConditional preserves ternary expressions (`cond ? a : b`) so taint
// analysis can see both possible values. Without this, `payer = ok ? msg.sender
// : from` collapses to an opaque node and loses the `from` parameter taint.
func (b *ASTBuilder) buildConditional(cond *ast.Conditional) *types.ASTNode {
	node := types.NewASTNode(types.KindExprConditional)

	if cond.Condition != nil {
		conditionNode := b.buildExpression(cond.Condition)
		if conditionNode != nil {
			conditionNode.SetAttribute("conditional_part", "condition")
			conditionNode.SetAttribute("cond_role", "ternary")
			node.AddChild(conditionNode)
		}
	}

	if cond.TrueExpression != nil {
		trueNode := b.buildExpression(cond.TrueExpression)
		if trueNode != nil {
			trueNode.SetAttribute("conditional_part", "true")
			node.AddChild(trueNode)
		}
	}

	if cond.FalseExpression != nil {
		falseNode := b.buildExpression(cond.FalseExpression)
		if falseNode != nil {
			falseNode.SetAttribute("conditional_part", "false")
			node.AddChild(falseNode)
		}
	}

	return node
}

// buildUnaryOp builds AST for unary operation
func (b *ASTBuilder) buildUnaryOp(op *ast.UnaryOperation) *types.ASTNode {
	node := types.NewASTNode(types.KindExprUnaryOp)
	node.SetAttribute("operator", op.Operator)
	node.SetAttribute("is_prefix", op.IsPrefix)

	if op.SubExpression != nil {
		exprNode := b.buildExpression(op.SubExpression)
		if exprNode != nil {
			node.AddChild(exprNode)
		}
	}

	return node
}

// buildMemberAccess builds AST for member access (e.g., obj.field)
func (b *ASTBuilder) buildMemberAccess(ma *ast.MemberAccess) *types.ASTNode {
	node := types.NewASTNode(types.KindExprMemberAccess)
	node.Name = ma.MemberName

	// Extract parent name for proper matching of tx.origin, msg.sender, etc.
	parentName := b.extractParentName(ma.Expression)
	if parentName != "" {
		node.SetAttribute("parent", parentName)
	}

	if ma.Expression != nil {
		exprNode := b.buildExpression(ma.Expression)
		if exprNode != nil {
			node.AddChild(exprNode)
		}
	}
	b.applyTypeAttributes(node, b.expressionType(ma))
	b.bindMemberFieldRef(node, ma)

	return node
}

// bindMemberFieldRef resolves a non-call member read (`x.member`) to its exact
// declaration using the receiver's already-computed contract type. When the
// receiver's type resolves to a contract/interface/library, `member` is looked
// up across that type's C3 linearization: a state variable (which carries a
// position) or a function is bound as the reference target. Struct-field and
// enum-value members are intentionally skipped — the model records no per-member
// position, so there is no exact jump target to point at. Builtins
// (msg/block/tx/abi) carry no type_contract_id and never match.
func (b *ASTBuilder) bindMemberFieldRef(node *types.ASTNode, ma *ast.MemberAccess) {
	if b.db == nil || node.RefID != "" || ma.MemberName == "" {
		return
	}
	recvType := b.expressionType(ma.Expression)
	if recvType.ContractID == "" || recvType.Kind == types.TypeKindStruct {
		return
	}
	owner := b.db.GetContractByID(recvType.ContractID)
	if owner == nil {
		return
	}
	for _, c := range b.db.LinearizedContracts(owner) {
		if c == nil {
			continue
		}
		for _, sv := range c.StateVariables {
			if sv != nil && sv.Name == ma.MemberName {
				node.RefID = c.ID + "." + sv.Name
				node.RefKind = "state_var"
				return
			}
		}
		for _, fn := range c.Functions {
			if fn == nil || fn.Name != ma.MemberName {
				continue
			}
			sel := fn.Selector
			if sel == "" {
				sel = fn.Name
			}
			node.RefID = types.MakeFunctionID(c.SourceFile, c.Name, sel)
			node.RefKind = "function"
			return
		}
	}
}

// extractParentName extracts the name of the parent expression for member access
// Returns the identifier name for simple cases like tx.origin, msg.sender
func (b *ASTBuilder) extractParentName(expr ast.Node) string {
	if expr == nil {
		return ""
	}

	switch e := expr.(type) {
	case *ast.Identifier:
		return e.Name
	case *ast.MemberAccess:
		// For chained member access like a.b.c, get the immediate parent
		return e.MemberName
	default:
		return ""
	}
}

// buildIndexAccess builds AST for index access (e.g., arr[i])
func (b *ASTBuilder) buildIndexAccess(ia *ast.IndexAccess) *types.ASTNode {
	node := types.NewASTNode(types.KindExprIndexAccess)

	if ia.Base != nil {
		baseNode := b.buildExpression(ia.Base)
		if baseNode != nil {
			node.AddChild(baseNode)
		}
	}

	if ia.Index != nil {
		indexNode := b.buildExpression(ia.Index)
		if indexNode != nil {
			node.AddChild(indexNode)
		}
	}
	b.applyTypeAttributes(node, b.expressionType(ia))

	return node
}

// buildIdentifier builds AST for identifier
func (b *ASTBuilder) buildIdentifier(ident *ast.Identifier) *types.ASTNode {
	return b.buildNamedIdentifier(ident.Name)
}

// buildNamedIdentifier builds a source-language-neutral identifier node. Both
// Solidity and Yul identifiers resolve through the same symbol/type/taint
// tables so assembly sinks retain parameter and state-variable provenance.
func (b *ASTBuilder) buildNamedIdentifier(name string) *types.ASTNode {
	node := types.NewASTNode(types.KindExprIdentifier)
	node.Name = name

	// Set RefKind for taint analysis
	if refKind, exists := b.symbolTable[name]; exists {
		node.RefKind = refKind
	} else {
		// Could be a contract name, enum, or other reference
		node.RefKind = ""
	}

	// State references need contract context but not a function, so contextual
	// modifier ASTs retain exact local/inherited owner IDs. Parameters and locals
	// remain function-scoped identities.
	if node.RefKind == "state_var" && b.contract != nil {
		if exactRefID := b.symbolRefIDs[name]; exactRefID != "" {
			node.RefID = exactRefID
		} else {
			node.RefID = fmt.Sprintf("%s#%s.%s", b.contract.SourceFile, b.contract.Name, name)
		}
	} else if node.RefKind == "parameter" || node.RefKind == "local_var" {
		node.RefID = b.refIDForSymbol(name, node.RefKind)
	}

	// An explicit flow-state entry wins even when it is empty: legal Yul writes
	// can sanitize a Solidity parameter, while an absent entry still means the
	// parameter/state variable retains its declaration-time taint source.
	if storedTaint, ok := b.taintTable[node.Name]; ok {
		node.TaintSources = append([]string(nil), storedTaint...)
	} else if node.RefKind == "parameter" || node.RefKind == "state_var" {
		node.TaintSources = []string{node.RefKind}
	}
	b.applyTypeAttributes(node, b.symbolTypes[name])
	if location, ok := b.symbolLocations[name]; ok && location != "" {
		node.SetAttribute("data_location", location)
	}

	return node
}

// promoteLegacyStorageAlias marks an implicit `var` local as a storage alias
// when its initializer is rooted in a state mapping or struct access.
func (b *ASTBuilder) promoteLegacyStorageAlias(name string, value *types.ASTNode) {
	if b == nil || name == "" || value == nil || b.function == nil || b.db == nil {
		return
	}
	sf := b.db.SourceFiles[b.function.SourceFile]
	if sf == nil || !legacyPragmaInSource(sf.Content) {
		return
	}
	base := value
	for base != nil && (base.Kind == types.KindExprIndexAccess || base.Kind == types.KindExprMemberAccess) && len(base.Children) > 0 {
		base = base.Children[0]
	}
	if base == nil || base.Kind != types.KindExprIdentifier || base.RefKind != "state_var" {
		return
	}
	valueType := b.typeFromNode(value)
	if !legacyImplicitStorageReferenceType(valueType) {
		return
	}
	b.symbolLocations[name] = "storage"
	if valueType.IsKnown() {
		b.symbolTypes[name] = valueType
	}
}

func legacyImplicitStorageReferenceType(ti types.TypeInfo) bool {
	switch ti.Kind {
	case types.TypeKindStruct, types.TypeKindArray, types.TypeKindMapping:
		return true
	case types.TypeKindPrimitive:
		// Dynamic bytes and string are reference types even though the
		// lightweight type model groups them with primitive spellings.
		return ti.BaseName == "bytes" || ti.BaseName == "string"
	default:
		return false
	}
}

func (b *ASTBuilder) buildAssemblyIdentifier(name string) *types.ASTNode {
	if symbol, _, ok := b.lookupAssemblySymbol(name); ok {
		node := types.NewASTNode(types.KindExprIdentifier)
		node.Name = name
		node.RefKind = "local_var"
		node.RefID = symbol.refID
		node.TaintSources = append([]string(nil), symbol.taintSources...)
		b.applyTypeAttributes(node, symbol.typeInfo)
		node.SetAttribute("assembly", true)
		return node
	}

	node := b.buildNamedIdentifier(name)
	node.SetAttribute("assembly", true)
	return node
}

func (b *ASTBuilder) pushAssemblyScope() {
	b.assemblyScopes = append(b.assemblyScopes, make(map[string]assemblySymbol))
}

func (b *ASTBuilder) popAssemblyScope() {
	b.assemblyScopes = b.assemblyScopes[:len(b.assemblyScopes)-1]
}

func (b *ASTBuilder) declareAssemblySymbol(name string, symbol assemblySymbol) {
	if len(b.assemblyScopes) == 0 {
		b.pushAssemblyScope()
	}
	b.assemblyScopes[len(b.assemblyScopes)-1][name] = symbol
}

func (b *ASTBuilder) assemblyDeclarationRefID(name string, position int, declaration, definition ast.Node) string {
	if b == nil || b.contract == nil || b.function == nil || declaration == nil || definition == nil || name == "" {
		return ""
	}
	definitionRange := definition.GetRange()
	if definitionRange == nil || definitionRange[0] < 0 || definitionRange[1] <= definitionRange[0] {
		return ""
	}
	nameStart, nameEnd, ok := b.assemblyDeclarationNameSpan(name, declaration, definitionRange)
	if !ok {
		return ""
	}
	file := b.function.SourceFile
	contractName := b.function.ContractName
	if file == "" {
		file = b.contract.SourceFile
	}
	if contractName == "" {
		contractName = b.contract.Name
	}
	if b.function.Selector == "" {
		return ""
	}
	functionID := types.MakeFunctionID(file, contractName, b.function.Selector)
	if functionID == "" {
		return ""
	}
	return fmt.Sprintf("%s:yul:%d:%d:%d:%d:%d:%s", functionID, position, definitionRange[0], definitionRange[1], nameStart, nameEnd, name)
}

func (b *ASTBuilder) assemblyDeclarationNameSpan(name string, declaration ast.Node, definitionRange *ast.Range) (int, int, bool) {
	if rng := declaration.GetRange(); rng != nil && rng[0] >= 0 && rng[1] > rng[0] {
		return rng[0], rng[1], true
	}
	if b == nil || b.db == nil || b.function == nil || definitionRange == nil {
		return 0, 0, false
	}
	source := b.db.SourceFiles[b.function.SourceFile]
	if source == nil || definitionRange[0] < 0 || definitionRange[1] > len(source.Content) || definitionRange[0] >= definitionRange[1] {
		return 0, 0, false
	}
	declarationText := source.Content[definitionRange[0]:definitionRange[1]]
	searchText := maskYulNonCode(declarationText)
	if assignment := strings.Index(searchText, ":="); assignment >= 0 {
		declarationText = declarationText[:assignment]
		searchText = searchText[:assignment]
	}
	for searchFrom := 0; searchFrom < len(declarationText); {
		relative := strings.Index(searchText[searchFrom:], name)
		if relative < 0 {
			break
		}
		start := searchFrom + relative
		end := start + len(name)
		leftBoundary := start == 0 || !isYulIdentifierByte(declarationText[start-1])
		rightBoundary := end == len(declarationText) || !isYulIdentifierByte(declarationText[end])
		if leftBoundary && rightBoundary {
			return definitionRange[0] + start, definitionRange[0] + end, true
		}
		searchFrom = end
	}
	return 0, 0, false
}

func maskYulNonCode(source string) string {
	masked := []byte(source)
	for i := 0; i < len(masked); {
		switch {
		case i+1 < len(masked) && masked[i] == '/' && masked[i+1] == '/':
			for i < len(masked) && masked[i] != '\n' {
				masked[i] = ' '
				i++
			}
		case i+1 < len(masked) && masked[i] == '/' && masked[i+1] == '*':
			masked[i], masked[i+1] = ' ', ' '
			i += 2
			for i < len(masked) {
				if i+1 < len(masked) && masked[i] == '*' && masked[i+1] == '/' {
					masked[i], masked[i+1] = ' ', ' '
					i += 2
					break
				}
				if masked[i] != '\n' {
					masked[i] = ' '
				}
				i++
			}
		case masked[i] == '\'' || masked[i] == '"':
			quote := masked[i]
			masked[i] = ' '
			i++
			for i < len(masked) {
				current := masked[i]
				if current != '\n' {
					masked[i] = ' '
				}
				i++
				if current == '\\' && i < len(masked) {
					if masked[i] != '\n' {
						masked[i] = ' '
					}
					i++
					continue
				}
				if current == quote {
					break
				}
			}
		default:
			i++
		}
	}
	return string(masked)
}

func isYulIdentifierByte(value byte) bool {
	return value == '_' || value == '$' || value >= '0' && value <= '9' || value >= 'A' && value <= 'Z' || value >= 'a' && value <= 'z'
}

func (b *ASTBuilder) lookupAssemblySymbol(name string) (assemblySymbol, int, bool) {
	for i := len(b.assemblyScopes) - 1; i >= 0; i-- {
		if symbol, ok := b.assemblyScopes[i][name]; ok {
			return symbol, i, true
		}
	}
	return assemblySymbol{}, 0, false
}

func (b *ASTBuilder) assignAssemblySymbol(name string, taintSources []string, typeInfo types.TypeInfo) {
	symbol, scope, ok := b.lookupAssemblySymbol(name)
	if ok {
		symbol.taintSources = append([]string(nil), taintSources...)
		if typeInfo.IsKnown() {
			symbol.typeInfo = typeInfo
		}
		b.assemblyScopes[scope][name] = symbol
		return
	}

	// If no Yul declaration shadows the name, an assembly assignment may target
	// an in-scope Solidity parameter, named return, or local. Record even an
	// empty taint set so a clean overwrite is distinguishable from "never
	// assigned". Solidity storage variables are intentionally excluded: Yul
	// accesses those via `.slot`/`.offset`, not direct assignment.
	refKind, ok := b.symbolTable[name]
	if !ok || (refKind != "parameter" && refKind != "local_var") {
		return
	}
	b.taintTable[name] = append([]string(nil), taintSources...)
	if typeInfo.IsKnown() {
		b.symbolTypes[name] = typeInfo
		b.addSemanticSymbol(name, refKind, typeInfo)
	}
}

func assemblyChildSlice(parent *types.ASTNode, start int) []*types.ASTNode {
	if parent == nil || start < 0 || start >= len(parent.Children) {
		return nil
	}
	return append([]*types.ASTNode(nil), parent.Children[start:]...)
}

func (b *ASTBuilder) setAssemblyControlFlow(node *types.ASTNode, flow assemblyControlFlow) {
	if b.assemblyFlow == nil {
		b.assemblyFlow = make(map[*types.ASTNode]assemblyControlFlow)
	}
	b.assemblyFlow[node] = flow
}

func (b *ASTBuilder) setAssemblyLHSCount(node *types.ASTNode, count int) {
	if b.assemblyLHS == nil {
		b.assemblyLHS = make(map[*types.ASTNode]int)
	}
	b.assemblyLHS[node] = count
	if node != nil {
		node.SetAttribute("assignment_lhs_count", strconv.Itoa(count))
	}
}

// runAssemblyLoopFixpoint computes the least conservative loop-head state:
// headNext = join(loopInput, transfer(head)). The transfer walks the existing
// simplified AST only; it never rebuilds or appends nodes. Identifier facts
// observed on later iterations are unioned into those existing nodes.
func (b *ASTBuilder) runAssemblyLoopFixpoint(loopInput assemblyFlowState, flow assemblyControlFlow) assemblyFlowState {
	head := loopInput
	for pass := 0; pass < maxAssemblyLoopFixpointPasses; pass++ {
		b.restoreAssemblyFlowState(head)
		b.observeAssemblyTree(flow.condition)
		b.transferAssemblyScopedNodes(flow.body)
		b.transferAssemblyScopedNodes(flow.post)
		iteration := b.snapshotAssemblyFlowState()
		next := b.mergeAssemblyFlowStates(loopInput, iteration)
		if equalAssemblyFlowStates(head, next) {
			return next
		}
		head = next
	}
	// Taint joins are monotone and finite. Returning the last joined head at the
	// cap is conservative; it includes the zero-iteration input and every source
	// observed by the bounded transfers.
	return head
}

func (b *ASTBuilder) transferAssemblyScopedNodes(nodes []*types.ASTNode) {
	b.pushAssemblyScope()
	b.transferAssemblyNodes(nodes)
	b.popAssemblyScope()
}

func (b *ASTBuilder) transferAssemblyNodes(nodes []*types.ASTNode) {
	for _, node := range nodes {
		b.transferAssemblyNode(node)
	}
}

func (b *ASTBuilder) transferAssemblyNode(node *types.ASTNode) {
	if node == nil {
		return
	}
	if flow, ok := b.assemblyFlow[node]; ok {
		switch flow.kind {
		case "if":
			b.transferAssemblyIf(flow)
		case "switch":
			b.transferAssemblySwitch(flow)
		case "for":
			b.transferAssemblyFor(flow)
		}
		return
	}

	switch {
	case node.Kind == types.KindStmtBlock && node.GetAttributeBool("assembly"):
		b.transferAssemblyScopedNodes(node.Children)
	case node.Kind == types.KindDeclVariable && node.GetAttributeBool("assembly"):
		b.transferAssemblyDefinition(node)
	case node.Kind == types.KindStmtAssign && node.GetAttributeBool("assembly"):
		b.transferAssemblyAssignment(node)
	default:
		b.observeAssemblyTree(node)
	}
}

func (b *ASTBuilder) transferAssemblyDefinition(node *types.ASTNode) {
	lhsCount := b.assemblyLHS[node]
	if lhsCount > len(node.Children) {
		lhsCount = len(node.Children)
	}
	var taint []string
	var typeInfo types.TypeInfo
	if lhsCount < len(node.Children) {
		rhs := node.Children[lhsCount]
		taint = b.currentAssemblyNodeTaint(rhs)
		typeInfo = b.currentAssemblyNodeType(rhs)
		b.observeAssemblyTree(rhs)
	}
	for i := 0; i < lhsCount; i++ {
		lhs := node.Children[i]
		if lhs == nil || lhs.Name == "" {
			continue
		}
		b.declareAssemblySymbol(lhs.Name, assemblySymbol{
			taintSources: append([]string(nil), taint...),
			typeInfo:     typeInfo,
			refID:        lhs.RefID,
		})
		b.observeAssemblyIdentifier(lhs)
	}
}

func (b *ASTBuilder) transferAssemblyAssignment(node *types.ASTNode) {
	lhsCount := b.assemblyLHS[node]
	if lhsCount > len(node.Children) {
		lhsCount = len(node.Children)
	}
	var taint []string
	var typeInfo types.TypeInfo
	if lhsCount < len(node.Children) {
		rhs := node.Children[lhsCount]
		taint = b.currentAssemblyNodeTaint(rhs)
		typeInfo = b.currentAssemblyNodeType(rhs)
		b.observeAssemblyTree(rhs)
	}
	for i := 0; i < lhsCount; i++ {
		lhs := node.Children[i]
		if lhs == nil || lhs.Name == "" {
			continue
		}
		b.assignAssemblySymbolState(lhs.Name, taint, typeInfo)
		b.observeAssemblyIdentifier(lhs)
	}
}

func (b *ASTBuilder) transferAssemblyIf(flow assemblyControlFlow) {
	b.observeAssemblyTree(flow.condition)
	input := b.snapshotAssemblyFlowState()
	b.restoreAssemblyFlowState(input)
	b.transferAssemblyScopedNodes(flow.body)
	bodyState := b.snapshotAssemblyFlowState()
	b.restoreAssemblyFlowState(b.mergeAssemblyFlowStates(input, bodyState))
}

func (b *ASTBuilder) transferAssemblySwitch(flow assemblyControlFlow) {
	b.observeAssemblyTree(flow.condition)
	input := b.snapshotAssemblyFlowState()
	paths := make([]assemblyFlowState, 0, len(flow.cases)+1)
	for _, caseNodes := range flow.cases {
		b.restoreAssemblyFlowState(input)
		b.transferAssemblyScopedNodes(caseNodes)
		paths = append(paths, b.snapshotAssemblyFlowState())
	}
	if !flow.hasDefault {
		paths = append(paths, input)
	}
	if len(paths) == 0 {
		paths = append(paths, input)
	}
	b.restoreAssemblyFlowState(b.mergeAssemblyFlowStates(paths...))
}

func (b *ASTBuilder) transferAssemblyFor(flow assemblyControlFlow) {
	b.pushAssemblyScope()
	b.transferAssemblyNodes(flow.pre)
	b.observeAssemblyTree(flow.condition)
	loopInput := b.snapshotAssemblyFlowState()
	b.restoreAssemblyFlowState(b.runAssemblyLoopFixpoint(loopInput, flow))
	b.popAssemblyScope()
}

func (b *ASTBuilder) assignAssemblySymbolState(name string, taintSources []string, typeInfo types.TypeInfo) {
	symbol, scope, ok := b.lookupAssemblySymbol(name)
	if ok {
		symbol.taintSources = append([]string(nil), taintSources...)
		if typeInfo.IsKnown() {
			symbol.typeInfo = typeInfo
		}
		b.assemblyScopes[scope][name] = symbol
		return
	}
	refKind, ok := b.symbolTable[name]
	if !ok || (refKind != "parameter" && refKind != "local_var") {
		return
	}
	b.taintTable[name] = append([]string(nil), taintSources...)
	if typeInfo.IsKnown() {
		b.symbolTypes[name] = typeInfo
	}
}

func (b *ASTBuilder) observeAssemblyTree(node *types.ASTNode) {
	if node == nil {
		return
	}
	if node.Kind == types.KindExprIdentifier && node.GetAttributeBool("assembly") {
		b.observeAssemblyIdentifier(node)
	}
	for _, child := range node.Children {
		b.observeAssemblyTree(child)
	}
}

func (b *ASTBuilder) observeAssemblyIdentifier(node *types.ASTNode) {
	if node == nil {
		return
	}
	taint, typeInfo := b.currentAssemblyIdentifierFacts(node.Name)
	node.TaintSources = unionAssemblyTaintSources(node.TaintSources, taint)
	b.observeAssemblyIdentifierType(node, typeInfo)
}

func (b *ASTBuilder) currentAssemblyIdentifierFacts(name string) ([]string, types.TypeInfo) {
	if symbol, _, ok := b.lookupAssemblySymbol(name); ok {
		return append([]string(nil), symbol.taintSources...), symbol.typeInfo
	}
	var taint []string
	if stored, ok := b.taintTable[name]; ok {
		taint = append([]string(nil), stored...)
	} else {
		taint = append([]string(nil), b.defaultAssemblyTaint(name)...)
	}
	return taint, b.symbolTypes[name]
}

func (b *ASTBuilder) currentAssemblyNodeTaint(node *types.ASTNode) []string {
	if node == nil {
		return nil
	}
	if node.Kind == types.KindExprIdentifier && node.GetAttributeBool("assembly") {
		taint, _ := b.currentAssemblyIdentifierFacts(node.Name)
		return taint
	}
	paths := make([][]string, 0, len(node.Children)+1)
	paths = append(paths, node.TaintSources)
	for _, child := range node.Children {
		paths = append(paths, b.currentAssemblyNodeTaint(child))
	}
	return unionAssemblyTaintSources(paths...)
}

func (b *ASTBuilder) currentAssemblyNodeType(node *types.ASTNode) types.TypeInfo {
	if node == nil {
		return types.TypeInfo{}
	}
	if node.Kind == types.KindExprIdentifier && node.GetAttributeBool("assembly") {
		_, typeInfo := b.currentAssemblyIdentifierFacts(node.Name)
		return typeInfo
	}
	return b.typeFromNode(node)
}

func (b *ASTBuilder) observeAssemblyIdentifierType(node *types.ASTNode, current types.TypeInfo) {
	if b.assemblyTypes == nil {
		b.assemblyTypes = make(map[*types.ASTNode]assemblyObservedType)
	}
	observed := b.assemblyTypes[node]
	if !observed.initialized {
		observed.initialized = true
		observed.typeInfo = b.typeFromNode(node)
		observed.unknown = !observed.typeInfo.IsKnown()
	}
	if observed.unknown || !current.IsKnown() {
		observed.unknown = true
		observed.typeInfo = types.TypeInfo{}
		clearAssemblyTypeAttributes(node)
		b.assemblyTypes[node] = observed
		return
	}
	merged, agrees := mergeAssemblyTypeInfo(observed.typeInfo, current)
	if !agrees {
		observed.unknown = true
		observed.typeInfo = types.TypeInfo{}
		clearAssemblyTypeAttributes(node)
	} else {
		observed.typeInfo = merged
		clearAssemblyTypeAttributes(node)
		b.applyTypeAttributes(node, merged)
	}
	b.assemblyTypes[node] = observed
}

func clearAssemblyTypeAttributes(node *types.ASTNode) {
	if node == nil {
		return
	}
	for _, key := range []string{
		"type", "type_base", "type_kind", "type_confidence", "type_source",
		"type_contract_id", "type_is_address", "type_is_payable", "type_element",
		"type_key", "type_value",
	} {
		delete(node.Attributes, key)
	}
}

func (b *ASTBuilder) snapshotAssemblyFlowState() assemblyFlowState {
	return assemblyFlowState{
		taintTable:     cloneAssemblyTaintTable(b.taintTable),
		symbolTypes:    cloneAssemblyTypeTable(b.symbolTypes),
		assemblyScopes: cloneAssemblyScopes(b.assemblyScopes),
	}
}

func (b *ASTBuilder) restoreAssemblyFlowState(state assemblyFlowState) {
	b.taintTable = cloneAssemblyTaintTable(state.taintTable)
	b.symbolTypes = cloneAssemblyTypeTable(state.symbolTypes)
	b.assemblyScopes = cloneAssemblyScopes(state.assemblyScopes)
}

// mergeAssemblyFlowStates joins feasible control-flow paths. Taint is a may
// property, so sources are unioned. Types are a must-agree property, so a fact
// survives only when every path has the same value.
func (b *ASTBuilder) mergeAssemblyFlowStates(states ...assemblyFlowState) assemblyFlowState {
	if len(states) == 0 {
		return b.snapshotAssemblyFlowState()
	}

	taintTables := make([]map[string][]string, 0, len(states))
	typeTables := make([]map[string]types.TypeInfo, 0, len(states))
	for _, state := range states {
		taintTables = append(taintTables, state.taintTable)
		typeTables = append(typeTables, state.symbolTypes)
	}

	return assemblyFlowState{
		taintTable:     mergeAssemblyTaintTables(taintTables, b.defaultAssemblyTaint),
		symbolTypes:    mergeAssemblyTypeTables(typeTables),
		assemblyScopes: mergeAssemblyScopeStates(states),
	}
}

func (b *ASTBuilder) defaultAssemblyTaint(name string) []string {
	switch b.symbolTable[name] {
	case "parameter", "state_var":
		return []string{b.symbolTable[name]}
	default:
		return nil
	}
}

func cloneAssemblyTaintTable(in map[string][]string) map[string][]string {
	out := make(map[string][]string, len(in))
	for name, sources := range in {
		out[name] = append([]string(nil), sources...)
	}
	return out
}

func cloneAssemblyTypeTable(in map[string]types.TypeInfo) map[string]types.TypeInfo {
	out := make(map[string]types.TypeInfo, len(in))
	for name, typeInfo := range in {
		out[name] = typeInfo
	}
	return out
}

func cloneAssemblyScopes(in []map[string]assemblySymbol) []map[string]assemblySymbol {
	out := make([]map[string]assemblySymbol, len(in))
	for i, scope := range in {
		out[i] = make(map[string]assemblySymbol, len(scope))
		for name, symbol := range scope {
			symbol.taintSources = append([]string(nil), symbol.taintSources...)
			out[i][name] = symbol
		}
	}
	return out
}

func equalAssemblyFlowStates(left, right assemblyFlowState) bool {
	return equalAssemblyTaintTables(left.taintTable, right.taintTable) &&
		equalAssemblyTypeTables(left.symbolTypes, right.symbolTypes) &&
		equalAssemblyScopes(left.assemblyScopes, right.assemblyScopes)
}

func equalAssemblyTaintTables(left, right map[string][]string) bool {
	if len(left) != len(right) {
		return false
	}
	for name, sources := range left {
		candidate, ok := right[name]
		if !ok || !equalAssemblyTaintSources(sources, candidate) {
			return false
		}
	}
	return true
}

func equalAssemblyTypeTables(left, right map[string]types.TypeInfo) bool {
	if len(left) != len(right) {
		return false
	}
	for name, typeInfo := range left {
		if candidate, ok := right[name]; !ok || candidate != typeInfo {
			return false
		}
	}
	return true
}

func equalAssemblyScopes(left, right []map[string]assemblySymbol) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if len(left[i]) != len(right[i]) {
			return false
		}
		for name, symbol := range left[i] {
			candidate, ok := right[i][name]
			if !ok || !equalAssemblyTaintSources(symbol.taintSources, candidate.taintSources) || candidate.typeInfo != symbol.typeInfo {
				return false
			}
		}
	}
	return true
}

func mergeAssemblyTaintTables(tables []map[string][]string, defaultTaint func(string) []string) map[string][]string {
	merged := make(map[string][]string)
	for name := range unionAssemblyMapKeys(tables) {
		pathSources := make([][]string, 0, len(tables))
		for _, table := range tables {
			if sources, ok := table[name]; ok {
				pathSources = append(pathSources, sources)
			} else {
				pathSources = append(pathSources, defaultTaint(name))
			}
		}
		sources := unionAssemblyTaintSources(pathSources...)
		if !equalAssemblyTaintSources(sources, defaultTaint(name)) {
			merged[name] = sources
		}
	}
	return merged
}

func mergeAssemblyTypeTables(tables []map[string]types.TypeInfo) map[string]types.TypeInfo {
	merged := make(map[string]types.TypeInfo)
	for name := range unionAssemblyMapKeys(tables) {
		first, ok := tables[0][name]
		if !ok {
			continue
		}
		pathTypes := make([]types.TypeInfo, 0, len(tables))
		pathTypes = append(pathTypes, first)
		presentEverywhere := true
		for _, table := range tables[1:] {
			candidate, exists := table[name]
			if !exists {
				presentEverywhere = false
				break
			}
			pathTypes = append(pathTypes, candidate)
		}
		if !presentEverywhere {
			continue
		}
		if typeInfo, agrees := mergeAssemblyTypeInfo(pathTypes...); agrees {
			merged[name] = typeInfo
		}
	}
	return merged
}

func mergeAssemblyScopeStates(states []assemblyFlowState) []map[string]assemblySymbol {
	scopeCount := len(states[0].assemblyScopes)
	for _, state := range states[1:] {
		if len(state.assemblyScopes) < scopeCount {
			scopeCount = len(state.assemblyScopes)
		}
	}

	merged := make([]map[string]assemblySymbol, scopeCount)
	for scopeIndex := 0; scopeIndex < scopeCount; scopeIndex++ {
		scopes := make([]map[string]assemblySymbol, 0, len(states))
		for _, state := range states {
			scopes = append(scopes, state.assemblyScopes[scopeIndex])
		}
		merged[scopeIndex] = mergeAssemblySymbols(scopes)
	}
	return merged
}

func mergeAssemblySymbols(scopes []map[string]assemblySymbol) map[string]assemblySymbol {
	merged := make(map[string]assemblySymbol)
	for name := range unionAssemblyMapKeys(scopes) {
		first, ok := scopes[0][name]
		if !ok {
			continue
		}
		pathSources := make([][]string, 0, len(scopes))
		pathSources = append(pathSources, first.taintSources)
		pathTypes := make([]types.TypeInfo, 0, len(scopes))
		pathTypes = append(pathTypes, first.typeInfo)
		presentEverywhere := true
		for _, scope := range scopes[1:] {
			candidate, exists := scope[name]
			if !exists || candidate.refID != first.refID {
				presentEverywhere = false
				break
			}
			pathSources = append(pathSources, candidate.taintSources)
			pathTypes = append(pathTypes, candidate.typeInfo)
		}
		if !presentEverywhere {
			continue
		}
		first.taintSources = unionAssemblyTaintSources(pathSources...)
		if typeInfo, agrees := mergeAssemblyTypeInfo(pathTypes...); agrees {
			first.typeInfo = typeInfo
		} else {
			first.typeInfo = types.TypeInfo{}
		}
		merged[name] = first
	}
	return merged
}

func mergeAssemblyTypeInfo(pathTypes ...types.TypeInfo) (types.TypeInfo, bool) {
	if len(pathTypes) == 0 {
		return types.TypeInfo{}, false
	}
	merged := pathTypes[0]
	for _, candidate := range pathTypes[1:] {
		if !sameAssemblyTypeShape(merged, candidate) {
			return types.TypeInfo{}, false
		}
		if candidate.Source != merged.Source {
			merged.Source = "flow_merge"
		}
		merged.Confidence = weakerAssemblyTypeConfidence(merged.Confidence, candidate.Confidence)
	}
	return merged, true
}

func sameAssemblyTypeShape(left, right types.TypeInfo) bool {
	return left.Name == right.Name &&
		left.BaseName == right.BaseName &&
		left.Kind == right.Kind &&
		left.ContractID == right.ContractID &&
		left.IsAddress == right.IsAddress &&
		left.IsPayable == right.IsPayable &&
		left.ElementType == right.ElementType &&
		left.KeyType == right.KeyType &&
		left.ValueType == right.ValueType
}

func weakerAssemblyTypeConfidence(left, right string) string {
	if assemblyTypeConfidenceRank(right) < assemblyTypeConfidenceRank(left) {
		return right
	}
	return left
}

func assemblyTypeConfidenceRank(confidence string) int {
	switch confidence {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func unionAssemblyMapKeys[V any](maps []map[string]V) map[string]struct{} {
	keys := make(map[string]struct{})
	for _, values := range maps {
		for key := range values {
			keys[key] = struct{}{}
		}
	}
	return keys
}

func unionAssemblyTaintSources(paths ...[]string) []string {
	set := make(map[string]struct{})
	for _, sources := range paths {
		for _, source := range sources {
			set[source] = struct{}{}
		}
	}
	merged := make([]string, 0, len(set))
	for source := range set {
		merged = append(merged, source)
	}
	sort.Strings(merged)
	return merged
}

func equalAssemblyTaintSources(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

// buildLiteral builds AST for literal values
func (b *ASTBuilder) buildLiteral(lit ast.Node) *types.ASTNode {
	node := types.NewASTNode(types.KindExprLiteral)

	switch l := lit.(type) {
	case *ast.NumberLiteral:
		node.Value = l.Number
		if l.SubDenomination != "" {
			node.SetAttribute("subdenomination", l.SubDenomination)
		}
		// A `0x…` number literal is a hex literal semantically (a bitmask/address
		// constant), even though the grammar calls it NumberLiteral. Tag it `hex`
		// so value-vs-bitmask templates (e.g. incorrect-exp) can tell `10 ^ 18`
		// (decimal, likely `**` typo) from `x ^ 0xFF` (mask).
		if strings.HasPrefix(strings.TrimSpace(l.Number), "0x") || strings.HasPrefix(strings.TrimSpace(l.Number), "0X") {
			node.SetAttribute("subtype", "hex")
			node.SetAttribute("literal_class", "numeric_hex")
		} else {
			node.SetAttribute("subtype", "number")
			node.SetAttribute("literal_class", "numeric_decimal")
		}
	case *ast.StringLiteral:
		node.Value = l.Value
		node.SetAttribute("subtype", "string")
	case *ast.BooleanLiteral:
		if l.Value {
			node.Value = "true"
		} else {
			node.Value = "false"
		}
		node.SetAttribute("subtype", "bool")
	case *ast.HexLiteral:
		node.Value = l.Value
		node.SetAttribute("subtype", "hex")
		node.SetAttribute("literal_class", "hex_string")
	}

	return node
}

// computeTaint aggregates all taints recursively from an AST node and its children
func (b *ASTBuilder) computeTaint(node *types.ASTNode) []string {
	if node == nil {
		return nil
	}

	taintSet := make(map[string]bool)

	// Add node's own taints
	for _, t := range node.TaintSources {
		taintSet[t] = true
	}

	// Traverse children and aggregate
	node.WalkDescendants(func(child *types.ASTNode) bool {
		for _, t := range child.TaintSources {
			taintSet[t] = true
		}
		return true // continue walking
	})

	var result []string
	for t := range taintSet {
		result = append(result, t)
	}
	// Sort for deterministic output: taint sets feed serialized findings and the
	// cached database, both of which must be reproducible across runs.
	sort.Strings(result)
	return result
}
