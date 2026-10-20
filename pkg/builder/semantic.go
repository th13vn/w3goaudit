package builder

import (
	"fmt"
	"strings"

	"github.com/th13vn/solast-go/pkg/ast"
	"github.com/th13vn/w3goaudit/pkg/types"
)

func (b *ASTBuilder) typeInfoFromTypeName(typeName, source string) types.TypeInfo {
	return resolveTypeInfo(typeName, source, b.db, b.contract)
}

func (cgb *CallGraphBuilder) typeInfoFromTypeName(typeName, source string) types.TypeInfo {
	if cgb == nil {
		return types.TypeInfo{}
	}
	return resolveTypeInfo(typeName, source, cgb.db, cgb.currentContract)
}

func isBuiltinStorageArrayMutation(name string, argCount int, receiverType types.TypeInfo, dataLocation string) bool {
	if receiverType.Kind != types.TypeKindArray || !strings.HasSuffix(strings.TrimSpace(receiverType.Name), "[]") || dataLocation != "storage" {
		return false
	}
	switch name {
	case "push":
		return argCount == 0 || argCount == 1
	case "pop":
		return argCount == 0
	default:
		return false
	}
}

type stateVariableBinding struct {
	variable *types.StateVariable
	owner    *types.Contract
}

func exactStateVariablesForAST(db *types.Database, contract *types.Contract) []stateVariableBinding {
	if contract == nil {
		return nil
	}
	if db == nil {
		result := make([]stateVariableBinding, 0, len(contract.StateVariables))
		for _, variable := range contract.StateVariables {
			result = append(result, stateVariableBinding{variable: variable, owner: contract})
		}
		return result
	}
	visited := make(map[string]bool)
	var result []stateVariableBinding
	var visit func(*types.Contract)
	visit = func(current *types.Contract) {
		if current == nil || visited[current.ID] {
			return
		}
		visited[current.ID] = true
		for _, baseName := range current.BaseContracts {
			base, exact := db.ResolveContractNameExact(baseName, current.SourceFile)
			if exact {
				visit(base)
			}
		}
		for _, variable := range current.StateVariables {
			result = append(result, stateVariableBinding{variable: variable, owner: current})
		}
	}
	visit(contract)
	return result
}

func linearizedStateVariablesForCallGraph(db *types.Database, contract *types.Contract) []stateVariableBinding {
	if db == nil || contract == nil {
		return nil
	}
	mro := db.LinearizedContracts(contract)
	var result []stateVariableBinding
	for i := len(mro) - 1; i >= 0; i-- {
		if mro[i] != nil {
			for _, variable := range mro[i].StateVariables {
				result = append(result, stateVariableBinding{variable: variable, owner: mro[i]})
			}
		}
	}
	return result
}

func resolveTypeInfo(typeName, source string, db *types.Database, contract *types.Contract) types.TypeInfo {
	clean := types.CleanTypeName(typeName)
	if clean == "" || clean == "unknown" {
		return types.TypeInfo{}
	}

	isPayable := strings.Contains(clean, "payable")
	baseName := baseTypeName(clean)
	ti := types.TypeInfo{
		Name:       clean,
		BaseName:   baseName,
		Kind:       types.TypeKindUnknown,
		IsPayable:  isPayable,
		Confidence: "low",
		Source:     source,
	}

	if keyType, valueType, ok := parseMappingType(clean); ok {
		ti.Kind = types.TypeKindMapping
		ti.KeyType = keyType
		ti.ValueType = valueType
		if contract != nil {
			ti.TypeScopeID = contract.ID
		}
		if contract != nil {
			ti.TypeScopeID = contract.ID
		}
		ti.Confidence = "medium"
		return ti
	}

	if element := parseArrayElementType(clean); element != "" {
		ti.Kind = types.TypeKindArray
		ti.ElementType = element
		if contract != nil {
			ti.TypeScopeID = contract.ID
		}
		if contract != nil {
			ti.TypeScopeID = contract.ID
		}
		ti.Confidence = "medium"
		return ti
	}

	if isPrimitiveTypeName(baseName) {
		ti.Kind = types.TypeKindPrimitive
		ti.IsAddress = baseName == "address"
		ti.Confidence = "high"
		return ti
	}

	if db != nil {
		if dot := strings.LastIndex(baseName, "."); dot > 0 && contract != nil {
			if owner, exact := db.ResolveContractNameExact(baseName[:dot], contract.SourceFile); exact && owner != nil {
				for _, st := range owner.Structs {
					if st != nil && st.Name == baseName[dot+1:] {
						ti.Kind = types.TypeKindStruct
						ti.StructID = owner.ID + "." + st.Name
						ti.Confidence = "high"
						return ti
					}
				}
			}
		}
		var resolved *types.Contract
		if contract != nil {
			resolved, _ = db.ResolveContractNameExact(baseName, contract.SourceFile)
		}
		if resolved == nil && contract == nil {
			resolved = db.GetContractByName(baseName)
		}
		if resolved != nil {
			ti.Kind = string(resolved.Kind)
			ti.ContractID = resolved.ID
			ti.Confidence = "high"
			return ti
		}
		if contract != nil {
			for _, st := range contract.Structs {
				if st.Name == baseName {
					ti.Kind = types.TypeKindStruct
					ti.StructID = contract.ID + "." + st.Name
					ti.Confidence = "high"
					return ti
				}
			}
		}
	}

	return ti
}

func structDeclarationByID(db *types.Database, structID string) (*types.Contract, *types.Struct) {
	if db == nil || structID == "" {
		return nil, nil
	}
	dot := strings.LastIndex(structID, ".")
	if dot <= 0 || dot == len(structID)-1 {
		return nil, nil
	}
	owner := db.GetContractByID(structID[:dot])
	if owner == nil {
		return nil, nil
	}
	name := structID[dot+1:]
	var found *types.Struct
	for _, candidate := range owner.Structs {
		if candidate == nil || candidate.Name != name {
			continue
		}
		if found != nil {
			return nil, nil
		}
		found = candidate
	}
	return owner, found
}

func resolveStructMemberType(db *types.Database, receiver types.TypeInfo, memberName string) types.TypeInfo {
	owner, declaration := structDeclarationByID(db, receiver.StructID)
	if owner == nil || declaration == nil || memberName == "" {
		return types.TypeInfo{}
	}
	var member *types.Member
	for _, candidate := range declaration.Members {
		if candidate == nil || candidate.Name != memberName {
			continue
		}
		if member != nil {
			return types.TypeInfo{}
		}
		member = candidate
	}
	if member == nil {
		return types.TypeInfo{}
	}
	return resolveTypeInfo(member.TypeName, "struct_member", db, owner)
}

func resolveDirectFunctionResultType(db *types.Database, contract *types.Contract, name string, argCount int, args []types.TypeInfo) types.TypeInfo {
	if db == nil || contract == nil || name == "" {
		return types.TypeInfo{}
	}
	var candidates []*types.Function
	seen := make(map[string]bool)
	for _, scope := range db.LinearizedContracts(contract) {
		if scope == nil {
			continue
		}
		for _, fn := range scope.Functions {
			if fn == nil || fn.Name != name || fn.Visibility == types.VisibilityExternal || len(fn.Parameters) != argCount || seen[functionOverloadKey(fn)] {
				continue
			}
			seen[functionOverloadKey(fn)] = true
			candidates = append(candidates, fn)
		}
	}
	if len(candidates) > 1 && len(args) == argCount {
		filtered := candidates[:0]
		for _, candidate := range candidates {
			match := true
			for i, info := range args {
				if !info.IsKnown() || !typeInfoMatchesParameter(info, candidate.Parameters[i].TypeName) {
					match = false
					break
				}
			}
			if match {
				filtered = append(filtered, candidate)
			}
		}
		candidates = filtered
	}
	if len(candidates) != 1 || len(candidates[0].Returns) != 1 || candidates[0].Returns[0].StorageLocation != "storage" {
		return types.TypeInfo{}
	}
	return resolveTypeInfo(candidates[0].Returns[0].TypeName, "call_return", db, contract)
}

func (b *ASTBuilder) expressionType(expr ast.Node) types.TypeInfo {
	if expr == nil {
		return types.TypeInfo{}
	}

	switch e := expr.(type) {
	case *ast.Identifier:
		if ti, ok := b.symbolTypes[e.Name]; ok {
			return ti
		}
		if e.Name == "this" && b.contract != nil {
			return b.typeInfoFromTypeName(b.contract.Name, "this")
		}
		if e.Name == "super" && b.contract != nil {
			return b.typeInfoFromTypeName(b.contract.Name, "super")
		}
		if isPrimitiveTypeName(e.Name) || b.isKnownUserType(e.Name) {
			return b.typeInfoFromTypeName(e.Name, "type_identifier")
		}

	case *ast.ElementaryTypeName:
		return b.typeInfoFromTypeName(e.Name, "type_identifier")

	case *ast.UserDefinedTypeName:
		return b.typeInfoFromTypeName(e.NamePath, "type_identifier")

	case *ast.FunctionCall:
		if identifier, ok := e.Expression.(*ast.Identifier); ok {
			args := make([]types.TypeInfo, len(e.Arguments))
			for i, arg := range e.Arguments {
				args[i] = b.expressionType(arg)
			}
			if result := resolveDirectFunctionResultType(b.db, b.contract, identifier.Name, len(e.Arguments), args); result.IsKnown() {
				return result
			}
		}
		switch callee := e.Expression.(type) {
		case *ast.ElementaryTypeName:
			return b.typeInfoFromTypeName(callee.Name, "type_cast")
		case *ast.UserDefinedTypeName:
			return b.typeInfoFromTypeName(callee.NamePath, "type_cast")
		case *ast.Identifier:
			if callee.Name == "payable" {
				return b.typeInfoFromTypeName("address payable", "payable_cast")
			}
			if isPrimitiveTypeName(callee.Name) || b.isKnownUserType(callee.Name) {
				return b.typeInfoFromTypeName(callee.Name, "type_cast")
			}
		}

	case *ast.MemberAccess:
		if result := resolveStructMemberType(b.db, b.expressionType(e.Expression), e.MemberName); result.IsKnown() {
			return result
		}
		parentName := b.extractParentName(e.Expression)
		switch {
		case parentName == "msg" && e.MemberName == "sender":
			return b.typeInfoFromTypeName("address", "builtin")
		case parentName == "tx" && e.MemberName == "origin":
			return b.typeInfoFromTypeName("address", "builtin")
		case parentName == "msg" && e.MemberName == "value":
			return b.typeInfoFromTypeName("uint256", "builtin")
		}

	case *ast.IndexAccess:
		base := b.expressionType(e.Base)
		if base.ValueType != "" {
			ti := b.typeInfoFromTypeName(base.ValueType, "mapping_value")
			if base.TypeScopeID != "" {
				ti.TypeScopeID = base.TypeScopeID
			}
			return ti
		}
		if base.ElementType != "" {
			ti := b.typeInfoFromTypeName(base.ElementType, "array_element")
			if base.TypeScopeID != "" {
				ti.TypeScopeID = base.TypeScopeID
			}
			return ti
		}
	}

	return types.TypeInfo{}
}

func (cgb *CallGraphBuilder) expressionType(expr ast.Node) types.TypeInfo {
	if expr == nil {
		return types.TypeInfo{}
	}

	switch e := expr.(type) {
	case *ast.Identifier:
		if ti, ok := cgb.symbolTypes[e.Name]; ok {
			return ti
		}
		if (e.Name == "this" || e.Name == "super") && cgb.currentContract != nil {
			return cgb.typeInfoFromTypeName(cgb.currentContract.Name, e.Name)
		}
		if isPrimitiveTypeName(e.Name) || cgb.isKnownUserType(e.Name) {
			return cgb.typeInfoFromTypeName(e.Name, "type_identifier")
		}

	case *ast.ElementaryTypeName:
		return cgb.typeInfoFromTypeName(e.Name, "type_identifier")

	case *ast.UserDefinedTypeName:
		return cgb.typeInfoFromTypeName(e.NamePath, "type_identifier")

	case *ast.FunctionCall:
		if identifier, ok := e.Expression.(*ast.Identifier); ok {
			args := make([]types.TypeInfo, len(e.Arguments))
			for i, arg := range e.Arguments {
				args[i] = cgb.expressionType(arg)
			}
			if result := resolveDirectFunctionResultType(cgb.db, cgb.currentContract, identifier.Name, len(e.Arguments), args); result.IsKnown() {
				return result
			}
		}
		switch callee := e.Expression.(type) {
		case *ast.ElementaryTypeName:
			return cgb.typeInfoFromTypeName(callee.Name, "type_cast")
		case *ast.UserDefinedTypeName:
			return cgb.typeInfoFromTypeName(callee.NamePath, "type_cast")
		case *ast.Identifier:
			if callee.Name == "payable" {
				return cgb.typeInfoFromTypeName("address payable", "payable_cast")
			}
			if isPrimitiveTypeName(callee.Name) || cgb.isKnownUserType(callee.Name) {
				return cgb.typeInfoFromTypeName(callee.Name, "type_cast")
			}
		}

	case *ast.MemberAccess:
		if result := resolveStructMemberType(cgb.db, cgb.expressionType(e.Expression), e.MemberName); result.IsKnown() {
			return result
		}
		parentName := extractParentNameFromExpr(e.Expression)
		switch {
		case parentName == "msg" && e.MemberName == "sender":
			return cgb.typeInfoFromTypeName("address", "builtin")
		case parentName == "tx" && e.MemberName == "origin":
			return cgb.typeInfoFromTypeName("address", "builtin")
		case parentName == "msg" && e.MemberName == "value":
			return cgb.typeInfoFromTypeName("uint256", "builtin")
		}

	case *ast.IndexAccess:
		base := cgb.expressionType(e.Base)
		if base.ValueType != "" {
			ti := cgb.typeInfoFromTypeName(base.ValueType, "mapping_value")
			if base.TypeScopeID != "" {
				ti.TypeScopeID = base.TypeScopeID
			}
			return ti
		}
		if base.ElementType != "" {
			ti := cgb.typeInfoFromTypeName(base.ElementType, "array_element")
			if base.TypeScopeID != "" {
				ti.TypeScopeID = base.TypeScopeID
			}
			return ti
		}
	}

	return types.TypeInfo{}
}

func (b *ASTBuilder) typeFromNode(node *types.ASTNode) types.TypeInfo {
	if node == nil {
		return types.TypeInfo{}
	}
	name := node.GetAttributeString("type")
	kind := node.GetAttributeString("type_kind")
	if name == "" || kind == "" {
		return types.TypeInfo{}
	}
	return types.TypeInfo{
		Name:        name,
		BaseName:    node.GetAttributeString("type_base"),
		Kind:        kind,
		ContractID:  node.GetAttributeString("type_contract_id"),
		StructID:    node.GetAttributeString("type_struct_id"),
		TypeScopeID: node.GetAttributeString("type_scope_id"),
		IsAddress:   node.GetAttributeBool("type_is_address"),
		IsPayable:   node.GetAttributeBool("type_is_payable"),
		Confidence:  node.GetAttributeString("type_confidence"),
		Source:      node.GetAttributeString("type_source"),
		ElementType: node.GetAttributeString("type_element"),
		KeyType:     node.GetAttributeString("type_key"),
		ValueType:   node.GetAttributeString("type_value"),
	}
}

func (b *ASTBuilder) applyTypeAttributes(node *types.ASTNode, ti types.TypeInfo) {
	if node == nil || !ti.IsKnown() {
		return
	}
	node.SetAttribute("type", ti.Name)
	node.SetAttribute("type_base", ti.BaseName)
	node.SetAttribute("type_kind", ti.Kind)
	node.SetAttribute("type_confidence", ti.Confidence)
	node.SetAttribute("type_source", ti.Source)
	if ti.ContractID != "" {
		node.SetAttribute("type_contract_id", ti.ContractID)
	}
	if ti.StructID != "" {
		node.SetAttribute("type_struct_id", ti.StructID)
	}
	if ti.TypeScopeID != "" {
		node.SetAttribute("type_scope_id", ti.TypeScopeID)
	}
	if ti.IsAddress {
		node.SetAttribute("type_is_address", true)
	}
	if ti.IsPayable {
		node.SetAttribute("type_is_payable", true)
	}
	if ti.ElementType != "" {
		node.SetAttribute("type_element", ti.ElementType)
	}
	if ti.KeyType != "" {
		node.SetAttribute("type_key", ti.KeyType)
	}
	if ti.ValueType != "" {
		node.SetAttribute("type_value", ti.ValueType)
	}
}

func (b *ASTBuilder) applyReceiverTypeAttributes(node *types.ASTNode, ti types.TypeInfo) {
	if node == nil || !ti.IsKnown() {
		return
	}
	node.SetAttribute("receiver_type", ti.Name)
	node.SetAttribute("receiver_type_base", ti.BaseName)
	node.SetAttribute("receiver_type_kind", ti.Kind)
	node.SetAttribute("receiver_type_confidence", ti.Confidence)
	if ti.ContractID != "" {
		node.SetAttribute("receiver_type_contract_id", ti.ContractID)
	}
	if ti.IsAddress {
		node.SetAttribute("receiver_type_is_address", true)
	}
	if ti.IsPayable {
		node.SetAttribute("receiver_type_is_payable", true)
	}
}

func (b *ASTBuilder) addSemanticSymbol(name, kind string, ti types.TypeInfo) {
	if b == nil || b.db == nil || b.db.Semantics == nil || name == "" || !ti.IsKnown() {
		return
	}
	refID := b.refIDForSymbol(name, kind)
	if refID == "" {
		return
	}
	var contractID string
	if b.contract != nil {
		contractID = b.contract.ID
	}
	b.db.Semantics.AddSymbol(&types.SemanticSymbol{
		RefID:        refID,
		Name:         name,
		Kind:         kind,
		ContractID:   contractID,
		FunctionID:   b.semanticFunctionID(),
		StorageClass: kind,
		Type:         ti,
	})
}

func (b *ASTBuilder) addSemanticStateSymbol(name string, owner *types.Contract, ti types.TypeInfo) {
	if b == nil || b.db == nil || b.db.Semantics == nil || owner == nil || name == "" || !ti.IsKnown() {
		return
	}
	b.db.Semantics.AddSymbol(&types.SemanticSymbol{
		RefID:        owner.ID + "." + name,
		Name:         name,
		Kind:         "state_var",
		ContractID:   owner.ID,
		FunctionID:   b.semanticFunctionID(),
		StorageClass: "state_var",
		Type:         ti,
	})
}

func (b *ASTBuilder) refIDForSymbol(name, kind string) string {
	if b == nil || b.contract == nil || name == "" {
		return ""
	}
	if exact := b.symbolRefIDs[name]; exact != "" {
		return exact
	}
	switch kind {
	case "state_var":
		return fmt.Sprintf("%s#%s.%s", b.contract.SourceFile, b.contract.Name, name)
	case "parameter":
		return b.parameterRefID(name)
	case "local_var":
		return ""
	default:
		return ""
	}
}

func (b *ASTBuilder) semanticFunctionID() string {
	if b == nil || b.contract == nil || b.function == nil {
		return ""
	}
	selector := b.function.Selector
	if selector == "" && b.function.IsConstructor {
		selector = "constructor"
	}
	if selector == "" {
		return ""
	}
	file := b.function.SourceFile
	if file == "" {
		file = b.contract.SourceFile
	}
	contractName := b.function.ContractName
	if contractName == "" {
		contractName = b.contract.Name
	}
	if file == "" || contractName == "" {
		return ""
	}
	return types.MakeFunctionID(file, contractName, selector)
}

func (b *ASTBuilder) parameterRefID(name string) string {
	scopeID := b.semanticScopeID()
	if scopeID == "" || name == "" {
		return ""
	}
	return scopeID + "." + name
}

func (b *ASTBuilder) solidityLocalDeclarationRefID(name string, declaration ast.Node) string {
	scopeID := b.semanticScopeID()
	if scopeID == "" || name == "" || declaration == nil {
		return ""
	}
	rng := declaration.GetRange()
	if rng == nil || rng[0] < 0 || rng[1] <= rng[0] {
		return ""
	}
	return fmt.Sprintf("%s:local:%d:%d:%s", scopeID, rng[0], rng[1], name)
}

func (b *ASTBuilder) semanticScopeID() string {
	if b == nil {
		return ""
	}
	if b.scopeID != "" {
		return b.scopeID
	}
	return b.semanticFunctionID()
}

func (b *ASTBuilder) isKnownUserType(name string) bool {
	if b == nil || b.db == nil || name == "" {
		return false
	}
	return b.db.GetContractByName(baseTypeName(name)) != nil
}

func (cgb *CallGraphBuilder) isKnownUserType(name string) bool {
	if cgb == nil || cgb.db == nil || name == "" {
		return false
	}
	base := baseTypeName(name)
	if cgb.currentFile == nil {
		return cgb.db.GetContractByName(base) != nil
	}
	_, exact := cgb.db.ResolveContractNameExact(base, cgb.currentFile.Path)
	return exact
}

func extractParentNameFromExpr(expr ast.Node) string {
	switch e := expr.(type) {
	case *ast.Identifier:
		return e.Name
	case *ast.MemberAccess:
		return e.MemberName
	default:
		return ""
	}
}

// isAssignmentOperator reports whether a binary operator writes to its LHS.
// Covers plain `=` plus every Solidity compound-assignment operator. Omitting
// the bitwise/shift compounds (`%= &= |= ^= <<= >>=`) previously caused
// state-write detection and taint propagation to silently skip them.
func isAssignmentOperator(op string) bool {
	switch op {
	case "=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=":
		return true
	default:
		return false
	}
}

func baseTypeName(typeName string) string {
	clean := types.CleanTypeName(typeName)
	clean = strings.ReplaceAll(clean, " payable", "")
	if idx := strings.Index(clean, "["); idx > 0 {
		clean = clean[:idx]
	}
	return strings.TrimSpace(clean)
}

func parseArrayElementType(typeName string) string {
	clean := types.CleanTypeName(typeName)
	if idx := strings.Index(clean, "["); idx > 0 && strings.HasSuffix(clean, "]") {
		return strings.TrimSpace(clean[:idx])
	}
	return ""
}

func parseMappingType(typeName string) (keyType, valueType string, ok bool) {
	clean := types.CleanTypeName(typeName)
	if !strings.HasPrefix(clean, "mapping(") || !strings.HasSuffix(clean, ")") {
		return "", "", false
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(clean, "mapping("), ")")
	parts := strings.SplitN(inner, "=>", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), true
}

func isPrimitiveTypeName(typeName string) bool {
	base := baseTypeName(typeName)
	if base == "address" || base == "bool" || base == "string" || base == "bytes" {
		return true
	}
	if base == "byte" {
		return true
	}
	if strings.HasPrefix(base, "uint") || strings.HasPrefix(base, "int") {
		return true
	}
	if strings.HasPrefix(base, "bytes") {
		return true
	}
	return false
}
