package types

import (
	"strconv"
	"strings"
)

func (a *mutexAnalysis) runFunction(f *Function, s mutexState, depth int) []mutexState {
	if depth >= a.opts.MaxDepth {
		a.unknown("call depth budget exhausted")
		return nil
	}
	if f == nil || f.AST == nil {
		a.unknown("callee body unavailable")
		return nil
	}
	mods := []*FunctionCall{}
	for _, c := range f.Calls {
		if c != nil && c.CallType == CallTypeModifier {
			mods = append(mods, c)
		}
	}
	var expand func(int, mutexState) []mutexState
	expand = func(i int, x mutexState) []mutexState {
		if i == len(mods) {
			return a.runNode(f.AST, x, f, depth, nil)
		}
		owner, mod := resolveExactAppliedModifier(a.db, mods[i])
		if mod != nil && !strings.Contains(mods[i].Target, ".") {
		modifierDispatch:
			for _, candidateOwner := range a.db.LinearizedContracts(a.runtime) {
				for _, candidate := range candidateOwner.Modifiers {
					if candidate.Name == mod.Name {
						owner, mod = candidateOwner, candidate
						break modifierDispatch
					}
				}
			}
		}
		if mod == nil || mod.AST == nil {
			a.unknown("modifier body unavailable")
			return nil
		}
		host := &Function{SourceFile: owner.SourceFile, ContractName: owner.Name, Name: mod.Name, Calls: mod.Calls, Parameters: mod.Parameters, AST: mod.AST}
		for _, argument := range mods[i].Arguments {
			if mutexHasExecutableEffect(argument) || strings.HasPrefix(argument.Kind, "call.") {
				a.unknown("modifier argument effects unsupported")
				return nil
			}
		}
		x = a.bind(x, mod.Parameters, mods[i].Arguments)
		return a.runNode(mod.AST, x, host, depth+1, func(y mutexState) []mutexState {
			outerLocals := y.clone().locals
			states := expand(i+1, y)
			// A Solidity return exits the wrapped body but still runs the
			// modifier epilogue. Do not drop its unlocks or callbacks.
			for i := range states {
				states[i].stopped = false
				states[i].locals = map[string]mutexValue{}
				for k, v := range outerLocals {
					states[i].locals[k] = v
				}
			}
			return states
		})
	}
	return expand(0, s)
}
func (a *mutexAnalysis) bind(s mutexState, params []*Parameter, args []*ASTNode) mutexState {
	x := s.clone()
	for i, p := range params {
		if p == nil {
			continue
		}
		v := mutexValue{}
		if i < len(args) {
			v = a.value(args[i], s)
		}
		x.locals["name:"+p.Name] = v
	}
	return x
}
func (a *mutexAnalysis) runCall(n *ASTNode, s mutexState, host *Function, depth int) []mutexState {
	var call *FunctionCall
	for _, c := range host.Calls {
		if c != nil && c.CallType != CallTypeModifier && exactASTCallForMetadata(host, c) == n {
			if call != nil {
				a.unknown("ambiguous call site")
				return nil
			}
			call = c
		}
	}
	var f *Function
	if call != nil {
		f = resolveExactAccessControlCallee(a.db, call)
		if f != nil && f.IsVirtual && call.CallType != CallTypeSuper {
			for _, c := range a.db.LinearizedContracts(a.runtime) {
				for _, candidate := range c.Functions {
					if candidate.Selector == f.Selector {
						f = candidate
						break
					}
				}
				if f.ContractName == c.Name {
					break
				}
			}
		}
	}
	if f == nil {
		if a.contractCast(n, host) {
			return []mutexState{s}
		}
		a.unknown("unresolved internal helper")
		return nil
	}
	args := []*ASTNode{}
	for _, c := range n.Children {
		if !c.GetAttributeBool("call_receiver") {
			args = append(args, c)
		}
	}
	x := a.bind(s, f.Parameters, args)
	out := a.runFunction(f, x, depth+1)
	for i := range out {
		out[i].stopped = false
		out[i].locals = s.clone().locals
	}
	return out
}
func (a *mutexAnalysis) contractCast(n *ASTNode, host *Function) bool {
	if len(n.Children) != 1 || host == nil {
		return false
	}
	owner := a.db.GetContractByID(MakeContractID(host.SourceFile, host.ContractName))
	if owner == nil {
		return false
	}
	if n.GetAttributeString("type_kind") == TypeKindContract || n.GetAttributeString("type_kind") == TypeKindInterface {
		return true
	}
	matches := a.db.FindContractsByName(n.Name)
	if len(matches) != 1 {
		return false
	}
	return matches[0].SourceFile == host.SourceFile
}
func (a *mutexAnalysis) isCast(n *ASTNode) bool {
	if len(n.Children) != 1 {
		return false
	}
	if n.RefID != "" || n.GetAttributeString("resolved_function_id") != "" {
		return false
	}
	switch n.Name {
	case "address", "payable", "bool", "uint", "int", "bytes", "string":
		return true
	}
	for _, prefix := range []string{"uint", "int", "bytes"} {
		if len(n.Name) > len(prefix) && n.Name[:len(prefix)] == prefix {
			size, err := strconv.Atoi(n.Name[len(prefix):])
			if err != nil {
				return false
			}
			if prefix == "bytes" {
				return size >= 1 && size <= 32
			}
			return size >= 8 && size <= 256 && size%8 == 0
		}
	}
	return false
}
