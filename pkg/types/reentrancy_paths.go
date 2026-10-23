package types

import "strings"

func (a *mutexAnalysis) runSequence(nodes []*ASTNode, states []mutexState, fn *Function, depth int, placeholder func(mutexState) []mutexState) []mutexState {
	for _, n := range nodes {
		next := []mutexState{}
		for _, s := range states {
			if s.stopped {
				next = append(next, s)
				continue
			}
			next = append(next, a.runNode(n, s, fn, depth, placeholder)...)
		}
		states = next
		if len(states) > a.opts.MaxPaths {
			a.unknown("path budget exhausted")
			return nil
		}
	}
	return states
}
func (a *mutexAnalysis) runNode(n *ASTNode, s mutexState, fn *Function, depth int, placeholder func(mutexState) []mutexState) []mutexState {
	if depth >= a.opts.MaxDepth {
		a.unknown("call depth budget exhausted")
		return nil
	}
	if n == nil {
		a.unknown("nil AST node")
		return nil
	}
	a.steps++
	if a.steps > a.opts.MaxSteps {
		a.unknown("step budget exhausted")
		return nil
	}
	if isModifierPlaceholder(n) {
		if placeholder == nil {
			a.unknown("unbound modifier placeholder")
			return nil
		}
		return placeholder(s)
	}
	if n.Kind == KindExprUnaryOp && len(n.Children) == 1 {
		op := n.GetAttributeString("operator")
		if op == "delete" || op == "++" || op == "--" {
			return a.mutate(n, s)
		}
	}
	switch n.Kind {
	case KindDeclFunction, KindDeclModifier, KindStmtBlock, KindStmtUnchecked, KindAsmBlock:
		return a.runSequence(n.Children, []mutexState{s}, fn, depth, placeholder)
	case KindCheckRequire, KindCheckAssert:
		return a.check(n, s, fn, depth, placeholder)
	case KindCheckRevert, KindAsmRevert:
		return nil
	case KindStmtReturn, KindAsmReturn:
		s.stopped = true
		return []mutexState{s}
	case KindStmtIf:
		return a.runIf(n, s, fn, depth, placeholder)
	case KindStmtLoop, KindStmtTryCatch:
		a.unknown("unsupported loop or try/catch")
		return nil
	case KindStmtStateMutation:
		return a.mutate(n, s)
	case KindStmtAssign:
		if len(n.Children) < 2 {
			a.unknown("incomplete assignment")
			return nil
		}
		states := a.runSequence(n.Children[1:], []mutexState{s}, fn, depth, placeholder)
		for i := range states {
			key := a.lockKey(n.Children[0], states[i])
			v := a.value(n.Children[1], states[i])
			if op := n.GetAttributeString("operator"); op != "" && op != "=" {
				v = mutexValue{}
			}
			if key != "" {
				states[i].store[key] = v
				states[i].writes[key] = n
			} else {
				states[i].locals[n.Children[0].RefID] = v
			}
		}
		return states
	case KindAsmSstore, KindAsmOperation:
		if n.Name == "sstore" || n.Name == "tstore" {
			return a.storageWrite(n, s)
		}
	}
	states := a.runSequence(n.Children, []mutexState{s}, fn, depth, placeholder)
	if n.Kind == KindCallInternal {
		return a.runInternal(n, states, fn, depth)
	}
	if mutexCallback(n) {
		for _, x := range states {
			a.callback(n, x, fn)
		}
		if a.replay {
			return nil
		}
		return states
	}
	if IsDelegatecall(n.Kind) {
		a.unknown("delegate effects unavailable")
		return nil
	}
	if strings.HasPrefix(n.Kind, "call.") && n.Kind != KindCallLowlevelStatic && n.Kind != KindCallBuiltinSelfdestruct {
		a.unknown("unsupported call kind")
	}
	return states
}
func (a *mutexAnalysis) check(n *ASTNode, s mutexState, fn *Function, depth int, p func(mutexState) []mutexState) []mutexState {
	states := a.runSequence(n.Children, []mutexState{s}, fn, depth, p)
	out := []mutexState{}
	for _, x := range states {
		if len(n.Children) == 0 {
			a.unknown("missing check condition")
			continue
		}
		v, known := a.value(n.Children[0], x).truth()
		if known && !v {
			continue
		}
		x.guards = append(x.guards, n.Children[0])
		out = append(out, x)
	}
	return out
}
func (a *mutexAnalysis) mutate(n *ASTNode, s mutexState) []mutexState {
	if len(n.Children) > 0 {
		if key := a.lockKey(n.Children[0], s); key != "" {
			s.store[key] = mutexValue{}
			s.writes[key] = n
			if n.GetAttributeString("operator") == "delete" {
				s.store[key] = mutexScalar("0")
			}
		}
	}
	return []mutexState{s}
}
func (a *mutexAnalysis) storageWrite(n *ASTNode, s mutexState) []mutexState {
	if len(n.Children) != 2 {
		a.unknown("incomplete storage write")
		return nil
	}
	key := a.lockKey(n, s)
	if key == "" {
		a.unknown("dynamic storage slot")
		return nil
	}
	s.store[key] = a.value(n.Children[1], s)
	s.writes[key] = n
	return []mutexState{s}
}
func (a *mutexAnalysis) runInternal(n *ASTNode, states []mutexState, fn *Function, depth int) []mutexState {
	if a.isCast(n) {
		return states
	}
	out := []mutexState{}
	for _, s := range states {
		out = append(out, a.runCall(n, s, fn, depth)...)
	}
	return out
}
func mutexCallback(n *ASTNode) bool {
	switch n.Kind {
	case KindCallExternal, KindCallLowlevelCall, KindCallBuiltinSend, KindCallBuiltinTransfer, KindAsmCall, KindCallCreate, KindAsmCreate, KindAsmCreate2:
		return true
	}
	return false
}
func (a *mutexAnalysis) runIf(n *ASTNode, s mutexState, fn *Function, depth int, p func(mutexState) []mutexState) []mutexState {
	if len(n.Children) == 0 {
		a.unknown("missing branch condition")
		return nil
	}
	states := a.runNode(n.Children[0], s, fn, depth, p)
	out := []mutexState{}
	for _, x := range states {
		v, known := a.value(n.Children[0], x).truth()
		x.guards = append(x.guards, n.Children[0])
		then := n.Children[1:]
		var otherwise []*ASTNode
		if !n.GetAttributeBool("assembly") {
			then = nil
			if len(n.Children) > 1 {
				then = n.Children[1:2]
			}
			if len(n.Children) > 2 {
				otherwise = n.Children[2:]
			}
		}
		if !known || v {
			out = append(out, a.runSequence(then, []mutexState{x.clone()}, fn, depth, p)...)
		}
		if !known || !v {
			out = append(out, a.runSequence(otherwise, []mutexState{x.clone()}, fn, depth, p)...)
		}
	}
	return out
}
func (a *mutexAnalysis) callback(n *ASTNode, s mutexState, fn *Function) {
	if a.replay {
		a.reached = true
		return
	}
	o := ReentrancyGuardObligation{Callback: mutexRange(n, fn.SourceFile), Status: "unproven", Reason: "fresh entry can reach a callback"}
	replay := &mutexAnalysis{db: a.db, runtime: a.runtime, entry: a.entry, opts: a.opts, replay: true, reasons: map[string]bool{}}
	initial := newMutexState()
	for k, v := range s.store {
		initial.store[k] = v
	}
	replay.runFunction(a.entry, initial, 0)
	if len(replay.reasons) > 0 {
		o.Status = "unknown"
		o.Reason = "fresh entry replay incomplete"
		for r := range replay.reasons {
			a.unknown(r)
		}
	} else if !replay.reached {
		o.Status = "proven"
		o.Reason = "held storage rejects every modeled fresh-entry callback path"
	}
	for _, guard := range s.guards {
		for _, key := range a.guardKeys(guard, s) {
			if acquire := s.writes[key]; acquire != nil {
				o.LockKey = key
				o.Predicate = mutexRange(guard, fn.SourceFile)
				o.Acquire = mutexRange(acquire, fn.SourceFile)
				break
			}
		}
		if o.LockKey != "" {
			break
		}
	}
	if o.Status == "proven" && o.LockKey == "" {
		o.Status = "unproven"
		o.Reason = "no exact checked-and-acquired lock"
	}
	if o.Status == "proven" {
		if status := a.crossEntry(s, o.LockKey); status != "proven" {
			o.Status = status
			o.Reason = "cross-entry lock reset or unavailable effects"
		}
	}
	a.obligations = append(a.obligations, o)
}
func (a *mutexAnalysis) guardKeys(n *ASTNode, s mutexState) []string {
	if n == nil {
		return nil
	}
	if k := a.lockKey(n, s); k != "" {
		return []string{k}
	}
	out := []string{}
	for _, c := range n.Children {
		out = append(out, a.guardKeys(c, s)...)
	}
	return out
}
