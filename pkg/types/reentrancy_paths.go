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
	if !a.charge() {
		return nil
	}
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
	if n.Kind == KindExprConditional {
		return a.conditional(n, s, fn, depth, placeholder)
	}
	if n.Kind == KindExprBinaryOp && (n.GetAttributeString("operator") == "&&" || n.GetAttributeString("operator") == "||") {
		return a.shortCircuit(n, s, fn, depth, placeholder)
	}
	if mutexUnaryMutation(n) {
		return a.mutate(n, s)
	}
	switch n.Kind {
	case KindDeclFunction, KindDeclModifier, KindStmtBlock, KindStmtUnchecked, KindAsmBlock:
		return a.runSequence(n.Children, []mutexState{s}, fn, depth, placeholder)
	case KindCheckRequire, KindCheckAssert:
		return a.check(n, s, fn, depth, placeholder)
	case KindCheckRevert, KindAsmRevert:
		return nil
	case KindStmtReturn, KindAsmReturn:
		return a.returnStates(n, s, fn, depth, placeholder)
	case KindStmtIf:
		return a.runIf(n, s, fn, depth, placeholder)
	case KindStmtEmit:
		return a.emit(n, s, fn, depth, placeholder)
	case KindStmtLoop, KindStmtTryCatch:
		a.unknown("unsupported loop or try/catch")
		return nil
	case KindStmtStateMutation:
		return a.mutate(n, s)
	case KindStmtAssign:
		return a.assign(n, s, fn, depth, placeholder)
	case KindAsmSstore, KindAsmOperation:
		if n.Name == "sstore" || n.Name == "tstore" {
			out := []mutexState{}
			for _, x := range a.runSequence(n.Children, []mutexState{s}, fn, depth, placeholder) {
				out = append(out, a.storageWrite(n, x)...)
			}
			return out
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
		if a.replay && !a.continueCallbacks {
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
	if len(n.Children) > 0 && a.predicateEffects(n.Children[0]) {
		// Execute effects but do not re-evaluate their result or use it as
		// admission evidence. Keeping all successor states overapproximates
		// require/assert success without dropping a possible callback route.
		return a.runSequence(n.Children, []mutexState{s}, fn, depth, p)
	}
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
func mutexUnaryMutation(n *ASTNode) bool {
	if n.Kind != KindExprUnaryOp || len(n.Children) != 1 {
		return false
	}
	switch n.GetAttributeString("operator") {
	case "delete", "++", "--":
		return true
	}
	return false
}
func (a *mutexAnalysis) emit(n *ASTNode, s mutexState, fn *Function, depth int, p func(mutexState) []mutexState) []mutexState {
	out := []mutexState{s}
	for _, event := range n.Children {
		out = a.runSequence(event.Children, out, fn, depth, p)
	}
	return out
}
func (a *mutexAnalysis) returnStates(n *ASTNode, s mutexState, fn *Function, depth int, p func(mutexState) []mutexState) []mutexState {
	states := a.runSequence(n.Children, []mutexState{s}, fn, depth, p)
	for i := range states {
		states[i].stopped = true
	}
	return states
}
func (a *mutexAnalysis) assign(n *ASTNode, s mutexState, fn *Function, depth int, p func(mutexState) []mutexState) []mutexState {
	if len(n.Children) > 0 && mutexHasExecutableEffect(n.Children[0]) {
		a.unknown("assignment target effects unsupported")
		return nil
	}
	if len(n.Children) > 0 && n.Children[0].GetAttributeString("data_location") == "storage" && n.Children[0].RefKind != "state_var" {
		a.unknown("local storage alias unavailable")
		return nil
	}
	if len(n.Children) < 2 {
		a.unknown("incomplete assignment")
		return nil
	}
	if a.ambiguousWrite(n) {
		a.invalidateWrite(n, &s)
	}
	states := a.runSequence(n.Children[1:], []mutexState{s}, fn, depth, p)
	for i := range states {
		key := a.lockKey(n.Children[0], states[i])
		v := a.value(n.Children[1], states[i])
		if op := n.GetAttributeString("operator"); op != "" && op != "=" {
			v = mutexValue{}
		}
		if key != "" {
			for old := range states[i].store {
				if strings.HasPrefix(old, key+".") || strings.HasPrefix(old, key+"[") {
					states[i].store[old] = mutexValue{}
					states[i].writes[old] = n
				}
			}
			if strings.HasPrefix(key, "state:") {
				for old := range states[i].store {
					if strings.HasPrefix(old, "persistent:") {
						states[i].store[old] = mutexValue{}
						states[i].writes[old] = n
					}
				}
			}
			states[i].store[key] = v
			states[i].writes[key] = n
		} else {
			states[i].locals[n.Children[0].RefID] = v
			n.Children[0].WalkDescendants(func(x *ASTNode) bool {
				if x.RefKind == "state_var" && x.RefID != "" {
					states[i].writes["state:"+x.RefID] = n
				}
				return true
			})
		}
	}
	return states
}
func (a *mutexAnalysis) mutate(n *ASTNode, s mutexState) []mutexState {
	if mutexHasExecutableEffect(n) {
		a.unknown("mutation operand effects unsupported")
		return nil
	}
	if a.ambiguousWrite(n) {
		a.invalidateWrite(n, &s)
	}
	if len(n.Children) > 0 {
		if key := a.lockKey(n.Children[0], s); key != "" {
			// Solidity mutations can alias any tracked assembly persistent slot,
			// just as assignments do. Without a storage-layout proof retain none.
			if strings.HasPrefix(key, "state:") {
				for old := range s.store {
					if strings.HasPrefix(old, "persistent:") {
						s.store[old] = mutexValue{}
						s.writes[old] = n
					}
				}
			}
			for old := range s.store {
				if strings.HasPrefix(old, key+".") || strings.HasPrefix(old, key+"[") {
					s.store[old] = mutexValue{}
					s.writes[old] = n
				}
			}
			s.store[key] = mutexValue{}
			s.writes[key] = n
			if n.GetAttributeString("operator") == "delete" {
				s.store[key] = mutexScalar("0")
			}
		}
	}
	return []mutexState{s}
}
func (a *mutexAnalysis) invalidateWrite(n *ASTNode, s *mutexState) {
	if len(n.Children) == 0 {
		return
	}
	if n.GetAttributeString("assignment_lhs_count") != "" && n.GetAttributeString("assignment_lhs_count") != "1" {
		for key := range s.store {
			s.store[key] = mutexValue{}
			s.writes[key] = n
		}
		return
	}
	n.Children[0].WalkDescendants(func(x *ASTNode) bool {
		if x.RefKind == "state_var" && x.RefID != "" {
			prefix := "state:" + x.RefID
			for key := range s.store {
				if key == prefix || strings.HasPrefix(key, prefix+"[") || strings.HasPrefix(key, prefix+".") {
					s.store[key] = mutexValue{}
					s.writes[key] = n
				}
			}
		}
		return true
	})
}
func (a *mutexAnalysis) ambiguousWrite(n *ASTNode) bool {
	if len(n.Children) == 0 {
		return true
	}
	lhs := n.Children[0]
	if lhs.Kind == KindExprTuple {
		return true
	}
	if n.GetAttributeString("tuple_arity") != "" && n.GetAttributeString("tuple_arity") != "1" {
		return true
	}
	found := false
	lhs.WalkDescendants(func(x *ASTNode) bool {
		if x.RefKind == "state_var" || x.GetAttributeString("data_location") == "storage" {
			found = true
		}
		return true
	})
	if lhs.RefKind == "state_var" {
		found = true
	}
	return found && a.lockKey(lhs, newMutexState()) == ""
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
	if n.Name == "sstore" {
		for existing := range s.store {
			if strings.HasPrefix(existing, "state:") {
				s.store[existing] = mutexValue{}
				s.writes[existing] = n
			}
		}
	}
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
	if len(n.Children) > 0 && a.predicateEffects(n.Children[0]) {
		a.unknown("effectful predicate result unavailable")
		return nil
	}
	if n.GetAttributeBool("switch") {
		a.unknown("Yul switch proof unsupported")
		return nil
	}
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
func mutexHasExecutableEffect(n *ASTNode) bool {
	if n == nil {
		return false
	}
	found := false
	n.WalkDescendants(func(x *ASTNode) bool {
		if strings.HasPrefix(x.Kind, "call.") || x.Kind == KindStmtAssign || mutexUnaryMutation(x) {
			found = true
		}
		return true
	})
	return found
}

func (a *mutexAnalysis) predicateEffects(n *ASTNode) bool {
	if n == nil {
		return false
	}
	if strings.HasPrefix(n.Kind, "call.") && n.Kind != KindCallLowlevelStatic && !(n.Kind == KindCallInternal && a.isCast(n)) {
		return true
	}
	if n.Kind == KindStmtAssign || mutexUnaryMutation(n) {
		return true
	}
	for _, child := range n.Children {
		if a.predicateEffects(child) {
			return true
		}
	}
	return false
}
func (a *mutexAnalysis) callback(n *ASTNode, s mutexState, fn *Function) {
	if a.replay {
		a.reached = true
		a.captured = append(a.captured, s.clone())
		return
	}
	o := ReentrancyGuardObligation{Callback: mutexRange(n, fn.SourceFile), Status: "unproven", Reason: "fresh entry can reach a callback"}
	replay := &mutexAnalysis{db: a.db, runtime: a.runtime, entry: a.entry, opts: a.opts, replay: true, reasons: map[string]bool{}, work: a.work}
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

func (a *mutexAnalysis) conditional(n *ASTNode, s mutexState, fn *Function, depth int, p func(mutexState) []mutexState) []mutexState {
	if len(n.Children) > 0 && a.predicateEffects(n.Children[0]) {
		a.unknown("effectful predicate result unavailable")
		return nil
	}
	if len(n.Children) != 3 {
		a.unknown("malformed conditional")
		return nil
	}
	out := []mutexState{}
	for _, x := range a.runNode(n.Children[0], s, fn, depth, p) {
		v, k := a.value(n.Children[0], x).truth()
		if !k || v {
			out = append(out, a.runNode(n.Children[1], x.clone(), fn, depth, p)...)
		}
		if !k || !v {
			out = append(out, a.runNode(n.Children[2], x.clone(), fn, depth, p)...)
		}
	}
	return out
}
func (a *mutexAnalysis) shortCircuit(n *ASTNode, s mutexState, fn *Function, depth int, p func(mutexState) []mutexState) []mutexState {
	if len(n.Children) != 2 {
		a.unknown("malformed boolean expression")
		return nil
	}
	out := []mutexState{}
	and := n.GetAttributeString("operator") == "&&"
	for _, x := range a.runNode(n.Children[0], s, fn, depth, p) {
		v, k := a.value(n.Children[0], x).truth()
		if !k || v == and {
			out = append(out, a.runNode(n.Children[1], x.clone(), fn, depth, p)...)
		}
		if !k || v != and {
			out = append(out, x.clone())
		}
	}
	return out
}
