package types

// crossEntry checks lock-resetting siblings under the callback storage.
// It does not equate touching the same accounting variable with exploitation.
func (a *mutexAnalysis) crossEntry(held mutexState, key string) string {
	seen := map[string]bool{}
	count := 0
	for _, c := range a.db.LinearizedContracts(a.runtime) {
		for _, f := range c.Functions {
			if f == nil || !f.IsEntrypoint() || seen[f.Selector] {
				continue
			}
			seen[f.Selector] = true
			count++
			if count > a.opts.MaxEntries {
				a.unknown("entry budget exhausted")
				return "unknown"
			}
			if f == a.entry {
				continue
			}
			replay := &mutexAnalysis{db: a.db, runtime: a.runtime, entry: f, opts: a.opts, replay: true, continueCallbacks: true, reasons: map[string]bool{}, work: a.work}
			initial := newMutexState()
			for k, v := range held.store {
				initial.store[k] = v
			}
			// No write to the held lock in the exact expanded tree is disjoint.
			states := replay.runFunction(f, initial, 0)
			states = append(states, replay.captured...)
			if replay.reached && a.expandedSharedState(a.entry, f) {
				return "unproven"
			}
			for _, s := range states {
				if len(s.writes) > 0 {
					probe := &mutexAnalysis{db: a.db, runtime: a.runtime, entry: a.entry, opts: a.opts, replay: true, reasons: map[string]bool{}, work: a.work}
					frame := newMutexState()
					for k, v := range s.store {
						frame.store[k] = v
					}
					probe.runFunction(a.entry, frame, 0)
					if probe.reached {
						return "unproven"
					}
					if len(probe.reasons) > 0 {
						a.unknown("cross-entry reset replay incomplete")
						return "unknown"
					}
				}
			}
			if len(replay.reasons) > 0 {
				// Unsupported siblings can reset storage through effects we cannot exclude.
				a.unknown("cross-entry effects incomplete")
				return "unknown"
			}
		}
	}
	return "proven"
}

func mutexEntrySharesCallbackState(entry, sibling *Function) bool {
	if entry == nil || sibling == nil || entry.AST == nil || sibling.AST == nil {
		return false
	}
	roots := map[string]bool{}
	entry.AST.WalkDescendants(func(n *ASTNode) bool {
		if n.RefKind == "state_var" && n.RefID != "" {
			roots[n.RefID] = true
		}
		return true
	})
	shared := false
	sibling.AST.WalkDescendants(func(n *ASTNode) bool {
		if n.Kind == KindStmtAssign && len(n.Children) > 0 {
			if roots[n.Children[0].RefID] {
				shared = true
			}
			n.Children[0].WalkDescendants(func(x *ASTNode) bool {
				if roots[x.RefID] {
					shared = true
				}
				return true
			})
		}
		return true
	})
	return shared
}

func (a *mutexAnalysis) expandedSharedState(entry, sibling *Function) bool {
	if mutexEntrySharesCallbackState(entry, sibling) {
		return true
	}
	expand := func(root *Function) []*ASTNode { return a.expandedBodies(root, map[string]bool{}, 0) }
	reads, writes := map[string]bool{}, map[string]bool{}
	for _, body := range expand(entry) {
		body.WalkDescendants(func(n *ASTNode) bool {
			if n.RefKind == "state_var" && n.RefID != "" {
				reads[n.RefID] = true
			}
			return true
		})
	}
	for _, body := range expand(sibling) {
		body.WalkDescendants(func(n *ASTNode) bool {
			if n.Kind == KindStmtAssign || n.Kind == KindStmtStateMutation || mutexUnaryMutation(n) {
				if len(n.Children) > 0 {
					lhs := n.Children[0]
					if lhs.RefKind == "state_var" {
						writes[lhs.RefID] = true
					}
					lhs.WalkDescendants(func(x *ASTNode) bool {
						if x.RefKind == "state_var" {
							writes[x.RefID] = true
						}
						return true
					})
				}
			}
			return true
		})
	}
	for k := range reads {
		if writes[k] {
			return true
		}
	}
	return false
}
func (a *mutexAnalysis) expandedBodies(f *Function, seen map[string]bool, depth int) []*ASTNode {
	if !a.charge() {
		return nil
	}
	if f == nil || f.AST == nil {
		return nil
	}
	key := functionIdentityKey(f)
	if seen[key] {
		return nil
	}
	if depth >= a.opts.MaxDepth {
		a.unknown("shared-state call depth exhausted")
		return nil
	}
	seen[key] = true
	out := []*ASTNode{f.AST}
	for _, call := range f.Calls {
		if call != nil && isInternalCall(call.CallType) {
			if callee := resolveExactAccessControlCallee(a.db, call); callee != nil {
				out = append(out, a.expandedBodies(callee, seen, depth+1)...)
			}
		}
	}
	return out
}
