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
			replay := &mutexAnalysis{db: a.db, runtime: a.runtime, entry: f, opts: a.opts, replay: true, continueCallbacks: true, reasons: map[string]bool{}}
			initial := newMutexState()
			for k, v := range held.store {
				initial.store[k] = v
			}
			// No write to the held lock in the exact expanded tree is disjoint.
			states := replay.runFunction(f, initial, 0)
			states = append(states, replay.captured...)
			if replay.reached && mutexEntrySharesCallbackState(a.entry, f) {
				return "unproven"
			}
			for _, s := range states {
				if len(s.writes) > 0 {
					probe := &mutexAnalysis{db: a.db, runtime: a.runtime, entry: a.entry, opts: a.opts, replay: true, reasons: map[string]bool{}}
					probe.runFunction(a.entry, s, 0)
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
