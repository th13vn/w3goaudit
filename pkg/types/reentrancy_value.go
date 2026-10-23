package types

import (
	"math/big"
	"strconv"
	"strings"
)

// Values are exact scalars, zero, nonzero, or unknown. No source-name guesses.
type mutexValue struct {
	scalar  string
	nonzero bool
}
type mutexState struct {
	store   map[string]mutexValue
	locals  map[string]mutexValue
	writes  map[string]*ASTNode
	guards  []*ASTNode
	stopped bool
}

func newMutexState() mutexState {
	return mutexState{store: map[string]mutexValue{}, locals: map[string]mutexValue{}, writes: map[string]*ASTNode{}}
}
func (s mutexState) clone() mutexState {
	r := newMutexState()
	for k, v := range s.store {
		r.store[k] = v
	}
	for k, v := range s.locals {
		r.locals[k] = v
	}
	for k, v := range s.writes {
		r.writes[k] = v
	}
	r.guards = append([]*ASTNode{}, s.guards...)
	r.stopped = s.stopped
	return r
}
func mutexScalar(raw string) mutexValue {
	if raw == "true" {
		raw = "1"
	}
	if raw == "false" {
		raw = "0"
	}
	n, ok := new(big.Int).SetString(strings.ReplaceAll(raw, "_", ""), 0)
	if !ok {
		n, ok = new(big.Int).SetString(raw, 10)
	}
	if !ok {
		return mutexValue{}
	}
	return mutexValue{scalar: n.String(), nonzero: n.Sign() != 0}
}
func (v mutexValue) truth() (bool, bool) {
	if v.scalar != "" {
		return v.scalar != "0", true
	}
	if v.nonzero {
		return true, true
	}
	return false, false
}
func mutexBool(v bool) mutexValue {
	if v {
		return mutexScalar("1")
	}
	return mutexScalar("0")
}

func (a *mutexAnalysis) lockKey(n *ASTNode, s mutexState) string {
	if n == nil {
		return ""
	}
	switch n.Kind {
	case KindExprIdentifier:
		if n.RefKind == "state_var" && n.RefID != "" {
			return "state:" + n.RefID
		}
	case KindExprMemberAccess:
		if len(n.Children) > 0 {
			if base := a.lockKey(n.Children[0], s); base != "" {
				return base + "." + n.Name
			}
		}
	case KindExprIndexAccess:
		if len(n.Children) == 2 {
			base := a.lockKey(n.Children[0], s)
			v := a.value(n.Children[1], s)
			if base != "" && v.scalar != "" {
				return base + "[" + v.scalar + "]"
			}
		}
	case KindAsmSload, KindAsmSstore, KindAsmOperation:
		if len(n.Children) > 0 && (n.Name == "sload" || n.Name == "sstore" || n.Name == "tload" || n.Name == "tstore") {
			v := a.value(n.Children[0], s)
			if v.scalar != "" {
				prefix := "persistent:"
				if n.Name[0] == 't' {
					prefix = "transient:"
				}
				return prefix + a.runtime.ID + ":" + v.scalar
			}
		}
	}
	return ""
}

func (a *mutexAnalysis) value(n *ASTNode, s mutexState) mutexValue {
	if n == nil {
		return mutexValue{}
	}
	if n.Kind == KindExprLiteral {
		if class := n.GetAttributeString("subtype"); class == "string" || class == "hexString" || class == "unicodeString" {
			return mutexValue{}
		}
		v := mutexScalar(n.Value)
		unit := n.GetAttributeString("subdenomination")
		if unit != "" {
			factors := map[string]int64{"wei": 1, "gwei": 1000000000, "ether": 1000000000000000000, "seconds": 1, "minutes": 60, "hours": 3600, "days": 86400, "weeks": 604800}
			factor, ok := factors[unit]
			if !ok || v.scalar == "" {
				return mutexValue{}
			}
			num, _ := new(big.Int).SetString(v.scalar, 10)
			return mutexScalar(num.Mul(num, big.NewInt(factor)).String())
		}
		return v
	}
	if key := a.lockKeyValue(n, s); key != "" {
		if v, ok := s.store[key]; ok {
			return v
		}
		return a.constant(n, s)
	}
	if n.Kind == KindExprIdentifier {
		if v, ok := s.locals[n.RefID]; ok && n.RefID != "" {
			return v
		}
		if v, ok := s.locals["name:"+n.Name]; ok {
			return v
		}
		return a.constant(n, s)
	}
	if n.Kind == KindExprMemberAccess && n.Name == "sender" && n.GetAttributeString("parent") == "msg" {
		return mutexValue{nonzero: true}
	}
	op := n.GetAttributeString("operator")
	if n.Kind == KindAsmOperation {
		op = n.Name
	}
	if (op == "!" || op == "iszero") && len(n.Children) == 1 {
		v, ok := a.value(n.Children[0], s).truth()
		if ok {
			return mutexBool(!v)
		}
	}
	if len(n.Children) == 2 {
		left, right := a.value(n.Children[0], s), a.value(n.Children[1], s)
		return mutexCompare(op, left, right)
	}
	if n.Kind == KindCallInternal && a.isCast(n) {
		v := a.value(n.Children[0], s)
		if n.Name == "address" {
			return mutexAddress(v)
		}
		if strings.HasPrefix(n.Name, "uint") && len(n.Name) > 4 && v.scalar != "" {
			bits, err := strconv.Atoi(n.Name[4:])
			if err == nil {
				num, _ := new(big.Int).SetString(v.scalar, 10)
				mod := new(big.Int).Lsh(big.NewInt(1), uint(bits))
				return mutexScalar(num.Mod(num, mod).String())
			}
		}
		if n.Name == "address" || n.Name == "payable" || n.Name == "uint" || n.Name == "uint256" {
			return v
		}
		return mutexValue{}
	}
	return mutexValue{}
}

func mutexAddress(v mutexValue) mutexValue {
	if v.scalar == "" {
		return v
	}
	num, _ := new(big.Int).SetString(v.scalar, 10)
	return mutexScalar(num.Mod(num, new(big.Int).Lsh(big.NewInt(1), 160)).String())
}

// Avoid recursion between value and the indexed-key expression.
func (a *mutexAnalysis) lockKeyValue(n *ASTNode, s mutexState) string {
	switch n.Kind {
	case KindExprIdentifier, KindExprIndexAccess, KindExprMemberAccess, KindAsmSload, KindAsmOperation:
		return a.lockKey(n, s)
	}
	return ""
}
func mutexCompare(op string, l, r mutexValue) mutexValue {
	lt, lk := l.truth()
	rt, rk := r.truth()
	switch op {
	case "and", "or":
		if l.scalar != "" && r.scalar != "" {
			x, _ := new(big.Int).SetString(l.scalar, 10)
			y, _ := new(big.Int).SetString(r.scalar, 10)
			if op == "and" {
				return mutexScalar(x.And(x, y).String())
			}
			return mutexScalar(x.Or(x, y).String())
		}
		return mutexValue{}
	case "&&":
		if lk && !lt || rk && !rt {
			return mutexBool(false)
		}
		if lk && rk {
			return mutexBool(lt && rt)
		}
	case "||":
		if lk && lt || rk && rt {
			return mutexBool(true)
		}
		if lk && rk {
			return mutexBool(lt || rt)
		}
	case "==", "eq", "!=":
		if l.scalar != "" && r.scalar != "" {
			equal := l.scalar == r.scalar
			return mutexBool(equal != (op == "!="))
		}
		if l.scalar == "0" && r.nonzero || r.scalar == "0" && l.nonzero {
			return mutexBool(op == "!=")
		}
	case "<", ">", "<=", ">=", "lt", "gt":
		if l.scalar != "" && r.scalar != "" {
			x, _ := new(big.Int).SetString(l.scalar, 10)
			y, _ := new(big.Int).SetString(r.scalar, 10)
			c := x.Cmp(y)
			switch op {
			case "<", "lt":
				return mutexBool(c < 0)
			case ">", "gt":
				return mutexBool(c > 0)
			case "<=":
				return mutexBool(c <= 0)
			case ">=":
				return mutexBool(c >= 0)
			}
		}
	}
	return mutexValue{}
}
func (a *mutexAnalysis) constant(n *ASTNode, s mutexState) mutexValue {
	if n.RefKind != "state_var" || n.RefID == "" {
		return mutexValue{}
	}
	for _, c := range a.db.LinearizedContracts(a.runtime) {
		for _, v := range c.StateVariables {
			if v.IsConstant && c.ID+"."+v.Name == n.RefID {
				for _, init := range c.Initializers {
					if len(init.Children) == 2 && init.Children[0].RefID == n.RefID && init.Children[1].Kind == KindExprLiteral {
						return a.value(init.Children[1], s)
					}
				}
			}
		}
	}
	return mutexValue{}
}
