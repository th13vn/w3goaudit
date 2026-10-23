package types

import (
	"math/big"
	"testing"
)

func TestReentrancyScalarDecisionCoverage(t *testing.T) {
	for _, tc := range []struct {
		op, left, right string
		known, want     bool
	}{
		{"==", "1", "1", true, true}, {"!=", "1", "1", true, false}, {"eq", "0", "1", true, false},
		{"<", "1", "2", true, true}, {"lt", "2", "1", true, false}, {">", "2", "1", true, true}, {"gt", "1", "2", true, false},
		{"<=", "1", "1", true, true}, {">=", "1", "2", true, false}, {"&&", "1", "1", true, true}, {"and", "0", "?", false, false},
		{"||", "0", "1", true, true}, {"or", "1", "?", false, false}, {"||", "0", "0", true, false}, {"+", "1", "2", false, false},
		{"and", "1", "2", true, false}, {"or", "1", "2", true, true},
	} {
		t.Run(tc.op+tc.left+tc.right, func(t *testing.T) {
			v, k := mutexCompare(tc.op, mutexScalar(tc.left), mutexScalar(tc.right)).truth()
			if k != tc.known || k && v != tc.want {
				t.Fatalf("got=%v/%v", v, k)
			}
		})
	}
	for _, op := range []string{"==", "!=", "eq"} {
		for _, reverse := range []bool{false, true} {
			l, r := mutexScalar("0"), mutexValue{nonzero: true}
			if reverse {
				l, r = r, l
			}
			v, k := mutexCompare(op, l, r).truth()
			if !k || v != (op == "!=") {
				t.Fatal(op)
			}
		}
	}
}

func TestReentrancyCastVocabulary(t *testing.T) {
	a := &mutexAnalysis{}
	for _, name := range []string{"address", "payable", "bool", "uint", "int", "bytes", "string", "uint8", "int256", "bytes32"} {
		if !a.isCast(&ASTNode{Kind: KindCallInternal, Name: name, Children: []*ASTNode{{Kind: KindExprLiteral, Value: "1"}}}) {
			t.Fatal(name)
		}
	}
	for _, name := range []string{"uintRelease", "uint7", "uint512", "bytes0", "bytes33", "something"} {
		if a.isCast(&ASTNode{Kind: KindCallInternal, Name: name, Children: []*ASTNode{{}}}) {
			t.Fatal(name)
		}
	}
	if a.isCast(&ASTNode{Name: "uint"}) {
		t.Fatal("arity")
	}
	if a.isCast(&ASTNode{Name: "uint", RefID: "/C.sol#C.uint(uint256)", Children: []*ASTNode{{}}}) {
		t.Fatal("resolved function")
	}
}

func TestReentrancyLiteralClassNeverGuessed(t *testing.T) {
	a := malformedMutexAnalysis()
	for _, class := range []string{"string", "hexString", "unicodeString"} {
		if v := a.value(&ASTNode{Kind: KindExprLiteral, Value: "1", Attributes: map[string]interface{}{"subtype": class}}, newMutexState()); v.scalar != "" {
			t.Fatalf("%s interpreted as number: %+v", class, v)
		}
	}
}

func FuzzMutexPredicateTransitions(f *testing.F) {
	f.Add(uint64(1), uint64(2))
	f.Add(uint64(0), uint64(0))
	f.Fuzz(func(t *testing.T, a, b uint64) {
		// Every claimed exact scalar equality agrees with native integer equality.
		l := mutexScalar(newUintString(a))
		r := mutexScalar(newUintString(b))
		got, known := mutexCompare("==", l, r).truth()
		if !known || got != (a == b) {
			t.Fatal(a, b, got, known)
		}
	})
}

func newUintString(n uint64) string { return new(big.Int).SetUint64(n).String() }
