package types_test

import (
	"fmt"
	"github.com/th13vn/w3goaudit/pkg/builder"
	"github.com/th13vn/w3goaudit/pkg/types"
	"reflect"
	"strings"
	"testing"
)

func mutexDB(t *testing.T, modifier string) (*types.Database, *types.Function, *types.Contract) {
	t.Helper()
	src := `pragma solidity ^0.8.28; contract C {bool entered;uint status;address holder; mapping(uint=>bool) locks; ` + modifier + ` function withdraw() external guard {(bool ok,)=msg.sender.call("");require(ok);status=5;} }`
	db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/Mutex.sol", Content: src}})
	if err != nil {
		t.Fatal(err)
	}
	c := db.GetContractByID("/Mutex.sol#C")
	for _, f := range c.Functions {
		if f.Name == "withdraw" {
			return db, f, c
		}
	}
	t.Fatal("missing withdraw")
	return nil, nil, nil
}

func TestReentrancyAdmissionTransition(t *testing.T) {
	cases := []struct{ name, body, status string }{
		{"bool", `require(!entered);entered=true;_;entered=false;`, "proven"},
		{"same-value", `require(!entered);entered=false;_;`, "unproven"},
		{"status", `require(status!=2);status=2;_;status=1;`, "proven"},
		{"weak-predicate", `require(status<3);status=2;_;status=1;`, "unproven"},
		{"address", `require(holder==address(0));holder=msg.sender;_;holder=address(0);`, "proven"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db, f, c := mutexDB(t, "modifier guard(){"+tc.body+"}")
			got := f.AnalyzeReentrancyGuard(db, c, types.ReentrancyAnalysisOptions{})
			if got.Status != tc.status {
				t.Fatalf("status=%s want=%s evidence=%+v", got.Status, tc.status, got)
			}
			if len(got.Obligations) == 0 {
				t.Fatal("no callback obligation")
			}
			if !reflect.DeepEqual(got, f.AnalyzeReentrancyGuard(db, c, types.ReentrancyAnalysisOptions{})) {
				t.Fatal("nondeterministic")
			}
		})
	}
}

func TestReentrancyConstantDenominations(t *testing.T) {
	for _, tc := range []struct{ unit, equivalent string }{
		{"wei", "1"}, {"gwei", "1000000000"}, {"ether", "1000000000000000000"},
		{"seconds", "1"}, {"minutes", "60"}, {"hours", "3600"}, {"days", "86400"}, {"weeks", "604800"},
	} {
		t.Run(tc.unit, func(t *testing.T) {
			for _, safe := range []bool{false, true} {
				acquire := "2"
				if safe {
					acquire = tc.equivalent
				}
				db, f, c := mutexDB(t, "uint constant BLOCKED=1 "+tc.unit+"; modifier guard(){require(status!=BLOCKED);status="+acquire+";_;status=0;}")
				a := f.AnalyzeReentrancyGuard(db, c, types.ReentrancyAnalysisOptions{})
				if a.Status == "unknown" || (a.Status == "proven") != safe {
					t.Fatalf("safe=%v analysis=%+v", safe, a)
				}
			}
		})
	}
}

func TestReentrancyInheritedVirtualSearch(t *testing.T) {
	src := `pragma solidity ^0.8.28;contract Base{bool entered;function other() external{}function acquire() internal virtual{require(!entered);entered=true;}modifier guard(){acquire();_;entered=false;}function withdraw() external guard{(bool ok,)=msg.sender.call("");require(ok);}}abstract contract Middle is Base{}contract Derived is Middle{function unrelated() external{}}`
	db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/Inherited.sol", Content: src}})
	if err != nil {
		t.Fatal(err)
	}
	base := db.GetContractByID("/Inherited.sol#Base")
	for _, f := range base.Functions {
		if f.Name == "withdraw" {
			a := f.AnalyzeReentrancyGuard(db, db.GetContractByID("/Inherited.sol#Derived"), types.ReentrancyAnalysisOptions{})
			if a.Status != "proven" {
				t.Fatalf("%+v", a)
			}
			return
		}
	}
	t.Fatal("missing withdraw")
}

func TestReentrancyLockIdentity(t *testing.T) {
	for _, tc := range []struct{ name, body, status string }{
		{"same-key", `require(!locks[0]);locks[0]=true;_;locks[0]=false;`, "proven"},
		{"different-key", `require(!locks[0]);locks[1]=true;_;locks[1]=false;`, "unproven"},
		{"transient", `assembly {if tload(0){revert(0,0)} tstore(0,1)}_;assembly{tstore(0,0)}`, "proven"},
		{"storage-class", `assembly {if tload(0){revert(0,0)} sstore(0,1)}_;`, "unproven"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, f, c := mutexDB(t, "modifier guard(){"+tc.body+"}")
			got := f.AnalyzeReentrancyGuard(db, c, types.ReentrancyAnalysisOptions{})
			if got.Status != tc.status {
				t.Fatalf("%+v want %s", got, tc.status)
			}
		})
	}
}

func TestReentrancyNestedModifiersAndBindings(t *testing.T) {
	for _, tc := range []struct {
		name, decl, invocation string
		safe                   bool
	}{
		{"parameter-true", `modifier parametrized(bool v){require(!entered);entered=v;_;entered=false;}`, "parametrized(true)", true},
		{"parameter-false", `modifier parametrized(bool v){require(!entered);entered=v;_;}`, "parametrized(false)", false},
		{"nested", `modifier outer(){require(!entered);entered=true;_;entered=false;}modifier inner(){_;}`, "outer inner", true},
		{"nested-reset", `modifier outer(){require(!entered);entered=true;_;entered=false;}modifier inner(){entered=false;_;}`, "outer inner", false},
		{"modifier-binding-shadow", `modifier outer(bool v){require(!entered);entered=true;_;entered=v;(bool ok,)=msg.sender.call("");require(ok);}modifier inner(bool v){_;}`, "outer(false) inner(true)", false},
		{"review-modifier-argument", `function release() internal returns(bool){entered=false;return true;}modifier outer(){require(!entered);entered=true;_;entered=false;}modifier withArg(bool value){_;}`, "outer withArg(release())", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := `pragma solidity ^0.8.28;contract C{bool entered;` + tc.decl + `function withdraw() external ` + tc.invocation + `{(bool ok,)=msg.sender.call("");require(ok);}}`
			db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/Nested.sol", Content: src}})
			if err != nil {
				t.Fatal(err)
			}
			c := db.GetContractByID("/Nested.sol#C")
			a := c.Functions[0].AnalyzeReentrancyGuard(db, c, types.ReentrancyAnalysisOptions{})
			if (a.Status == "proven") != tc.safe {
				t.Fatalf("%+v safe=%v", a, tc.safe)
			}
		})
	}
}

func BenchmarkReentrancyGuard(b *testing.B) {
	db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/Bench.sol", Content: `pragma solidity ^0.8.28;contract C{bool entered;modifier guard(){require(!entered);entered=true;_;entered=false;}function f() external guard{(bool ok,)=msg.sender.call("");require(ok);}}`}})
	if err != nil {
		b.Fatal(err)
	}
	c := db.GetContractByID("/Bench.sol#C")
	f := c.Functions[0]
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if f.AnalyzeReentrancyGuard(db, c, types.ReentrancyAnalysisOptions{}).Status != "proven" {
			b.Fatal("lost proof")
		}
	}
}

func TestReentrancyTypedCallbackCast(t *testing.T) {
	src := `pragma solidity ^0.8.28;interface I{function pay() external;}contract C{bool entered;modifier guard(){require(!entered);entered=true;_;entered=false;}function f() external guard{I(msg.sender).pay();}}`
	db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/Cast.sol", Content: src}})
	if err != nil {
		t.Fatal(err)
	}
	c := db.GetContractByID("/Cast.sol#C")
	a := c.Functions[0].AnalyzeReentrancyGuard(db, c, types.ReentrancyAnalysisOptions{})
	if a.Status != "proven" {
		t.Fatalf("%+v", a)
	}
}

func TestReentrancyVirtualRuntimeAndSuper(t *testing.T) {
	src := `pragma solidity ^0.8.28;contract Base{bool entered;modifier guard(){acquire();_;entered=false;}function acquire() internal virtual{require(!entered);entered=true;}function withdraw() external guard{(bool ok,)=msg.sender.call("");require(ok);}}contract Broken is Base{function acquire() internal override{entered=false;}}contract Safe is Base{function acquire() internal override{super.acquire();}}`
	db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/Virtual.sol", Content: src}})
	if err != nil {
		t.Fatal(err)
	}
	base := db.GetContractByID("/Virtual.sol#Base")
	var f *types.Function
	for _, fn := range base.Functions {
		if fn.Name == "withdraw" {
			f = fn
		}
	}
	for _, name := range []string{"Broken", "Safe"} {
		c := db.GetContractByID("/Virtual.sol#" + name)
		a := f.AnalyzeReentrancyGuard(db, c, types.ReentrancyAnalysisOptions{})
		if (a.Status == "proven") != (name == "Safe") {
			t.Fatalf("%s %+v", name, a)
		}
	}
}

func TestReentrancyModifierEpilogueAfterReturn(t *testing.T) {
	src := `pragma solidity ^0.8.28;contract C{bool entered;modifier guard(){require(!entered);entered=true;_;entered=false;(bool ok,)=msg.sender.call("");require(ok);}function withdraw() external guard{(bool ok,)=msg.sender.call("");require(ok);return;}}`
	db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/Return.sol", Content: src}})
	if err != nil {
		t.Fatal(err)
	}
	c := db.GetContractByID("/Return.sol#C")
	a := c.Functions[0].AnalyzeReentrancyGuard(db, c, types.ReentrancyAnalysisOptions{})
	if a.Status == "proven" {
		t.Fatalf("return skipped modifier epilogue: %+v", a)
	}
}

func TestReentrancyBoundedStress(t *testing.T) {
	for _, count := range []int{1, 8, 32} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			calls := strings.Repeat(`(bool ok,)=msg.sender.call("");require(ok);`, count)
			src := `pragma solidity ^0.8.28;contract C{bool entered;modifier guard(){require(!entered);entered=true;_;entered=false;}function f() external guard{` + calls + `}}`
			db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/Stress.sol", Content: src}})
			if err != nil {
				t.Fatal(err)
			}
			c := db.GetContractByID("/Stress.sol#C")
			a := c.Functions[0].AnalyzeReentrancyGuard(db, c, types.ReentrancyAnalysisOptions{})
			if a.Status != "proven" || len(a.Obligations) != count {
				t.Fatalf("%+v count=%d", a, count)
			}
			limited := c.Functions[0].AnalyzeReentrancyGuard(db, c, types.ReentrancyAnalysisOptions{MaxSteps: 1})
			if limited.Status != "unknown" {
				t.Fatal("stress limit failed")
			}
		})
	}
}

func TestReentrancyGlobalReplayBudget(t *testing.T) {
	siblings := ""
	for i := 0; i < 12; i++ {
		siblings += fmt.Sprintf("function sibling%d() external {", i) + strings.Repeat("status;", 24) + "}"
	}
	src := `pragma solidity ^0.8.28;contract C{bool entered;uint status;modifier guard(){require(!entered);entered=true;_;entered=false;}function f() external guard{(bool ok,)=msg.sender.call("");require(ok);}` + siblings + `}`
	db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/Global.sol", Content: src}})
	if err != nil {
		t.Fatal(err)
	}
	c := db.GetContractByID("/Global.sol#C")
	a := c.Functions[0].AnalyzeReentrancyGuard(db, c, types.ReentrancyAnalysisOptions{MaxSteps: 200})
	if a.Status != "unknown" {
		t.Fatalf("aggregate replay budget not enforced: %+v", a)
	}
}
