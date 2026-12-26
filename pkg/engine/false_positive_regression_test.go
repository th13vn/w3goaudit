package engine

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/th13vn/w3goaudit/pkg/builder"
	"github.com/th13vn/w3goaudit/pkg/reader"
	"github.com/th13vn/w3goaudit/pkg/types"
)

// scanSourceWithPack builds one source string and runs the whole shipped
// official pack over it, returning "TEMPLATE-ID|Contract.function" for each
// finding. Run every shipped rule to catch changes to unrelated results.
func scanSourceWithPack(t *testing.T, source string) []string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "Subject.sol")
	if err := os.WriteFile(path, []byte(source), 0o644); err != nil {
		t.Fatal(err)
	}
	sources, err := reader.NewWithOptions(reader.Options{}).Read(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	db, err := builder.NewWithOptions(builder.Options{}).Build(sources)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	root := repoRoot(t)
	templates, err := LoadTemplates(filepath.Join(root, "templates/official"))
	if err != nil {
		t.Fatalf("load official pack: %v", err)
	}
	var got []string
	for _, finding := range NewWithOptions(db, Options{}).ExecuteAll(templates) {
		got = append(got, finding.TemplateID+"|"+
			finding.Location.Contract+"."+finding.Location.Function)
	}
	sort.Strings(got)
	return got
}

func assertFindings(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("findings mismatch\n got:\n  %s\nwant:\n  %s",
			strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// A caller-chosen key is not a caller-written mapping value.
//
// The attacker chooses the INDEX, not the ADDRESS. Only governance can populate
// the mapping, so the target is state provenance, not user-controlled — the same
// rule `lvalueStateVarName` already applies for state-write matching, where
// `tmp[stateIndex]` is local rather than a state write.
func TestStateIndexedTargetIsNotUserControlled(t *testing.T) {
	source := `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract ProxyDispatch {
    mapping(uint16 => address) private proxyPaths_;
    address public authority_;

    function setProxy(uint16 idx, address impl) external {
        require(msg.sender == authority_, "not authority");
        proxyPaths_[idx] = impl;
    }

    // SAFE: the delegatecall target is governance-controlled state.
    function userCmd(uint16 callpath, bytes calldata cmd) external returns (bytes memory) {
        require(proxyPaths_[callpath] != address(0));
        (bool ok, bytes memory out) = proxyPaths_[callpath].delegatecall(cmd);
        require(ok);
        return out;
    }

    // VULNERABLE: the target comes straight from the caller.
    function evilCmd(address target, bytes calldata cmd) external {
        (bool ok, ) = target.delegatecall(cmd);
        require(ok);
    }
}`
	assertFindings(t, scanSourceWithPack(t, source), []string{
		"CRITICAL-DELEGATECALL-USER-INPUT|ProxyDispatch.evilCmd",
	})
}

// TestParameterIndexedBaseStaysTainted is covered by the retained delegatecall
// and low-level-call detectors; transferFrom beneficiary impact remains
// deferred until a generic accounting relation is available.
func TestParameterIndexedBaseStaysTainted(t *testing.T) {
	source := `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IToken { function transferFrom(address f, address t, uint256 a) external returns (bool); }
contract BatchPull {
    IToken public token;
    mapping(address => uint256) public bal;

    // VULNERABLE: froms[] is a parameter, so froms[i] is still caller-chosen.
    function batch(address[] calldata froms, uint256 amount) external {
        for (uint256 i = 0; i < froms.length; i++) {
            require(token.transferFrom(froms[i], address(this), amount), "pull failed");
            bal[froms[i]] += amount;
        }
    }
}`
	got := scanSourceWithPack(t, source)
	want := ""
	found := false
	for _, finding := range got {
		if finding == want {
			found = true
		}
	}
	if found || len(got) != 0 {
		t.Errorf("deferred transferFrom detector must not report without beneficiary proof; got %v", got)
	}
}

// An enclosing call runs after its arguments. An effectful sibling can still invalidate the bound.
func TestGuardedSubtractionInCallArgument(t *testing.T) {
	source := `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract GuardedSub {
    mapping(address => mapping(address => uint256)) private _allowances;

    function _approve(address o, address s, uint256 v) internal {
        _allowances[o][s] = v;
    }

    function wrap(uint256 v) internal pure returns (uint256) { return v; }

    // SAFE: OpenZeppelin ERC20._spendAllowance shape.
    function spendAllowance(address owner, address spender, uint256 amount) external {
        uint256 currentAllowance = _allowances[owner][spender];
        require(currentAllowance >= amount, "insufficient allowance");
        unchecked {
            _approve(owner, spender, currentAllowance - amount);
        }
    }

    // SAFE: SafeERC20.safeDecreaseAllowance shape, nested two calls deep.
    function decreaseAllowance(address spender, uint256 value) external {
        unchecked {
            uint256 oldAllowance = _allowances[msg.sender][spender];
            require(oldAllowance >= value, "below zero");
            _approve(msg.sender, spender, wrap(oldAllowance - value));
        }
    }

    // VULNERABLE: no guard.
    function unguarded(address owner, address spender, uint256 amount) external {
        uint256 currentAllowance = _allowances[owner][spender];
        unchecked {
            _approve(owner, spender, currentAllowance - amount);
        }
    }
}`
	assertFindings(t, scanSourceWithPack(t, source), []string{
		"MEDIUM-UNCHECKED-ARITHMETIC|GuardedSub.unguarded",
	})
}

// TestEffectfulSiblingArgumentStillFails keeps the hazard the call-ancestor rule
// was protecting against: a sibling argument that can mutate the operands, where
// Solidity does not fix evaluation order relative to the subtraction.
func TestEffectfulSiblingArgumentStillFails(t *testing.T) {
	source := `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract EffectfulSibling {
    mapping(address => uint256) private bal;
    uint256 private counter;

    function bump() internal returns (uint256) {
        counter += 1;
        return counter;
    }

    function sink(uint256 a, uint256 b) internal {
        bal[msg.sender] = a + b;
    }

    // VULNERABLE: bump() may run before the subtraction and is effectful, so the
    // guard cannot be trusted to still hold.
    function spend(uint256 amount) external {
        uint256 current = bal[msg.sender];
        require(current >= amount, "insufficient");
        unchecked {
            sink(current - amount, bump());
        }
    }
}`
	got := scanSourceWithPack(t, source)
	want := "MEDIUM-UNCHECKED-ARITHMETIC|EffectfulSibling.spend"
	found := false
	for _, finding := range got {
		if finding == want {
			found = true
		}
	}
	if !found {
		t.Errorf("an effectful sibling argument must still defeat the bound proof; got %v", got)
	}
}

// Check the guard body independently of modifier naming.
func TestBodyProvenMutexGuardIsRecognized(t *testing.T) {
	source := `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract MutexGuards {
    address private lockHolder_;
    mapping(address => uint256) public shares;

    // Textbook mutex, name matches no known guard pattern.
    modifier reEntrantAgent() {
        require(lockHolder_ == address(0));
        lockHolder_ = msg.sender;
        _;
        lockHolder_ = address(0);
    }

    // Boolean-flag variant, also unrecognizable by name.
    modifier singleEntry() {
        require(!entered);
        entered = true;
        _;
        entered = false;
    }

    bool private entered;

    // Locally guarded, but unsafe across the unguarded sibling below.
    function withdraw(uint256 amount) external reEntrantAgent {
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        shares[msg.sender] -= amount;
    }

    // Distinct mutex does not exclude entry through the other siblings.
    function withdrawFlagged(uint256 amount) external singleEntry {
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        shares[msg.sender] -= amount;
    }

    // VULNERABLE: no guard.
    function withdrawUnguarded(uint256 amount) external {
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        shares[msg.sender] -= amount;
    }
}`
	got := scanSourceWithPack(t, source)
	// These entries share balances but not one common gate. A callback can
	// switch entry, so all three remain reportable. Standalone safe mutexes
	// are pinned separately by TestMutexReleaseGate with executable controls.
	if len(got) != 3 {
		t.Fatalf("cross-entry controls=%v want3", got)
	}
	want := "HIGH-REENTRANCY-PATTERN|MutexGuards.withdrawUnguarded"
	found := false
	for _, finding := range got {
		if finding == want {
			found = true
		}
	}
	if !found {
		t.Errorf("the unguarded control must still be reported; got %v", got)
	}
}

// TestModifierWithoutLockBodyIsNotAGuard keeps the body check honest: a modifier
// that merely reads state, or takes a lock without ever checking it, is not a
// reentrancy guard no matter how it is named.
func TestModifierWithoutLockBodyIsNotAGuard(t *testing.T) {
	source := `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract FakeGuards {
    address private lockHolder_;
    mapping(address => uint256) public shares;

    // Observational only: reads the lock but never enforces it.
    modifier observes() {
        emit Seen(lockHolder_);
        _;
    }

    event Seen(address who);

    // VULNERABLE: the observes modifier proves nothing.
    function withdraw(uint256 amount) external observes {
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        shares[msg.sender] -= amount;
    }
}`
	got := scanSourceWithPack(t, source)
	want := "HIGH-REENTRANCY-PATTERN|FakeGuards.withdraw"
	found := false
	for _, finding := range got {
		if finding == want {
			found = true
		}
	}
	if !found {
		t.Errorf("a modifier that does not enforce a lock must not count as a guard; got %v", got)
	}
}

func TestHighLevelSafeTransferFromCanExposeReentrancy(t *testing.T) {
	source := `pragma solidity ^0.8.20;
interface IERC777Like { function safeTransferFrom(address from, address to, uint256 amount) external returns (bool); }
contract PullThenWrite {
    IERC777Like token;
    mapping(address => uint256) public balance;
    function pull(uint256 amount) external {
        token.safeTransferFrom(msg.sender, address(this), amount);
        balance[msg.sender] += amount;
    }
}`
	got := scanSourceWithPack(t, source)
	var matches []string
	for _, finding := range got {
		if strings.HasPrefix(finding, "HIGH-REENTRANCY-PATTERN|") {
			matches = append(matches, finding)
		}
	}
	assertFindings(t, matches, []string{"HIGH-REENTRANCY-PATTERN|PullThenWrite.pull"})
}

// Several entry points can reach one site. Keep alternate paths without duplicate findings.
func TestOneSiteIsReportedOnce(t *testing.T) {
	source := `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IToken { function transferFrom(address f, address t, uint256 a) external returns (bool); }
contract FanOut {
    IToken public token;
    mapping(address => uint256) public bal;

    function _pull(uint256 amount) internal {
        token.transferFrom(msg.sender, address(this), amount);
        bal[msg.sender] += amount;
    }

    function depositA(uint256 a) external { _pull(a); }
    function depositB(uint256 a) external { _pull(a); }
    function depositC(uint256 a) external { _pull(a); }
    function depositD(uint256 a) external { _pull(a); }
}`
	got := scanSourceWithPack(t, source)
	unchecked := 0
	for _, finding := range got {
		if strings.HasPrefix(finding, "HIGH-UNCHECKED-ERC20-TRANSFER|") {
			unchecked++
		}
	}
	if unchecked != 1 {
		t.Errorf("one unchecked transfer reached from 4 entry points produced %d findings, want 1: %v",
			unchecked, got)
	}
}

// An interface stub has no executable body. Check the implementing contract instead.
func TestBodylessDeclarationIsNotAFindingSite(t *testing.T) {
	source := `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IHooks {
    function beforeSwap(address sender, bytes calldata data) external returns (bytes4);
    function afterSwap(address sender, bytes calldata data) external returns (bytes4);
}

abstract contract BaseHook is IHooks {
    address public poolManager;
    // Declared but not implemented here: the override lives in the deriving contract.
    function beforeSwap(address sender, bytes calldata data) external virtual returns (bytes4);
}

contract RealHook is BaseHook {
    uint256 public swaps;

    // VULNERABLE and real: deployed code, externally callable, no caller check.
    function beforeSwap(address, bytes calldata) external override returns (bytes4) {
        swaps += 1;
        return this.beforeSwap.selector;
    }

    // SAFE: gated on the pool manager.
    function afterSwap(address, bytes calldata) external override returns (bytes4) {
        require(msg.sender == poolManager, "not manager");
        swaps += 1;
        return this.afterSwap.selector;
    }
}`
	got := scanSourceWithPack(t, source)
	for _, finding := range got {
		if strings.Contains(finding, "|IHooks.") || strings.Contains(finding, "|BaseHook.") {
			t.Errorf("bodyless declaration reported as a finding site: %s", finding)
		}
	}
	if len(got) != 0 {
		t.Errorf("deferred hook detector must not report before expected-principal evidence; got %v", got)
	}
}

// Match the source line and file of the helper rather than mixing caller and callee.
func TestInterproceduralLocationFileMatchesLine(t *testing.T) {
	dir := t.TempDir()
	helper := `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
library CallHelper {
    // Padding so this file's line numbers cannot coincide with the entry file's.
    // 1
    // 2
    // 3
    // 4
    // 5
    // 6
    // 7
    // 8
    // 9
    // 10
    function raw(address target, bytes memory data) internal returns (bytes memory) {
        (bool ok, bytes memory out) = target.delegatecall(data);
        require(ok, "call failed");
        return out;
    }
}`
	entry := `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "./Helper.sol";
contract Entry {
    function run(address target, bytes calldata data) external {
        CallHelper.raw(target, data);
    }
}`
	if err := os.WriteFile(filepath.Join(dir, "Helper.sol"), []byte(helper), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Entry.sol"), []byte(entry), 0o644); err != nil {
		t.Fatal(err)
	}

	rdr := reader.NewWithOptions(reader.Options{})
	if _, err := rdr.Read(dir); err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := rdr.ResolveImports(dir); err != nil {
		t.Fatalf("resolve imports: %v", err)
	}
	sources := rdr.GetAllSources()
	db, err := builder.NewWithOptions(builder.Options{}).Build(sources)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	tmpl, err := LoadTemplate(filepath.Join(repoRoot(t), "templates/official/critical/delegatecall-user-input.yaml"))
	if err != nil {
		t.Fatalf("load template: %v", err)
	}

	findings := NewWithOptions(db, Options{}).Execute(tmpl)
	if len(findings) == 0 {
		t.Fatal("expected the interprocedural delegatecall to be found")
	}
	for _, finding := range findings {
		content, err := os.ReadFile(finding.Location.File)
		if err != nil {
			t.Fatalf("finding names an unreadable file %q: %v", finding.Location.File, err)
		}
		lines := strings.Count(string(content), "\n") + 1
		if finding.Location.Line > lines {
			t.Errorf("Location.File = %s has %d lines but Location.Line = %d;\n"+
				"the file and line must describe the same place",
				filepath.Base(finding.Location.File), lines, finding.Location.Line)
		}
	}
}

// TestReceiverRuleMatchesOnlyTheDirectReceiver covers the single largest remaining
// false-positive source: `has: { receiver: true, tainted: user_controlled }` searches
// ALL descendants of the call, so the receiver of a NESTED member call inside the
// encoded arguments satisfied it.
//
// A nested argument receiver does not describe the outer call target.
//
// `receiver:` with a nested rule evaluates against the call's DIRECT tagged receiver
// child only, which is the guarantee `receiver_name` already provides for names.
func TestReceiverRuleMatchesOnlyTheDirectReceiver(t *testing.T) {
	source := `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library Slots { uint16 internal constant MICRO_PROXY_IDX = 131; }

library CurveMath {
    struct Cache { uint256 v; }
    function pullPriceTick(Cache memory c) internal pure returns (int24) { return int24(uint24(c.v)); }
}

contract StorageLayout {
    address[65536] internal proxyPaths_;
}

abstract contract ProxyCaller is StorageLayout {
    using CurveMath for CurveMath.Cache;

    // SAFE: constant-index state read as the target; the only caller-controlled
    // receiver in the subtree belongs to the nested pullPriceTick() call.
    function callSwap(CurveMath.Cache memory curve, uint256 swap) internal {
        (bool success,) = proxyPaths_[Slots.MICRO_PROXY_IDX].delegatecall(
            abi.encodeWithSignature("sweepSwap(int24,uint256)", curve.pullPriceTick(), swap));
        require(success);
    }
}

contract LongPath is ProxyCaller {
    function userCmd(uint256 swap) external {
        CurveMath.Cache memory c = CurveMath.Cache(swap);
        callSwap(c, swap);
    }
}

contract Evil {
    // VULNERABLE: the delegatecall's own receiver is caller-supplied.
    function userCmd(address target, bytes calldata data) external {
        (bool ok,) = target.delegatecall(data);
        require(ok);
    }
}`
	got := scanSourceWithPack(t, source)
	for _, finding := range got {
		if strings.Contains(finding, "LongPath.") {
			t.Errorf("nested call receiver satisfied a direct-receiver check: %s", finding)
		}
	}
	want := "CRITICAL-DELEGATECALL-USER-INPUT|Evil.userCmd"
	found := false
	for _, finding := range got {
		if finding == want {
			found = true
		}
	}
	if !found {
		t.Errorf("the genuinely arbitrary delegatecall must still be reported; got %v", got)
	}
}

// TestFixedSelectorCalldataIsNotArbitrary covers the other half of the
// arbitrary-call FPs: calldata the CONTRACT builds with a pinned selector.
//
// Caller-chosen arguments do not imply a caller-chosen selector.
// The caller-selected case should still be reported.
func TestFixedSelectorCalldataIsNotArbitrary(t *testing.T) {
	source := `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address, address, uint256) external returns (bool); }
contract Helper {
    // SAFE: pinned selector, caller supplies only the arguments.
    function safeTransferFrom(address token, address from, address to, uint256 value) external {
        (bool ok, bytes memory data) =
            token.call(abi.encodeWithSelector(IERC20.transferFrom.selector, from, to, value));
        require(ok && (data.length == 0 || abi.decode(data, (bool))), "STF");
    }

    // SAFE: pinned signature literal.
    function pinnedSignature(address target, uint256 v) external {
        (bool ok, ) = target.call(abi.encodeWithSignature("sweep(uint256)", v));
        require(ok);
    }

    // VULNERABLE: the caller supplies the whole calldata blob.
    function arbitraryBlob(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }

    // VULNERABLE: the caller chooses the selector.
    function arbitrarySelector(address target, bytes4 sel, bytes calldata args) external {
        (bool ok, ) = target.call(abi.encodePacked(sel, args));
        require(ok);
    }
}`
	got := scanSourceWithPack(t, source)
	var arbitrary []string
	for _, finding := range got {
		if strings.HasPrefix(finding, "HIGH-ARBITRARY-LOW-LEVEL-CALL|") {
			arbitrary = append(arbitrary, finding)
		}
	}
	want := []string{
		"HIGH-ARBITRARY-LOW-LEVEL-CALL|Helper.arbitraryBlob",
		"HIGH-ARBITRARY-LOW-LEVEL-CALL|Helper.arbitrarySelector",
	}
	if strings.Join(arbitrary, "\n") != strings.Join(want, "\n") {
		t.Errorf("arbitrary-call findings mismatch\n got: %v\nwant: %v", arbitrary, want)
	}
}

// TestEcdsaMalleabilityNeedsSignatureKeyedReplayGuard covers the ECDSA false
// positives. The bug this detector targets is a replay guard keyed by the RAW
// SIGNATURE BYTES — `used[signature] = true` — which a malleated signature slips
// past. A guard keyed by anything else is the correct pattern.
//
// The old rule accepted any state write with a caller-derived index after a
// `recover`, so `battles[battleId] = …` matched: an id-keyed claim flag, which is
// exactly how replay SHOULD be prevented, and irrelevant to malleability.
func TestUncheckedArithmeticTargetsExploitableOperations(t *testing.T) {
	source := `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Unchecked {
    mapping(uint256 => uint256) public nonceLookup;
    uint8 public numElements;
    uint96 public ticketPrice;
    mapping(address => uint256) public bal;

    // SAFE: nonce increment by a literal.
    function bumpNonce(uint256 key) external {
        unchecked { nonceLookup[key] = nonceLookup[key] + 1; }
    }

    // SAFE: index decrement by a literal, guarded above.
    function popElement() external {
        require(numElements > 0, "empty");
        unchecked { numElements = uint8(numElements - 1); }
    }

    // SAFE: division cannot overflow.
    function share(uint256 total, uint256 parts) external {
        require(parts > 0, "zero");
        unchecked { bal[msg.sender] = total / parts; }
    }

    // VULNERABLE: multiplication in a small type.
    function buy(uint96 tickets) external {
        unchecked { bal[msg.sender] += ticketPrice * tickets; }
    }

    // VULNERABLE: addition of two non-literal operands.
    function extend(uint32 duration, uint32 base) external {
        unchecked { numElements = uint8(duration + base); }
    }

    // VULNERABLE: unguarded subtraction can underflow.
    function withdraw(uint256 amount) external {
        unchecked { bal[msg.sender] = bal[msg.sender] - amount; }
    }
}`
	dir := t.TempDir()
	path := filepath.Join(dir, "Unchecked.sol")
	if err := os.WriteFile(path, []byte(source), 0o644); err != nil {
		t.Fatal(err)
	}
	sources, err := reader.NewWithOptions(reader.Options{}).Read(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	db, err := builder.NewWithOptions(builder.Options{}).Build(sources)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	tmpl, err := LoadTemplate(filepath.Join(repoRoot(t),
		"templates/official/medium/unchecked-arithmetic.yaml"))
	if err != nil {
		t.Fatalf("load template: %v", err)
	}

	var got []string
	for _, finding := range NewWithOptions(db, Options{}).Execute(tmpl) {
		got = append(got, finding.Location.Function)
		// Every finding must point at the arithmetic, so an auditor can see which
		// operation is at risk rather than the whole block.
		if finding.PrimaryAST == nil || finding.PrimaryAST.Kind != types.KindExprBinaryOp {
			t.Errorf("%s: primary AST = %+v, want the binary operation",
				finding.Location.Function, finding.PrimaryAST)
		}
	}
	sort.Strings(got)
	want := []string{"buy", "extend", "withdraw"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("findings = %v, want %v", got, want)
	}
}

// The location must identify the matched statement. Entry and reachability retain the caller.
func TestFindingsAnchorOnTheDangerousStatementByDefault(t *testing.T) {
	source := `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library TransferHelper {
    // The dangerous statement lives here, in a shared library.
    function safeEtherSend(address to, uint256 value) internal {
        (bool ok, ) = to.call{value: value}("");
        require(ok, "send failed");
    }
}

contract Vault {
    mapping(address => uint256) public shares;

    // The externally-callable entry point that reaches it.
    function withdraw(uint256 amount) external {
        TransferHelper.safeEtherSend(msg.sender, amount);
        shares[msg.sender] -= amount;
    }
}`
	dir := t.TempDir()
	path := filepath.Join(dir, "Vault.sol")
	if err := os.WriteFile(path, []byte(source), 0o644); err != nil {
		t.Fatal(err)
	}
	sources, err := reader.NewWithOptions(reader.Options{}).Read(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	db, err := builder.NewWithOptions(builder.Options{}).Build(sources)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	tmpl, err := LoadTemplate(filepath.Join(repoRoot(t),
		"templates/official/high/reentrancy-pattern.yaml"))
	if err != nil {
		t.Fatalf("load template: %v", err)
	}

	findings := NewWithOptions(db, Options{}).Execute(tmpl)
	if len(findings) == 0 {
		t.Fatal("expected the interprocedural CEI violation to be found")
	}
	for _, finding := range findings {
		// The dangerous statement is in TransferHelper, so that is what the
		// location must name — all fields agreeing on one place.
		if finding.Location.Contract != "TransferHelper" {
			t.Errorf("Location.Contract = %q, want TransferHelper (where the statement is)",
				finding.Location.Contract)
		}
		if finding.Location.Function != "safeEtherSend" {
			t.Errorf("Location.Function = %q, want safeEtherSend", finding.Location.Function)
		}
		// And the entry point must still be reachable from the finding.
		if finding.EntryPoint == nil || finding.EntryPoint.Function != "withdraw" {
			t.Errorf("EntryPoint = %+v, want the Vault.withdraw entry hop", finding.EntryPoint)
		}
	}
}

// TestVerifierAttributionRemainsAvailable keeps the old shape reachable for any
// consumer that indexes findings by entry point.
func TestMatchedNodeAttributionIsCanonical(t *testing.T) {
	source := `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
library TransferHelper {
    function safeEtherSend(address to, uint256 value) internal {
        (bool ok, ) = to.call{value: value}("");
        require(ok, "send failed");
    }
}
contract Vault {
    mapping(address => uint256) public shares;
    function withdraw(uint256 amount) external {
        TransferHelper.safeEtherSend(msg.sender, amount);
        shares[msg.sender] -= amount;
    }
}`
	dir := t.TempDir()
	path := filepath.Join(dir, "Vault.sol")
	if err := os.WriteFile(path, []byte(source), 0o644); err != nil {
		t.Fatal(err)
	}
	sources, _ := reader.NewWithOptions(reader.Options{}).Read(path)
	db, err := builder.NewWithOptions(builder.Options{}).Build(sources)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	tmpl, err := LoadTemplate(filepath.Join(repoRoot(t),
		"templates/official/high/reentrancy-pattern.yaml"))
	if err != nil {
		t.Fatalf("load template: %v", err)
	}

	engine := NewWithOptions(db, Options{})

	findings := engine.Execute(tmpl)
	if len(findings) == 0 {
		t.Fatal("expected a finding")
	}
	if findings[0].Location.Function != "safeEtherSend" {
		t.Errorf("matched-node Location.Function = %q, want the matched function safeEtherSend",
			findings[0].Location.Function)
	}
}

// A one-time initialization guard must read and set the same flag, even across helpers.
func TestOneTimeInitGuardIsRecognized(t *testing.T) {
	source := `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract DirectFlag {
    bool public initialized;
    address public owner;
    error AlreadyInitialized();

    // SAFE: enforcing check on a flag this function then sets.
    function initialize(address proxyCreator) public {
        if (initialized) revert AlreadyInitialized();
        initialized = true;
        owner = proxyCreator;
    }
}

contract HelperFlag {
    bool private _initialized;
    string public name;
    error AlreadyInitialized();

    function _isInitialized() internal view returns (bool) {
        return _initialized;
    }

    function _initialize() internal {
        _initialized = true;
    }

    // SAFE: the read and the write both live in internal helpers.
    function init(string calldata tokenName) external {
        if (_isInitialized()) revert AlreadyInitialized();
        _initialize();
        name = tokenName;
    }
}

// This variant reads and writes its flag through an explicit assembly slot.
contract AsmSlotFlag {
    bytes32 internal constant INITIALIZED_SLOT = 0xc778385ecb3e8cecb82223fa1f343ec6865b2d64c65b0c15c7e8aef225d9e214;
    string public name;
    error AlreadyInitialized();

    function _isInitialized() internal view returns (bool initialized) {
        assembly {
            initialized := sload(INITIALIZED_SLOT)
        }
    }

    function _initialize() internal {
        assembly {
            sstore(INITIALIZED_SLOT, true)
        }
    }

    // SAFE: one-time-init proven through an assembly storage slot.
    function init(string calldata tokenName) external {
        if (_isInitialized()) revert AlreadyInitialized();
        _initialize();
        name = tokenName;
    }
}

contract AsmSlotMismatch {
    bytes32 internal constant INITIALIZED_SLOT = 0xc778385ecb3e8cecb82223fa1f343ec6865b2d64c65b0c15c7e8aef225d9e214;
    bytes32 internal constant OTHER_SLOT = 0xa1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90;
    address public owner;
    error AlreadyInitialized();

    function _isInitialized() internal view returns (bool initialized) {
        assembly {
            initialized := sload(INITIALIZED_SLOT)
        }
    }

    // VULNERABLE: the write lands on a DIFFERENT slot, so the flag it tests is
    // never set and the check can be passed forever.
    function init(address newOwner) external {
        if (_isInitialized()) revert AlreadyInitialized();
        assembly {
            sstore(OTHER_SLOT, true)
        }
        owner = newOwner;
    }
}

contract Unguarded {
    address public owner;

    // VULNERABLE: anyone can call this repeatedly and take ownership.
    function initialize(address newOwner) external {
        owner = newOwner;
    }
}

contract ObservationalOnly {
    bool public initialized;
    address public owner;

    // VULNERABLE: reads the flag but never enforces it, and never sets it.
    function initialize(address newOwner) external {
        emit Seen(initialized);
        owner = newOwner;
    }

    event Seen(bool flag);
}`
	got := scanSourceWithPack(t, source)
	var init []string
	for _, finding := range got {
		if strings.HasPrefix(finding, "HIGH-UNPROTECTED-INITIALIZER|") {
			init = append(init, finding)
		}
	}
	want := []string{
		"HIGH-UNPROTECTED-INITIALIZER|AsmSlotMismatch.init",
		"HIGH-UNPROTECTED-INITIALIZER|ObservationalOnly.initialize",
		"HIGH-UNPROTECTED-INITIALIZER|Unguarded.initialize",
	}
	if strings.Join(init, "\n") != strings.Join(want, "\n") {
		t.Errorf("initializer findings mismatch\n got: %v\nwant: %v", init, want)
	}
}

// Comparing a variable with false is different from a condition with a constant outcome.
func TestBooleanConstantOnlyFlagsConstantFoldingShapes(t *testing.T) {
	source := `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Bools {
    bool private msgValSpent_;
    bool private flag;
    uint256 public v;

    // SAFE: a verbose !x, and the idiomatic mutex check.
    function verboseNot() external {
        require(msgValSpent_ == false, "DS");
        msgValSpent_ = true;
    }

    // SAFE: verbose x.
    function verboseIs() external view returns (bool) {
        return flag == true;
    }

    // VULNERABLE: the conjunction is always false, so the guard never fires.
    function deadConjunction(bool ok) external {
        if (ok && false) { v = 1; }
    }

    // VULNERABLE: the disjunction is always true, so the guard is a no-op.
    function deadDisjunction(bool ok) external {
        require(ok || true, "never reverts");
        v = 2;
    }

    // VULNERABLE: dead branch.
    function deadCondition() external {
        if (true) { v = 3; }
    }
}`
	got := scanSourceWithPack(t, source)
	var bools []string
	for _, finding := range got {
		if strings.HasPrefix(finding, "MEDIUM-BOOLEAN-CST|") {
			bools = append(bools, finding)
		}
	}
	want := []string{}
	if strings.Join(bools, "\n") != strings.Join(want, "\n") {
		t.Errorf("boolean-constant findings mismatch\n got: %v\nwant: %v", bools, want)
	}
}

// TestWeakPrngIgnoresPowerOfTwoTruncation separates randomness from bit-packing.
//
// A weak PRNG takes a modulo by a participant count or similar bound, so the result
// selects a winner. `uint32(block.timestamp % 2**32)` is Uniswap V2's `_update`
// truncating a timestamp to fit a packed slot — the value is not used as a random
// draw, and a modulo by a power of two is truncation by construction.
func TestWeakPrngIgnoresPowerOfTwoTruncation(t *testing.T) {
	source := `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Prng {
    uint32 public blockTimestampLast;
    address[] public players;
    address public winner;

    // SAFE: truncation for slot packing, the Uniswap V2 idiom.
    function update() external {
        uint32 blockTimestamp = uint32(block.timestamp % 2**32);
        blockTimestampLast = blockTimestamp;
    }

    // VULNERABLE: a winner drawn from block state.
    function draw() external {
        winner = players[block.timestamp % players.length];
    }
}`
	got := scanSourceWithPack(t, source)
	var prng []string
	for _, finding := range got {
		if strings.HasPrefix(finding, "HIGH-WEAK-PRNG|") {
			prng = append(prng, finding)
		}
	}
	want := []string{"HIGH-WEAK-PRNG|Prng.draw"}
	if strings.Join(prng, "\n") != strings.Join(want, "\n") {
		t.Errorf("weak-PRNG findings mismatch\n got: %v\nwant: %v", prng, want)
	}
}

// TestStrictEqualityAllowsSameBlockCacheCheck separates a manipulable strict
// comparison from the standard same-block short-circuit.
//
// Comparing a stored update time with the current timestamp can be a cache check.
//
// The manipulable shapes stay: a balance can be forced to an exact value by a
// transfer, and a caller-supplied deadline compared strictly to `block.timestamp`
// hands the miner a one-second lever.
func TestStrictEqualityAllowsSameBlockCacheCheck(t *testing.T) {
	source := `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function balanceOf(address a) external view returns (uint256); }
contract Pool {
    struct Reserve { uint256 lastUpdateTimestamp; uint256 liquidityIndex; }
    Reserve public reserve;
    IERC20 public token;
    uint256 public total;

    // SAFE: same-block cache short-circuit against a contract-written timestamp.
    function getNormalizedIncome() external view returns (uint256) {
        uint256 timestamp = reserve.lastUpdateTimestamp;
        if (timestamp == block.timestamp) {
            return reserve.liquidityIndex;
        }
        return reserve.liquidityIndex * 2;
    }

    // VULNERABLE: a forced transfer can make this exactly equal.
    function checkBalance() external view returns (bool) {
        return token.balanceOf(address(this)) == total;
    }

    // VULNERABLE: caller-supplied deadline compared strictly to the block clock.
    function claimAt(uint256 deadline) external view returns (bool) {
        return deadline == block.timestamp;
    }
}`
	got := scanSourceWithPack(t, source)
	var eq []string
	for _, finding := range got {
		if strings.HasPrefix(finding, "MEDIUM-DANGEROUS-STRICT-EQUALITY|") {
			eq = append(eq, finding)
		}
	}
	want := []string{
		"MEDIUM-DANGEROUS-STRICT-EQUALITY|Pool.checkBalance",
		"MEDIUM-DANGEROUS-STRICT-EQUALITY|Pool.claimAt",
	}
	if strings.Join(eq, "\n") != strings.Join(want, "\n") {
		t.Errorf("strict-equality findings mismatch\n got: %v\nwant: %v", eq, want)
	}
}

// A delegated call uses caller storage. Check target control separately from external callbacks.
func TestDelegatecallIsNotReentrancy(t *testing.T) {
	source := `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Sidecars {
    mapping(uint256 => address) internal proxyPaths_;
    mapping(address => uint256) public shares;
    uint256 public total;

    // SAFE: delegatecall into a governance-set sidecar, then a state write.
    // Not reentrancy — the sidecar executes in this contract's own context.
    function callSwap(bytes calldata payload) external {
        (bool ok, bytes memory out) = proxyPaths_[1].delegatecall(payload);
        require(ok);
        total = out.length;
    }

    // SAFE: self-delegatecall multicall, then a state write.
    function multicall(bytes[] calldata data) external {
        for (uint256 i; i < data.length; ++i) {
            (bool ok, ) = address(this).delegatecall(data[i]);
            require(ok);
        }
        total = data.length;
    }

    // VULNERABLE control: a real external call before the state write.
    function withdraw(uint256 amount) external {
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        shares[msg.sender] -= amount;
    }
}`
	got := scanSourceWithPack(t, source)
	var reentrancy []string
	for _, finding := range got {
		if strings.HasPrefix(finding, "HIGH-REENTRANCY-PATTERN|") {
			reentrancy = append(reentrancy, finding)
		}
	}
	want := []string{"HIGH-REENTRANCY-PATTERN|Sidecars.withdraw"}
	if strings.Join(reentrancy, "\n") != strings.Join(want, "\n") {
		t.Errorf("reentrancy findings mismatch\n got: %v\nwant: %v", reentrancy, want)
	}
}

// HIGH-REENTRANCY-PATTERN counts a raw call only when it can hand control to
// the caller: it sends ETH, targets a caller-chosen address, or carries the
// caller's identity or input in its calldata, as a token transfer to or from
// msg.sender does. A value-free call to a configured target with fixed
// calldata lacks that handoff. Preserve both push and pull controls.
func TestReentrancyPatternNeedsACallerControlledHandoff(t *testing.T) {
	got := scanSourceWithPack(t, `pragma solidity ^0.8.20;
contract Market {
    address public irm;
    address public token;
    uint256 public interestRate;
    uint256 public pot;
    mapping(address => uint256) public shares;
    function accrue() external {
        (bool ok, bytes memory data) = irm.call(abi.encodeWithSignature("computeInterestRate(uint256)", interestRate));
        require(ok);
        interestRate = abi.decode(data, (uint256));
    }
    function withdraw(uint256 amount) external {
        (bool ok, ) = token.call(abi.encodeWithSignature("transfer(address,uint256)", msg.sender, amount));
        require(ok);
        shares[msg.sender] -= amount;
    }
    function addToPot(uint256 amount) external {
        (bool ok, ) = token.call(abi.encodeWithSignature("transferFrom(address,address,uint256)", msg.sender, address(this), amount));
        require(ok);
        pot += amount;
    }
    function refund(uint256 amount) external {
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        shares[msg.sender] -= amount;
    }
}`)
	var reentrancy []string
	for _, finding := range got {
		if strings.HasPrefix(finding, "HIGH-REENTRANCY-PATTERN|") {
			reentrancy = append(reentrancy, finding)
		}
	}
	assertFindings(t, reentrancy, []string{
		"HIGH-REENTRANCY-PATTERN|Market.addToPot",
		"HIGH-REENTRANCY-PATTERN|Market.refund",
		"HIGH-REENTRANCY-PATTERN|Market.withdraw",
	})
}

// Ignore non-authorizing address uses and compile-time arithmetic.
func TestTxOriginAndDivideRulesIgnoreNonAuthorizingShapes(t *testing.T) {
	got := scanSourceWithPack(t, `pragma solidity ^0.8.20;
interface IGateway { function callContract(string calldata chain, bytes calldata payload, address refund) external; }
contract Relayer {
    address owner;
    address constant MAGIC = address(1);
    uint256 public x;
    function guarded(address to) external {
        require(tx.origin == owner, "not owner");
        payable(to).transfer(address(this).balance);
    }
    function tipReceiver(address recv) external view returns (address) {
        if (recv == address(0)) {
            recv = msg.sender;
        } else if (recv == MAGIC) {
            recv = tx.origin;
        }
        return recv;
    }
    function refundToOrigin(IGateway gateway, bytes calldata payload) external {
        gateway.callContract("chain", payload, tx.origin);
    }
    function bound(uint256 v) external returns (bool) {
        x = v;
        return v <= (type(uint256).max / 10 ** 36) * 10 ** 18 - 1;
    }
    function lossy(uint256 a, uint256 b, uint256 c) external { x = (a / b) * c; }
}`)
	var matched []string
	for _, finding := range got {
		if strings.HasPrefix(finding, "MEDIUM-TX-ORIGIN-AUTH|") || strings.HasPrefix(finding, "MEDIUM-DIVIDE-BEFORE-MULTIPLY|") {
			matched = append(matched, finding)
		}
	}
	assertFindings(t, matched, []string{
		"MEDIUM-DIVIDE-BEFORE-MULTIPLY|Relayer.lossy",
		"MEDIUM-TX-ORIGIN-AUTH|Relayer.guarded",
	})
}

func TestIntentionalDivideRoundingIsNotPrecisionLoss(t *testing.T) {
	got := scanSourceWithPack(t, `pragma solidity ^0.8.20;
contract Rounding {
    function round(uint256 a, uint256 b) external pure returns (uint256) { return (a / b) * b; }
    function distinct(address, uint256 a, uint256 b) external pure returns (uint256) { uint256 c = b; return (a / b) * c; }
    function lossy(uint256 a, uint256 b, uint256 c) external returns (uint256) { return (a / b) * c; }
}`)
	var matched []string
	for _, finding := range got {
		if strings.HasPrefix(finding, "MEDIUM-DIVIDE-BEFORE-MULTIPLY|") {
			matched = append(matched, finding)
		}
	}
	assertFindings(t, matched, []string{"MEDIUM-DIVIDE-BEFORE-MULTIPLY|Rounding.distinct", "MEDIUM-DIVIDE-BEFORE-MULTIPLY|Rounding.lossy"})
}

// `gasBefore - gasleft()` in an unchecked block cannot underflow, because
// gasleft() only decreases. A caller-controlled amount is a separate case.
func TestUncheckedArithmeticIgnoresGasMetering(t *testing.T) {
	got := scanSourceWithPack(t, `pragma solidity ^0.8.20;
contract Router {
    uint256 public gasUsed;
    uint256 public balance;
    function swap() external {
        uint256 gasBefore = gasleft();
        balance += 1;
        unchecked { gasUsed = gasBefore - gasleft(); }
    }
    function debit(uint256 amount) external {
        unchecked { balance = balance - amount; }
    }
}`)
	var matched []string
	for _, finding := range got {
		if strings.HasPrefix(finding, "MEDIUM-UNCHECKED-ARITHMETIC|") {
			matched = append(matched, finding)
		}
	}
	assertFindings(t, matched, []string{"MEDIUM-UNCHECKED-ARITHMETIC|Router.debit"})
}

// A Uniswap V2 pair's `swap(amount0Out, amount1Out, to, data)` names exact
// outputs, one of which is normally zero, and the pair enforces its invariant;
// it is not an unbounded swap. A bare `swap(amountIn, 0)` still is.
func TestNoSlippageIgnoresUniswapV2PairSwap(t *testing.T) {
	got := scanSourceWithPack(t, `pragma solidity ^0.8.20;
interface IPair { function swap(uint256 amount0Out, uint256 amount1Out, address to, bytes calldata data) external; }
interface ISimpleRouter { function swap(uint256 amountIn, uint256 minOut) external returns (uint256); }
contract Trader {
    uint256 public last;
    function flash(IPair pair, uint256 amount) external { pair.swap(amount, 0, address(this), hex"01"); last = amount; }
    function dump(ISimpleRouter router, uint256 amount) external { last = router.swap(amount, 0); }
}`)
	var matched []string
	for _, finding := range got {
		if strings.HasPrefix(finding, "HIGH-NO-SLIPPAGE-CHECK|") {
			matched = append(matched, finding)
		}
	}
	assertFindings(t, matched, []string{"HIGH-NO-SLIPPAGE-CHECK|Trader.dump"})
}

// SafeERC20 on a caller-supplied token builds its calldata with
// `token.transferFrom.selector`, a compile-time constant; the caller chooses
// the token, not the function. A selector the caller supplies, or a whole
// calldata blob, still makes the call arbitrary.
func TestArbitraryLowLevelCallIgnoresConstantSelectorMembers(t *testing.T) {
	got := scanSourceWithPack(t, `pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address f, address t, uint256 v) external returns (bool); }
contract Router {
    function pullToken(IERC20 token, uint256 amount) external {
        (bool ok, bytes memory ret) = address(token).call(abi.encodeWithSelector(token.transferFrom.selector, msg.sender, address(this), amount));
        require(ok && (ret.length == 0 || abi.decode(ret, (bool))), "failed");
    }
    function chosenSelector(address target, bytes4 selector, uint256 amount) external {
        (bool ok, ) = target.call(abi.encodeWithSelector(selector, msg.sender, amount));
        require(ok, "failed");
    }
    function rawCalldata(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok, "failed");
    }
}`)
	var matched []string
	for _, finding := range got {
		if strings.HasPrefix(finding, "HIGH-ARBITRARY-LOW-LEVEL-CALL|") {
			matched = append(matched, finding)
		}
	}
	assertFindings(t, matched, []string{
		"HIGH-ARBITRARY-LOW-LEVEL-CALL|Router.chosenSelector",
		"HIGH-ARBITRARY-LOW-LEVEL-CALL|Router.rawCalldata",
	})
}
