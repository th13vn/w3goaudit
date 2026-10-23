// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;
import "../fixtures.sol";
import "../extra.sol";
interface Vm { function deal(address,uint256) external; }
contract Attacker {
    Vault internal vault;
    uint256 internal received;
    function attack(Vault target) external payable { vault=target; vault.deposit{value:1 ether}(); vault.withdraw(); }
    receive() external payable {
        received+=msg.value;
        (bool reset,)=address(vault).call(abi.encodeWithSignature("reset()"));reset;
        (bool clearA,)=address(vault).call(abi.encodeWithSignature("clearA()"));clearA;
        (bool clearB,)=address(vault).call(abi.encodeWithSignature("clearB()"));clearB;
        if(received<2 ether){ (bool ignored,)=address(vault).call(abi.encodeWithSignature("withdraw()")); ignored; }
    }
}
contract MutexProof {
    Vm constant vm=Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    function check(Vault v,bool safe) internal {
        vm.deal(address(this),10 ether); v.fund{value:3 ether}();
        Attacker a=new Attacker(); a.attack{value:1 ether}(v);
        require(address(a).balance==(safe ? 1 ether : 2 ether),"runtime truth mismatch");
        require(address(v).balance==(safe ? 3 ether : 2 ether),"vault truth mismatch");
    }
    function testNoGuard() external {check(new NoGuard(),false);}
    function testEmptyName() external {check(new EmptyName(),false);}
    function testSameValue() external {check(new SameValue(),false);}
    function testWeakPredicate() external {check(new WeakPredicate(),false);}
    function testConditionalAcquire() external {check(new ConditionalAcquire(),false);}
    function testEarlyRelease() external {check(new EarlyRelease(),false);}
    function testDifferentKey() external {check(new DifferentKey(),false);}
    function testObservationalIf() external {check(new ObservationalIf(),false);}
    function testSafeBool() external {check(new SafeBool(),true);}
    function testSafeStatus() external {check(new SafeStatus(),true);}
    function testSafeAddress() external {check(new SafeAddress(),true);}
    function testSafeIfRevert() external {check(new SafeIfRevert(),true);}
    function testSafeHelper() external {check(new SafeHelper(),true);}
    function testSafeBody() external {check(new SafeBody(),true);}
    function testSafeMapping() external {check(new SafeMapping(),true);}
    function testSafeTransient() external {check(new SafeTransient(),true);}
    function testDeleteRelease() external {check(new DeleteRelease(),false);}
    function testTernaryAcquire() external {check(new TernaryAcquire(),false);}
    function testShortCircuitAcquire() external {check(new ShortCircuitAcquire(),false);}
    function testTransientEarlyRelease() external {check(new TransientEarlyRelease(),false);}
    function testResetSibling() external {check(new ResetSibling(),false);}
    function testConstantStatus() external {check(new ConstantStatus(),true);}
    function testHelperBinding() external {check(new HelperBinding(),true);}
    function testTwoPlaceholders() external {check(new TwoPlaceholders(),true);}
    function testConstantUnitVulnerable() external {check(new ConstantUnitVulnerable(),false);}
    function testConstantUnitSafe() external {check(new ConstantUnitSafe(),true);}
    function testAssemblyDeleteReset() external {check(new AssemblyDeleteReset(),false);}
    function testAssemblyIncrementReset() external {check(new AssemblyIncrementReset(),false);}
    function testAggregateCopyReset() external {check(new AggregateCopyReset(),false);}
    function testModifierShadowReset() external {check(new ModifierShadowReset(),false);}
    function testSequentialReset() external {check(new SequentialReset(),false);}
    function testVirtualGuardReset() external {check(new VirtualGuardReset(),false);}
    function testDeadSiblingSafe() external {check(new DeadSiblingSafe(),true);}
}
